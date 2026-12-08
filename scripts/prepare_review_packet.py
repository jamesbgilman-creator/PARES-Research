"""V8 packet preparation: no historical review credit is generated here."""
import hashlib, io, json, os, re, sys, zipfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen
from PIL import Image, ImageOps, ImageDraw
API="https://api.github.com/repos/"+os.environ["GITHUB_REPOSITORY"]
HEADERS={"Authorization":"Bearer "+os.environ["GH_TOKEN"],"Accept":"application/vnd.github+json","X-GitHub-Api-Version":"2022-11-28"}
def api(path):
    with urlopen(Request(API+path,headers=HEADERS),timeout=60) as r: return json.load(r)
def digest(b): return hashlib.sha256(b).hexdigest()
def expand(ranges):
    return {n for r in ranges if isinstance(r,list) and len(r)==2 for n in range(r[0],r[1]+1)}
def state():
    # Read fresh main rather than a stale checkout before publishing.
    import base64
    def load(name): return json.loads(base64.b64decode(api("/contents/"+name+"?ref=main")["content"]))
    return load("cayman-research-checkpoint.json"),load("cayman-examination-register.json")
def active(cp):
    return cp.get("state")=="ACTIVE" and cp.get("direct_cayman_found") is False and cp.get("retrieval_policy",{}).get("scheduled_prefetch_enabled") is True
def main():
    cp,reg=state()
    if not active(cp): print("Research inactive; no packet."); return
    cur=cp.get("current") or {}
    rec=str(cur.get("record_id",""))
    rr=reg["records"].get(rec,{})
    if not rec or rr.get("identity_status") not in ("verified_catalogue","verified_viewer"): print("No verified current record"); return
    remaining=expand(rr.get("unexamined_ranges",[]))-expand(cur.get("blocked_ranges",[]))
    total=rr.get("total_images")
    if not isinstance(total,int) or total<1: print("Unknown count: existing catalogue/opening resolution required"); return
    remaining={n for n in remaining if 1<=n<=total}
    # Reuse the immutable ready packet until consumed or expired.
    # An explicit packet request also follows this rule; never regenerate identical work.
    try:
        import base64
        idx=json.loads(base64.b64decode(api("/contents/pares-review-packet-index.json?ref=main")["content"]))
        ready=idx.get("ready") or {}
        if str(ready.get("record_id"))==rec and ready.get("signature")==rr["signature"] and remaining.intersection(ready.get("page_numbers",[])):
            meta=api("/actions/artifacts/"+str(ready["artifact_id"]))
            if not meta.get("expired") and (meta.get("digest") or "").removeprefix("sha256:")==ready.get("zip_sha256"):
                print("Existing verified packet still has outstanding pages:",ready["artifact_id"]); return
    except Exception as exc:
        print("Ready pointer unavailable; recover from raw sources:",str(exc)[:250])
    # Find existing artifact coverage; no duplicate PARES retrieval in this builder.
    candidates=[]
    for row in rr.get("retrieved_ranges",[]):
        if row.get("artifact_id") and isinstance(row.get("range"),list):
            candidates.append((int(row["artifact_id"]),row["range"],row.get("zip_sha256")))
    # Reconcile new raw retrievals even before ChatGPT registers them.
    for page in range(1,6):
        arts=api("/actions/artifacts?per_page=100&page="+str(page)).get("artifacts",[])
        for a in arts:
            m=re.fullmatch(r"pares-"+re.escape(rec)+r"-(\d+)-(\d+)",a["name"])
            if m and not a.get("expired"):
                candidates.append((a["id"],[int(m[1]),int(m[2])],(a.get("digest") or "").removeprefix("sha256:") or None))
        if len(arts)<100: break
    ids=set(); sources=[]; originals={}; failures=[]
    for aid,span,expected in sorted(candidates,key=lambda x:(x[1][0],-x[0])):
        if aid in ids or not ((expand([span]) & remaining)-originals.keys()): continue
        ids.add(aid)
        try:
            meta=api("/actions/artifacts/"+str(aid))
            if meta.get("expired"): continue
            expected=expected or (meta.get("digest") or "").removeprefix("sha256:")
            if not re.fullmatch("[0-9a-f]{64}",expected or ""): raise ValueError("Missing trusted artifact digest")
            # Do not forward authorization to redirected blob storage.
            from urllib.request import HTTPRedirectHandler, build_opener
            class SafeRedirect(HTTPRedirectHandler):
                def redirect_request(self,req,fp,code,msg,headers,newurl):
                    from urllib.parse import urlparse
                    if urlparse(newurl).scheme!="https": raise ValueError("Non-HTTPS artifact redirect")
                    return Request(newurl,headers={"Accept":"application/octet-stream"})
            with build_opener(SafeRedirect()).open(Request(API+"/actions/artifacts/"+str(aid)+"/zip",headers=HEADERS),timeout=180) as r:
                data=r.read(350_000_001)
            if len(data)>350_000_000 or digest(data)!=expected: raise ValueError("Source ZIP digest mismatch or oversized")
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                names=[n for n in z.namelist() if Path(n).name=="manifest.json"]
                if len(names)!=1: raise ValueError("Ambiguous source manifest")
                mn=names[0]; m=json.loads(z.read(mn))
                if str(m.get("record_id"))!=rec or m.get("signature")!=rr["signature"] or m.get("total_images")!=total or m.get("requested_range")!=span: raise ValueError("Source identity/range mismatch")
                for row in m.get("images",[]):
                    n=row.get("image_number")
                    if n not in remaining or n in originals or row.get("status")!="retrieved": continue
                    if not span[0]<=n<=span[1]: raise ValueError("Image outside source range")
                    f=row["filename"]
                    if Path(f).name!=f or not re.fullmatch(r"image_\d+\.(jpg|png|tif|webp|gif)",f): raise ValueError("Unsafe image filename")
                    name=str(Path(mn).parent/f)
                    b=z.read(name)
                    if digest(b)!=row.get("sha256") or len(b)!=row.get("bytes"): raise ValueError("Original hash/size mismatch")
                    with Image.open(io.BytesIO(b)) as im:
                        im.load()
                        if im.size!=(row["width"],row["height"]): raise ValueError("Original dimensions mismatch")
                    originals[n]=(b,row,aid)
            sources.append({"artifact_id":aid,"sha256":expected,"range":span,"run_id":meta.get("workflow_run",{}).get("id")})
        except Exception as e:
            failures.append({"artifact_id":aid,"error":str(e)[:300]})
    # A packet may contain fewer than 150; all ready pages in order, max 150.
    selected=sorted(originals)[:150]
    if not selected: print(json.dumps({"status":"no_ready_images","failures":failures})); return
    # Recheck live state and coverage after preparation inputs are recovered.
    cp2,reg2=state()
    if not active(cp2) or str((cp2.get("current") or {}).get("record_id"))!=rec: print("State changed; no publication"); return
    remaining2=expand(reg2["records"][rec].get("unexamined_ranges",[]))-expand((cp2.get("current") or {}).get("blocked_ranges",[]))
    selected=[n for n in selected if n in remaining2]
    if not selected: return
    out=Path("review-packet"); (out/"originals").mkdir(parents=True,exist_ok=True);(out/"views").mkdir(exist_ok=True)
    pages=[]
    for n in selected:
        b,row,aid=originals[n]
        name="originals/"+row["filename"];(out/name).write_bytes(b)
        with Image.open(io.BytesIO(b)) as im:
            v=ImageOps.exif_transpose(im).convert("RGB")
            # Keep full resolution for dense handwriting; bounded display derivative only.
            v.thumbnail((1800,2400),Image.Resampling.LANCZOS)
            canvas=Image.new("RGB",(v.width,v.height+42),"white");canvas.paste(v,(0,42))
            ImageDraw.Draw(canvas).text((12,12),f"PARES {rec} | image {n}",fill="black")
            view=f"views/page_{n:04d}.jpg";canvas.save(out/view,quality=93)
        pages.append({"image_number":n,"original":name,"original_sha256":digest(b),"source_artifact_id":aid,"view":view,"view_sha256":digest((out/view).read_bytes()),"width":row["width"],"height":row["height"],"review_status":"not reviewed"})
    # No claim that the machine has read or interpreted any page.
    doc={"version":8,"record_id":rec,"signature":rr["signature"],"total_images":total,"pages":pages,"page_count":len(pages),"source_artifacts":sources,"failures":failures,"prepared_utc":datetime.now(timezone.utc).isoformat(),"reviewed_images":0,"credit":"Ministerio de Cultura, Archivos Estatales, PARES","note":"Prepared views are derivatives. Use originals for unclear passages. Verify artifact ZIP digest, manifest identity and review cursor before examination."}
    (out/"packet.json").write_text(json.dumps(doc,indent=2)+"\n")
    with open(os.environ["GITHUB_OUTPUT"],"a") as f:
        f.write(f"ready=true\nrecord_id={rec}\nfirst={selected[0]}\nlast={selected[-1]}\ncount={len(selected)}\n")
    print(json.dumps({"record_id":rec,"count":len(selected),"first":selected[0],"last":selected[-1],"failures":failures}))
if __name__=="__main__": main()
