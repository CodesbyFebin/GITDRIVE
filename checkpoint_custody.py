"""Offline audit extension verification and no-overwrite checkpoint retention."""
import argparse, json, os, re
from pathlib import Path
from jsonutil import strict_json
from proof import canonical,digest,verify_checkpoint

def verify_export(doc,fingerprint,previous=None):
    if not isinstance(doc,dict) or doc.get("schema")!="gitdrive-audit-export/v1":raise ValueError("Invalid audit export")
    prior=verify_checkpoint(previous,fingerprint) if previous is not None else {"count":0,"head":"","time":0}
    end=verify_checkpoint(doc.get("checkpoint"),fingerprint)
    if type(doc.get("from_count")) is not int or doc["from_count"]!=prior["count"] or doc.get("from_head")!=prior["head"]:
        raise ValueError("Export does not extend independently retained checkpoint")
    events=doc.get("events")
    if not isinstance(events,list) or len(events)>500:raise ValueError("Invalid event page")
    head=prior["head"]
    for e in events:
        if not isinstance(e,dict) or set(e)!={"time","action","detail","actor","prev_hash","entry_hash"}:raise ValueError("Invalid audit event")
        if type(e["time"]) is not int or e["time"]<0 or any(not isinstance(e[k],str) or len(e[k])>1000 for k in ("action","detail","actor")) or e["prev_hash"]!=head:raise ValueError("Invalid audit event fields or chain")
        head=digest(canonical({"time":e["time"],"action":e["action"],"detail":e["detail"],"actor":e["actor"],"previous":head}))
        if e["entry_hash"]!=head:raise ValueError("Audit event hash mismatch")
    if end["count"]!=prior["count"]+len(events) or end["head"]!=head or end["time"]<prior["time"]:raise ValueError("Signed endpoint mismatch or clock rollback")
    return end

def read_json(path):
    with Path(path).open("rb") as src:data=src.read(2*1024*1024+1)
    if len(data)>2*1024*1024:raise ValueError("Evidence exceeds 2 MiB")
    return strict_json(data)

def retain(path,receipt):
    # Never overwrite independently held evidence. A partial write is refused on retry.
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    try:
        with os.fdopen(fd,"wb") as out:
            out.write(canonical(receipt)+b"\n");out.flush();os.fsync(out.fileno())
        if os.name!="nt":
            parent=os.open(Path(path).resolve().parent,os.O_RDONLY|getattr(os,"O_DIRECTORY",0))
            try:os.fsync(parent)
            finally:os.close(parent)
    except BaseException:raise

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("export");p.add_argument("--fingerprint",required=True);p.add_argument("--previous");p.add_argument("--out",required=True);a=p.parse_args()
    try:
        doc=read_json(a.export);end=verify_export(doc,a.fingerprint,read_json(a.previous) if a.previous else None);retain(a.out,doc["checkpoint"])
        print(json.dumps({"verified":True,"count":end["count"],"head":end["head"],"more_reported":doc.get("more"),"note":"Signature and chain extension only; no trusted timestamp"},indent=2))
    except (ValueError,OSError) as e:p.exit(1,"Checkpoint refused: "+str(e)+"\n")
if __name__=="__main__":main()
