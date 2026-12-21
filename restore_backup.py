#!/usr/bin/env python3
"""Offline restore into a NEW directory. Never overwrites existing workspace data."""
from hashutil import file_digest
import hashlib, json, zipfile, sqlite3, tempfile, shutil, os, re, argparse
from pathlib import Path
def restore(archive,destination,expected_sha256=None):
    if not isinstance(expected_sha256,str) or not re.fullmatch(r"[a-f0-9]{64}",expected_sha256):raise ValueError("Separately trusted backup SHA-256 is required")
    with open(archive,"rb") as source:actual=file_digest(source,"sha256").hexdigest()
    if actual!=expected_sha256:raise ValueError("Trusted archive SHA-256 mismatch")
    dst=Path(destination).resolve()
    if dst.exists():raise ValueError("Destination must not exist; restore to a new directory")
    dst.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dst.parent) as work:
        work=Path(work)/"restored";work.mkdir(mode=0o700);(work/"blobs").mkdir(mode=0o700)
        with zipfile.ZipFile(archive) as z:
            infos=z.infolist()
            if len(infos)>20003 or len(set(z.namelist()))!=len(infos):raise ValueError("Too many/duplicate archive entries")
            if z.getinfo("manifest.json").file_size>8*1024**2:raise ValueError("Manifest too large")
            m=json.loads(z.read("manifest.json"))
            if m.get("schema")!="gitdrive-backup/v1":raise ValueError("Unknown backup schema")
            blobs=m["blobs"];names=set();total=0
            if len(blobs)>20000:raise ValueError("Too many blobs")
            for b in blobs:
                if not re.fullmatch(r"[a-f0-9]{64}",b["id"]) or b["id"] in names or type(b["size"]) is not int or b["size"]<0:raise ValueError("Invalid blob record")
                names.add(b["id"]);total+=b["size"]
            if set(z.namelist())!={"manifest.json","drive.sqlite3","signing-public.pem"}|{"blobs/"+x for x in names}:raise ValueError("Unexpected archive entries")
            dbinfo=z.getinfo("drive.sqlite3")
            if dbinfo.file_size>1024**3:raise ValueError("Database exceeds restore limit")
            if shutil.disk_usage(dst.parent).free<total+dbinfo.file_size+1024**2:raise ValueError("Insufficient space")
            def copy_verified(entry,path,expected,size):
                inf=z.getinfo(entry)
                if inf.file_size!=size:raise ValueError("Incorrect size: "+entry)
                h=hashlib.sha256();written=0
                with z.open(inf) as source,path.open("wb") as out:
                    while block:=source.read(1024**2):
                        written+=len(block)
                        if written>size:raise ValueError("Oversized entry")
                        h.update(block);out.write(block)
                path.chmod(0o600)
                if h.hexdigest()!=expected or written!=size:raise ValueError("Checksum mismatch: "+entry)
            copy_verified("drive.sqlite3",work/"drive.sqlite3",m["database_sha256"],dbinfo.file_size)
            for b in blobs:copy_verified("blobs/"+b["id"],work/"blobs"/b["id"],b["id"],b["size"])
            key_info=z.getinfo("signing-public.pem")
            if key_info.file_size>4096:raise ValueError("Invalid public key size")
            copy_verified("signing-public.pem",work/"restored-signing-public.pem",m["public_key_fingerprint"],key_info.file_size)
        c=sqlite3.connect(work/"drive.sqlite3")
        try:
            if c.execute("PRAGMA integrity_check").fetchone()[0]!="ok":raise ValueError("SQLite integrity failed")
            if c.execute("PRAGMA foreign_key_check").fetchone():raise ValueError("SQLite foreign keys failed")
            actual={row[0]:row[1] for row in c.execute("SELECT id,size FROM blobs")}
            if actual!={x["id"]:x["size"] for x in blobs}:raise ValueError("Database blob inventory differs")
        finally:c.close()
        if dst.exists() or dst.is_symlink():raise ValueError("Destination appeared during restore")
        os.rename(work,dst)
    return {"restored":True,"path":str(dst),"blobs":len(blobs),"previous_signing_key":m["public_key_fingerprint"],"note":"Signing private key not included; reinstall protected original key separately or generate a new identity on startup."}
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("archive");p.add_argument("destination");p.add_argument("--sha256",required=True,help="Trusted checksum from separately retained backup record");a=p.parse_args()
    try:print(json.dumps(restore(a.archive,a.destination,a.sha256),indent=2))
    except Exception as e:p.exit(1,"Restore refused: "+str(e)+"\n")
