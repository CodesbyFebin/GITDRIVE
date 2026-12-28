"""Offline exact-byte content-addressed blob recovery; preserve database metadata."""
import argparse, hashlib, os, pathlib, re, tempfile
from hashutil import file_digest

def repair(data,digest,source):
    import server as S
    if not re.fullmatch(r"[a-f0-9]{64}",digest):raise ValueError("Expected SHA-256")
    data=pathlib.Path(data).resolve()
    if not (data/"drive.sqlite3").is_file() or not (data/"blobs").is_dir():raise ValueError("Existing DRIVE_DATA required")
    S.DATA=data;owner=S.lock_data()
    try:
        with S.db() as c:
            r=c.execute("SELECT size FROM blobs WHERE id=?",(digest,)).fetchone()
            if not r:raise ValueError("No matching blob record")
            size=r["size"]
        dest=data/"blobs"/digest
        if dest.is_symlink() or (dest.exists() and not dest.is_file()):raise ValueError("Unsafe destination")
        if dest.is_file() and dest.stat().st_size==size:
            with dest.open("rb") as f:
                if file_digest(f,"sha256").hexdigest()==digest:return "already verified"
        if not pathlib.Path(source).is_file() or pathlib.Path(source).is_symlink():raise ValueError("Regular recovery source required")
        fd,tmp=tempfile.mkstemp(prefix=".repair-",dir=data/"blobs")
        try:
            total=0;h=hashlib.sha256()
            with os.fdopen(fd,"wb") as out,pathlib.Path(source).open("rb") as inp:
                while chunk:=inp.read(1024*1024):
                    total+=len(chunk)
                    if total>size:raise ValueError("Recovery size mismatch")
                    h.update(chunk);out.write(chunk)
                if total!=size or h.hexdigest()!=digest:raise ValueError("Recovery bytes do not match stored digest")
                out.flush();os.fsync(out.fileno())
            os.replace(tmp,dest);S.fsync_dir(dest.parent)
            return "repaired and verified"
        finally:pathlib.Path(tmp).unlink(missing_ok=True)
    finally:owner.close()

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--data",required=True);p.add_argument("--sha256",required=True);p.add_argument("source");a=p.parse_args()
    try:print(repair(a.data,a.sha256,a.source))
    except (RuntimeError,ValueError,OSError) as e:p.exit(1,"Recovery refused: "+str(e)+"\n")
if __name__=="__main__":main()
