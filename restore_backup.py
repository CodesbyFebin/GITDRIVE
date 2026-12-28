#!/usr/bin/env python3
"""Offline restore of the exact checksum-verified backup into a NEW directory."""
from jsonutil import strict_json
import argparse, ctypes, errno, hashlib, json, os, re, shutil, sqlite3, stat, struct, sys, tempfile, zipfile
from pathlib import Path

DIGEST = re.compile(r"[a-f0-9]{64}")
MAX_BLOBS = 20000
MAX_ENTRIES = MAX_BLOBS + 3

def zip_entry_count(f, length):
    """Bound ZIP/ZIP64 central directory before ZipFile allocates entry objects."""
    f.seek(max(0, length-65557));tail=f.read()
    pos=tail.rfind(b"PK\x05\x06")
    if pos<0 or len(tail)-pos<22:raise ValueError("Invalid ZIP end record")
    end=length-len(tail)+pos
    _,disk,cdisk,dcount,count,size,offset,comment=struct.unpack_from("<4s4H2LH",tail,pos)
    if disk or cdisk or pos+22+comment!=len(tail):raise ValueError("Invalid or multi-disk ZIP")
    marker=end
    if end>=20:
        f.seek(end-20);locator=f.read(20)
        if locator[:4]==b"PK\x06\x07":
            _,ldisk,record,disks=struct.unpack("<4sLQL",locator)
            if ldisk or disks!=1 or record+56!=end-20:raise ValueError("Invalid ZIP64 locator")
            f.seek(record);data=f.read(56)
            if len(data)!=56:raise ValueError("Truncated ZIP64 end record")
            sig,recsize,_,_,disk64,cdisk64,dcount64,count64,size64,offset64=struct.unpack("<4sQ2H2L4Q",data)
            if sig!=b"PK\x06\x06" or recsize!=44 or disk64 or cdisk64:raise ValueError("Invalid ZIP64 directory")
            for old,new,sentinel in ((dcount,dcount64,65535),(count,count64,65535),(size,size64,0xffffffff),(offset,offset64,0xffffffff)):
                if old!=sentinel and old!=new:raise ValueError("Conflicting ZIP64 metadata")
            dcount,count,size,offset=dcount64,count64,size64,offset64;marker=record
    if dcount!=count or count>MAX_ENTRIES or size>8*1024**2 or offset+size!=marker:
        raise ValueError("ZIP directory bounds or entry count invalid")
    return count

def publish_restore(source,destination):
    """Use a platform-native atomic no-replace directory rename, or fail closed."""
    if os.name=="nt":
        os.rename(source,destination)  # Windows refuses an existing target.
        return
    libc=ctypes.CDLL(None,use_errno=True)
    src,dst=os.fsencode(source),os.fsencode(destination)
    if sys.platform.startswith("linux") and hasattr(libc,"renameat2"):
        fn=libc.renameat2;fn.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint];fn.restype=ctypes.c_int
        result=fn(-100,src,-100,dst,1)  # RENAME_NOREPLACE
    elif sys.platform=="darwin" and hasattr(libc,"renamex_np"):
        fn=libc.renamex_np;fn.argtypes=[ctypes.c_char_p,ctypes.c_char_p,ctypes.c_uint];fn.restype=ctypes.c_int
        result=fn(src,dst,4)  # RENAME_EXCL
    else:raise ValueError("Atomic no-replace restore is unsupported on this platform")
    if result:
        n=ctypes.get_errno()
        if n in (errno.ENOSYS,errno.EINVAL,errno.EOPNOTSUPP):raise ValueError("Filesystem does not support atomic no-replace restore")
        raise OSError(n,os.strerror(n),destination)

def restore(archive,destination,expected_sha256=None):
    if not isinstance(expected_sha256,str) or not DIGEST.fullmatch(expected_sha256):raise ValueError("Separately trusted backup SHA-256 is required")
    requested=Path(destination)
    if not requested.name:raise ValueError("Destination must be a new directory")
    # Resolve the parent only. A dangling destination symlink is still occupied.
    dst=requested.parent.resolve()/requested.name
    if os.path.lexists(dst):raise ValueError("Destination must not exist; restore to a new directory")
    dst.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dst.parent) as tmp:
        tmp=Path(tmp);work=tmp/"restored";work.mkdir(mode=0o700);(work/"blobs").mkdir(mode=0o700)
        # Copy and hash the same input stream into a private snapshot. Neither a
        # replaced pathname nor an in-place mutation can substitute parsed bytes.
        with tempfile.TemporaryFile(dir=tmp) as snapshot:
            fd=os.open(archive,os.O_RDONLY|getattr(os,"O_NONBLOCK",0)|getattr(os,"O_BINARY",0))
            with os.fdopen(fd,"rb") as source:
                info=os.fstat(source.fileno())
                if not stat.S_ISREG(info.st_mode):raise ValueError("Backup source must be a regular file")
                if shutil.disk_usage(tmp).free<info.st_size+1024**2:raise ValueError("Insufficient space for verified archive snapshot")
                h=hashlib.sha256();length=0
                while block:=source.read(1024**2):
                    length+=len(block)
                    if length>info.st_size:raise ValueError("Backup changed while reading")
                    h.update(block);snapshot.write(block)
                if length!=info.st_size or h.hexdigest()!=expected_sha256:raise ValueError("Trusted archive SHA-256 mismatch")
            snapshot.flush();count=zip_entry_count(snapshot,length);snapshot.seek(0)
            with zipfile.ZipFile(snapshot) as z:
                infos=z.infolist()
                if len(infos)!=count or len(infos)>MAX_ENTRIES or len(set(z.namelist()))!=len(infos):raise ValueError("Invalid or duplicate archive entries")
                if z.getinfo("manifest.json").file_size>8*1024**2:raise ValueError("Manifest too large")
                m=strict_json(z.read("manifest.json"))
                if not isinstance(m,dict) or m.get("schema")!="gitdrive-backup/v1":raise ValueError("Unknown backup schema")
                for field in ("database_sha256","public_key_fingerprint"):
                    if not isinstance(m.get(field),str) or not DIGEST.fullmatch(m[field]):raise ValueError("Invalid manifest digest")
                blobs=m.get("blobs");names=set();total=0
                if not isinstance(blobs,list) or len(blobs)>MAX_BLOBS:raise ValueError("Invalid blob inventory")
                for b in blobs:
                    if not isinstance(b,dict) or not isinstance(b.get("id"),str) or not DIGEST.fullmatch(b["id"]) or b["id"] in names or type(b.get("size")) is not int or b["size"]<0:raise ValueError("Invalid blob record")
                    names.add(b["id"]);total+=b["size"]
                if set(z.namelist())!={"manifest.json","drive.sqlite3","signing-public.pem"}|{"blobs/"+x for x in names}:raise ValueError("Unexpected archive entries")
                dbinfo=z.getinfo("drive.sqlite3")
                if dbinfo.file_size>1024**3:raise ValueError("Database exceeds restore limit")
                key_info=z.getinfo("signing-public.pem")
                if key_info.file_size>4096:raise ValueError("Invalid public key size")
                if shutil.disk_usage(tmp).free<total+dbinfo.file_size+key_info.file_size+1024**2:raise ValueError("Insufficient space for extraction")
                def copy_verified(entry,path,expected,size):
                    inf=z.getinfo(entry)
                    if inf.file_size!=size:raise ValueError("Incorrect size: "+entry)
                    h=hashlib.sha256();written=0
                    with z.open(inf) as source,path.open("xb") as out:
                        while block:=source.read(1024**2):
                            written+=len(block)
                            if written>size:raise ValueError("Oversized entry")
                            h.update(block);out.write(block)
                        out.flush();os.fsync(out.fileno())
                    path.chmod(0o600)
                    if h.hexdigest()!=expected or written!=size:raise ValueError("Checksum mismatch: "+entry)
                copy_verified("drive.sqlite3",work/"drive.sqlite3",m["database_sha256"],dbinfo.file_size)
                for b in blobs:copy_verified("blobs/"+b["id"],work/"blobs"/b["id"],b["id"],b["size"])
                copy_verified("signing-public.pem",work/"restored-signing-public.pem",m["public_key_fingerprint"],key_info.file_size)
        c=sqlite3.connect((work/"drive.sqlite3").as_uri()+"?mode=ro",uri=True)
        try:
            c.execute("PRAGMA trusted_schema=OFF");c.execute("PRAGMA query_only=ON")
            if c.execute("PRAGMA integrity_check").fetchone()[0]!="ok":raise ValueError("SQLite integrity failed")
            if c.execute("PRAGMA foreign_key_check").fetchone():raise ValueError("SQLite foreign keys failed")
            if c.execute("SELECT COUNT(*) FROM blobs").fetchone()[0]!=len(blobs):raise ValueError("Database blob count differs")
            actual={row[0]:row[1] for row in c.execute("SELECT id,size FROM blobs")}
            if actual!={x["id"]:x["size"] for x in blobs}:raise ValueError("Database blob inventory differs")
        finally:c.close()
        publish_restore(work,dst)
    return {"restored":True,"path":str(dst),"blobs":len(blobs),"previous_signing_key":m["public_key_fingerprint"],"note":"Signing private key not included; reinstall protected original key separately or generate a new identity on startup."}
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("archive");p.add_argument("destination");p.add_argument("--sha256",required=True,help="Trusted checksum from separately retained backup record");a=p.parse_args()
    try:print(json.dumps(restore(a.archive,a.destination,a.sha256),indent=2))
    except Exception as e:p.exit(1,"Restore refused: "+str(e)+"\n")
