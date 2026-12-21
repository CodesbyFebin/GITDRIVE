#!/usr/bin/env python3
"""Install as root-controlled gitdrive-deploy in PATH of a dedicated SSH deploy user.
Expects a ZIP with server.py at root (or a single top-level dir). Runs fixed operator activation script.
"""
import hashlib, json, os, re, shutil, subprocess, sys, tempfile, zipfile, struct, unicodedata
from pathlib import Path, PurePosixPath
def main():
 if len(sys.argv)!=2 or not re.fullmatch(r"[a-f0-9]{64}",sys.argv[1]):raise ValueError("Expected release SHA-256")
 sha=sys.argv[1];root=Path(os.environ["GITDRIVE_RELEASE_ROOT"]).resolve();root.mkdir(mode=0o700,parents=True,exist_ok=True)
 activate=Path(os.environ["GITDRIVE_ACTIVATE_SCRIPT"])
 if not activate.is_absolute() or not activate.is_file() or activate.is_symlink() or activate.stat().st_mode & 0o022:raise ValueError("Fixed activation script required")
 # Operator must supply a trusted root-owned activation script and dedicated release path.
 with tempfile.TemporaryDirectory(dir=root) as t:
  tmp=Path(t);zpath=tmp/"release.zip";h=hashlib.sha256();n=0
  with zpath.open("wb") as f:
   while b:=sys.stdin.buffer.read(1024*1024):
    n+=len(b)
    if n>512*1024**2:raise ValueError("Archive exceeds limit")
    h.update(b);f.write(b)
  if h.hexdigest()!=sha:raise ValueError("Digest mismatch")
  stage=tmp/"source";stage.mkdir()
  # Preflight the central directory before zipfile creates entry objects.
  with zpath.open("rb") as f:
   f.seek(max(0,n-65557));tail=f.read()
  end=tail.rfind(b"PK\x05\x06")
  if end<0 or len(tail)-end<22:raise ValueError("Invalid ZIP directory")
  _,disk,cdisk,dcount,count,size,offset,comment=struct.unpack_from("<4s4H2LH",tail,end)
  if disk or cdisk or dcount!=count or count>10000 or size>8*1024**2 or end+22+comment!=len(tail) or offset+size!=n-len(tail)+end:raise ValueError("Invalid or unsupported ZIP directory")
  with zipfile.ZipFile(zpath) as z:
   entries=z.infolist()
   if len(entries)>10000 or sum(x.file_size for x in entries)>1024**3:raise ValueError("Archive bounds exceeded")
   seen=set()
   for x in entries:
    parts=x.filename.rstrip("/").split("/")
    mode=x.external_attr>>16 & 0o170000
    key=unicodedata.normalize("NFC","/".join(parts)).casefold()
    if any(p in ("",".","..") or ":" in p or any(ord(c)<32 for c in p) or p.endswith((" ",".")) for p in parts) or "\\" in x.filename or len(parts)>64 or len(x.filename)>1024 or mode not in (0,0o100000,0o040000) or key in seen or (mode==0o040000 and not x.is_dir()) or (x.is_dir() and mode==0o100000):raise ValueError("Unsafe ZIP entry")
    seen.add(key)
    path=stage.joinpath(*parts)
    if x.is_dir():path.mkdir(parents=True,exist_ok=True)
    else:
     path.parent.mkdir(parents=True,exist_ok=True)
     with z.open(x) as src,path.open("xb") as dst:shutil.copyfileobj(src,dst,1024*1024)
  if not (stage/"server.py").is_file():
   children=list(stage.iterdir())
   if len(children)!=1 or not children[0].is_dir() or not (children[0]/"server.py").is_file():raise ValueError("Backend entrypoint missing")
   source=children[0]
  else:source=stage
  dest=root/sha
  if dest.exists():raise ValueError("Release already exists; reconcile")
  os.rename(source,dest)
  # Script must start the real backend, verify /health, and implement rollback itself.
  subprocess.run([str(activate),str(dest),sha],check=True,timeout=90,stdout=sys.stderr)
  print(json.dumps({"sha256":sha,"activated":True}))
if __name__=="__main__":main()
