#!/usr/bin/env python3
"""Install as root-controlled gitdrive-deploy in PATH of a dedicated SSH deploy user.
Expects a ZIP with server.py at root (or a single top-level dir). Runs fixed operator activation script.
"""
import hashlib, json, os, re, shutil, subprocess, sys, tempfile, zipfile
from pathlib import Path, PurePosixPath
def main():
 if len(sys.argv)!=2 or not re.fullmatch(r"[a-f0-9]{64}",sys.argv[1]):raise ValueError("Expected release SHA-256")
 sha=sys.argv[1];root=Path(os.environ["GITDRIVE_RELEASE_ROOT"]).resolve();root.mkdir(mode=0o700,parents=True,exist_ok=True)
 activate=Path(os.environ["GITDRIVE_ACTIVATE_SCRIPT"])
 if not activate.is_absolute() or not activate.is_file():raise ValueError("Fixed activation script required")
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
  with zipfile.ZipFile(zpath) as z:
   entries=z.infolist()
   if len(entries)>10000 or sum(x.file_size for x in entries)>1024**3:raise ValueError("Archive bounds exceeded")
   seen=set()
   for x in entries:
    p=PurePosixPath(x.filename)
    mode=x.external_attr>>16 & 0o170000
    if p.is_absolute() or ".." in p.parts or "\\" in x.filename or mode not in (0,0o100000,0o040000) or p.as_posix() in seen:raise ValueError("Unsafe ZIP entry")
    seen.add(p.as_posix())
   z.extractall(stage)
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
