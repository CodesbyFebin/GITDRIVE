#!/usr/bin/env python3
"""Cross-platform verified, conflict-safe pull; never deletes or pushes."""
from hashutil import file_digest
import argparse, hashlib, json, os, re, sys, tempfile, time, urllib.request, urllib.parse
from pathlib import Path
class NoRedirect(urllib.request.HTTPRedirectHandler):
 def redirect_request(self,*a,**k):return None
def digest(p):
 with p.open("rb") as f:return file_digest(f,"sha256").hexdigest()
def safe_name(name):
 if not isinstance(name,str) or not name or name in (".","..") or name.endswith((" ",".")) or re.search(r'[\\/:*?"<>|\x00-\x1f]',name) or re.fullmatch(r"(?i)(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?",name) or name.casefold()==".gitdrive-sync.json":raise ValueError("Unsafe remote filename")
 return name
def safe_path(root,parts):
 p=root
 for name in parts:
  p=p/safe_name(name)
  if p.is_symlink() or (hasattr(p,"is_junction") and p.is_junction()):raise ValueError("Symlink or junction refused")
  if not p.resolve().is_relative_to(root):raise ValueError("Path escapes sync folder")
 return p
def pull(url,token,root):
 u=urllib.parse.urlsplit(url)
 if (u.scheme!="https" and not (u.scheme=="http" and u.hostname in ("127.0.0.1","localhost","::1"))) or not u.hostname or u.username or u.password or u.query or u.fragment:raise ValueError("Use an HTTPS workspace or localhost")
 if not token:raise ValueError("Set GITDRIVE_READ_TOKEN")
 root=Path(root).absolute()
 if root.is_symlink():raise ValueError("Sync root may not be a symlink")
 root.mkdir(parents=True,exist_ok=True);root=root.resolve()
 base=url.rstrip("/");opener=urllib.request.build_opener(NoRedirect())
 def req(path):return opener.open(urllib.request.Request(base+path,headers={"Authorization":"Bearer "+token}),timeout=30)
 with req("/api/state") as r:
  raw=r.read(16*1024**2+1)
  if len(raw)>16*1024**2:raise ValueError("Workspace inventory exceeds sync limit")
  files=json.loads(raw)["files"]
 index={x["id"]:x for x in files};target=root/".gitdrive-sync.json"
 if target.is_symlink() or not target.resolve().is_relative_to(root):raise ValueError("Unsafe sync state")
 if target.exists() and (not target.is_file() or target.stat().st_size>16*1024**2):raise ValueError("Sync state exceeds size limit or is not a regular file")
 old=json.loads(target.read_text("utf-8")) if target.exists() else {}
 if not isinstance(old,dict) or any(not isinstance(k,str) or not isinstance(v,str) or not re.fullmatch(r"[a-f0-9]{64}",v) for k,v in old.items()):raise ValueError("Invalid sync state")
 result={"downloaded":0,"unchanged":0,"conflicts":[],"errors":[],"not_deleted":[]};new=dict(old);seen=set();logical=set()
 for x in files:
  if x["kind"]!="file":continue
  try:
   id=x["id"];sha=x["sha256"];sz=x["size"]
   if not re.fullmatch(r"[a-f0-9]{32}",id) or not re.fullmatch(r"[a-f0-9]{64}",sha) or type(sz)!=int or not 0<=sz<=512*1024**2:raise ValueError("Unsafe inventory record")
   parts=[x["name"]];ancestors={id};p=x["parent"]
   while p:
    if p in ancestors or len(parts)>100 or p not in index or index[p]["kind"]!="folder":raise ValueError("Invalid directory graph")
    ancestors.add(p);parts.insert(0,index[p]["name"]);p=index[p]["parent"]
   rel="/".join(parts);dest=safe_path(root,parts)
   if rel.casefold() in logical:raise ValueError("Case-insensitive path collision")
   logical.add(rel.casefold());seen.add(rel)
   current=None
   if dest.exists():
    if not dest.is_file():raise ValueError("Target is not a regular file")
    current=digest(dest)
    if current==sha:result["unchanged"]+=1;new[rel]=sha;continue
    if old.get(rel)!=current:result["conflicts"].append(rel);continue
   dest.parent.mkdir(parents=True,exist_ok=True);safe_path(root,parts)
   temp=None
   try:
    with tempfile.NamedTemporaryFile(dir=dest.parent,delete=False) as f:
     temp=Path(f.name);total=0;h=hashlib.sha256()
     with req("/api/files/"+id+"/download") as r:
      while b:=r.read(1024*1024):
       total+=len(b)
       if total>sz:raise ValueError("Size exceeds authenticated inventory")
       h.update(b);f.write(b)
     if total!=sz or h.hexdigest()!=sha:raise ValueError("Downloaded bytes failed SHA-256")
     f.flush();os.fsync(f.fileno())
    safe_path(root,parts)
    # Recheck immediately before replacement to preserve concurrent local edits.
    if (digest(dest) if dest.is_file() else None)!=current or (dest.exists() and not dest.is_file()):result["conflicts"].append(rel);continue
    if current is None:
     # Atomic exclusive creation: do not replace an untracked file.
     try:os.link(temp,dest)
     except FileExistsError:result["conflicts"].append(rel);continue
    else:os.replace(temp,dest)
    new[rel]=sha;result["downloaded"]+=1
   finally:
    if temp:temp.unlink(missing_ok=True)
  except (OSError,ValueError,KeyError,TypeError) as e:result["errors"].append({"name":str(x.get("name","?"))[:180],"error":str(e)[:200]})
 result["not_deleted"]=sorted(set(old)-seen)
 with tempfile.NamedTemporaryFile(dir=root,delete=False,mode="w",encoding="utf-8") as f:
  json.dump(new,f,sort_keys=True);tmp=Path(f.name)
 try:os.replace(tmp,target)
 finally:tmp.unlink(missing_ok=True)
 return result
def main():
 p=argparse.ArgumentParser();p.add_argument("url");p.add_argument("directory");p.add_argument("--watch",type=int,default=0,help="Poll every N seconds (min 30)");a=p.parse_args()
 if a.watch and a.watch<30:p.error("Minimum interval is 30 seconds")
 while True:
  try:r=pull(a.url,os.getenv("GITDRIVE_READ_TOKEN"),a.directory);print(json.dumps(r,ensure_ascii=False),flush=True)
  except (OSError,ValueError,KeyError) as e:print(json.dumps({"error":str(e)}),file=sys.stderr);sys.exit(1)
  if not a.watch:sys.exit(2 if r["errors"] or r["conflicts"] else 0)
  time.sleep(a.watch)
if __name__=="__main__":main()
