"""Bounded OCI Distribution API backed by the workspace's content-addressed store."""
import base64, hashlib, hmac, json, os, re, shutil, tempfile, urllib.parse
from pathlib import Path
S=None
REPO=r"[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*"
DIG=r"sha256:[a-f0-9]{64}"
TAG=r"[\w][\w.-]{0,127}"
LIMIT=64*1024**2
MAX_METADATA=25000
MANIFEST_TYPES={"application/vnd.oci.image.manifest.v1+json","application/vnd.docker.distribution.manifest.v2+json","application/vnd.oci.image.index.v1+json","application/vnd.docker.distribution.manifest.list.v2+json"}
SCHEMA="""
CREATE TABLE IF NOT EXISTS oci_blobs(repo TEXT NOT NULL,blob TEXT NOT NULL REFERENCES blobs(id),PRIMARY KEY(repo,blob));
CREATE TABLE IF NOT EXISTS oci_manifests(repo TEXT NOT NULL,blob TEXT NOT NULL REFERENCES blobs(id),media TEXT NOT NULL,PRIMARY KEY(repo,blob));
CREATE TABLE IF NOT EXISTS oci_tags(repo TEXT NOT NULL,tag TEXT NOT NULL,blob TEXT NOT NULL,PRIMARY KEY(repo,tag),FOREIGN KEY(repo,blob) REFERENCES oci_manifests(repo,blob));
CREATE TABLE IF NOT EXISTS oci_uploads(id TEXT PRIMARY KEY,repo TEXT NOT NULL,size INTEGER NOT NULL,updated INTEGER NOT NULL);
"""
def init(server,c):
 global S,MAX_METADATA
 MAX_METADATA=int(os.getenv("OCI_MAX_METADATA","25000"))
 if not 1<=MAX_METADATA<=250000:raise ValueError("OCI_MAX_METADATA must be 1..250000")
 S=server;c.executescript(SCHEMA)
 # Incomplete registry uploads are intentionally aborted across restarts.
 c.execute("DELETE FROM oci_uploads")
 p=S.DATA/"oci-uploads";p.mkdir(mode=0o700,exist_ok=True)
 for f in p.iterdir():
  if f.is_file():f.unlink()
def config():
 a,b=os.getenv("OCI_PULL_TOKEN",""),os.getenv("OCI_PUSH_TOKEN","")
 return {"pull":len(a)>=24 or len(b)>=24,"push":len(b)>=24,"max_blob_bytes":LIMIT,"max_metadata_rows":MAX_METADATA}
def auth(h,write):
 a,b=os.getenv("OCI_PULL_TOKEN",""),os.getenv("OCI_PUSH_TOKEN","")
 raw=h.headers.get("Authorization","");token=""
 try:
  if raw.startswith("Basic "):
   user,token=base64.b64decode(raw[6:],validate=True).decode().split(":",1)
   if user!="gitdrive":token=""
  elif raw.startswith("Bearer "):token=raw[7:]
 except (ValueError,UnicodeError):pass
 return len(token)<=512 and any(len(x)>=24 and hmac.compare_digest(x.encode(),token.encode()) for x in ([b] if write else [a,b]))
def response(h,code,body=b"",headers=None,ctype="application/octet-stream"):
 h.respond(code,body,{"Docker-Distribution-Api-Version":"registry/2.0",**(headers or {})},ctype)
def error(h,status,code,msg,extra=None):
 response(h,status,{"errors":[{"code":code,"message":msg}]},extra,"application/json")
def digest(x):
 if not isinstance(x,str) or not re.fullmatch(DIG,x):S.fail(400,"Invalid SHA-256 digest")
 return x[7:]
def location(repo,id):return "/v2/"+repo+"/blobs/uploads/"+id
def upload_headers(repo,id,n):
 return {"Location":location(repo,id),"Docker-Upload-UUID":id,"Range":"0-"+str(max(0,n-1))}
def read(h,maxsize):
 if h.headers.get("Content-Length") is None and not h.headers.get("Transfer-Encoding"):return b""
 return h.body(maxsize)
def send_blob(h,path,sha,media):
 if not path.is_file():S.fail(500,"Stored registry bytes unavailable")
 h.send_response(200);h.headers_common();h.send_header("Docker-Distribution-Api-Version","registry/2.0");h.send_header("Docker-Content-Digest","sha256:"+sha);h.send_header("Content-Type",media);h.send_header("Content-Length",str(path.stat().st_size));h.send_header("Cache-Control","no-store");h.send_header("Connection","close");h.end_headers()
 if h.command!="HEAD":
  with path.open("rb") as f:shutil.copyfileobj(f,h.wfile,1024*1024)
def metadata_capacity(c,needed):
 # Deduplicated content still consumes repository, manifest and tag metadata.
 # Only net new rows consume capacity; idempotent repeats remain available.
 if needed and sum(c.execute("SELECT COUNT(*) FROM "+table).fetchone()[0] for table in ("oci_blobs","oci_manifests","oci_tags"))+needed>MAX_METADATA:
  S.fail(429,"OCI metadata capacity exceeded")
def blob_link_capacity(c,repo,sha):
 metadata_capacity(c,int(not c.execute("SELECT 1 FROM oci_blobs WHERE repo=? AND blob=?",(repo,sha)).fetchone()))
def put_bytes(c,b,sha):
 S.free_space(len(b))
 if not c.execute("SELECT 1 FROM blobs WHERE id=?",(sha,)).fetchone():S.space(c,len(b))
 with tempfile.NamedTemporaryFile(dir=S.DATA/"tmp",delete=False) as f:f.write(b);tmp=Path(f.name)
 try:S.store(c,tmp,sha,len(b))
 finally:tmp.unlink(missing_ok=True)
def registry(h,p,q,m):
 if not auth(h,m not in ("GET","HEAD") or "/blobs/uploads/" in p):return error(h,401,"UNAUTHORIZED","Registry token required",{"WWW-Authenticate":'Basic realm="GitDrive OCI"'})
 try:
  if p in ("/v2","/v2/") and m in ("GET","HEAD"):return response(h,200,b"{}",ctype="application/octet-stream")
  if len(p)>512:return error(h,400,"NAME_INVALID","Invalid repository")
  a=re.fullmatch(r"/v2/("+REPO+r")/(blobs/uploads(?:/([a-f0-9]{32}))?/?|blobs/("+DIG+r")|manifests/("+DIG+r"|"+TAG+r")|tags/list)",p,re.ASCII)
  if not a:return error(h,404,"NAME_UNKNOWN","Unsupported registry path")
  repo,route,upload,blob,manifest=a.groups()
  with S.LOCK,S.db() as c:
   if route=="tags/list" and m=="GET":
    raw=q.get("n",["100"])
    last=q.get("last",[""])
    if len(raw)!=1 or not re.fullmatch(r"[0-9]{1,4}",raw[0]) or not 1<=int(raw[0])<=1000 or len(last)!=1 or (last[0] and not re.fullmatch(TAG,last[0],re.ASCII)):return error(h,400,"TAG_INVALID","Invalid tag pagination")
    n=int(raw[0]);tags=[r[0] for r in c.execute("SELECT tag FROM oci_tags WHERE repo=? AND tag>? ORDER BY tag LIMIT ?",(repo,last[0],n+1))]
    headers={"Link":'</v2/'+repo+'/tags/list?'+urllib.parse.urlencode({"n":n,"last":tags[n-1]})+'>; rel="next"'} if len(tags)>n else {}
    return response(h,200,{"name":repo,"tags":tags[:n]},headers,ctype="application/json")
   if blob and m in ("GET","HEAD"):
    d=digest(blob)
    if not c.execute("SELECT 1 FROM oci_blobs WHERE repo=? AND blob=?",(repo,d)).fetchone():return error(h,404,"BLOB_UNKNOWN","Blob not found")
    return send_blob(h,S.checked_blob(c,d),d,"application/octet-stream")
   if route.startswith("blobs/uploads"):
    if not upload and m=="POST":
     # Standard monolithic upload: actual bytes and digest, or empty resumable start.
     b=read(h,LIMIT)
     if "digest" in q:
      if len(q["digest"])!=1:return error(h,400,"DIGEST_INVALID","Exactly one digest is required")
      d=digest(q["digest"][0])
      if hashlib.sha256(b).hexdigest()!=d:return error(h,400,"DIGEST_INVALID","Digest does not match uploaded bytes")
      blob_link_capacity(c,repo,d);put_bytes(c,b,d);c.execute("INSERT OR IGNORE INTO oci_blobs VALUES(?,?)",(repo,d));S.audit(c,"oci.blob",repo+" sha256:"+d);c.commit()
      return response(h,201,headers={"Location":"/v2/"+repo+"/blobs/sha256:"+d,"Docker-Content-Digest":"sha256:"+d})
     if b:return error(h,400,"BLOB_UPLOAD_INVALID","Resumable POST must have an empty body; use monolithic digest or PATCH")
     if c.execute("SELECT COUNT(*) FROM oci_uploads").fetchone()[0]>=64:S.fail(429,"Too many pending uploads")
     i=S.uid();(S.DATA/"oci-uploads"/i).touch(mode=0o600)
     c.execute("INSERT INTO oci_uploads VALUES(?,?,0,?)",(i,repo,S.now()));c.commit()
     # Cross-repository mount is not supported; clients may upload bytes.
     return response(h,202,headers=upload_headers(repo,i,0))
    r=c.execute("SELECT * FROM oci_uploads WHERE id=? AND repo=?",(upload,repo)).fetchone()
    if not r:return error(h,404,"BLOB_UPLOAD_UNKNOWN","Upload not found")
    f=S.DATA/"oci-uploads"/upload;n=r["size"]
    if m=="GET":return response(h,204,headers=upload_headers(repo,upload,n))
    if m=="DELETE":c.execute("DELETE FROM oci_uploads WHERE id=?",(upload,));c.commit();f.unlink(missing_ok=True);return response(h,204)
    if m not in ("PATCH","PUT"):S.fail(405,"Unsupported upload method")
    if not f.is_file() or f.stat().st_size<n:return error(h,409,"BLOB_UPLOAD_INVALID","Stored upload is incomplete; cancel and retry")
    b=read(h,LIMIT-n)
    cr=h.headers.get("Content-Range")
    if cr and cr!=f"{n}-{n+len(b)-1}":return error(h,416,"RANGE_INVALID","Unexpected upload offset",upload_headers(repo,upload,n))
    if m=="PUT":
     if len(q.get("digest",[]))!=1:return error(h,400,"DIGEST_INVALID","Exactly one digest is required")
     sha=digest(q["digest"][0]);blob_link_capacity(c,repo,sha)
     with f.open("rb") as stream:
      hasher=hashlib.sha256()
      left=n
      while left:
       chunk=stream.read(min(1024*1024,left));hasher.update(chunk);left-=len(chunk)
     hasher.update(b)
     if hasher.hexdigest()!=sha:return error(h,400,"DIGEST_INVALID","Digest does not match uploaded bytes")
    S.space(c,len(b));S.free_space(len(b))
    with f.open("r+b") as stream:stream.truncate(n);stream.seek(n);stream.write(b);stream.flush();os.fsync(stream.fileno())
    n+=len(b);c.execute("UPDATE oci_uploads SET size=?,updated=? WHERE id=?",(n,S.now(),upload))
    if m=="PATCH":c.commit();return response(h,202,headers=upload_headers(repo,upload,n))
    # Preserve resumable bytes until database acknowledgement is committed.
    S.free_space(n)
    with tempfile.NamedTemporaryFile(dir=S.DATA/"tmp",delete=False) as target:
     tmp=Path(target.name)
     with f.open("rb") as src:shutil.copyfileobj(src,target,1024*1024)
    try:S.store(c,tmp,sha,n)
    finally:tmp.unlink(missing_ok=True)
    c.execute("INSERT OR IGNORE INTO oci_blobs VALUES(?,?)",(repo,sha));c.execute("DELETE FROM oci_uploads WHERE id=?",(upload,))
    S.audit(c,"oci.blob",repo+" sha256:"+sha);c.commit();f.unlink(missing_ok=True)
    return response(h,201,headers={"Location":"/v2/"+repo+"/blobs/sha256:"+sha,"Docker-Content-Digest":"sha256:"+sha})
   if manifest:
    if m in ("GET","HEAD"):
     if manifest.startswith("sha256:"):r=c.execute("SELECT blob,media FROM oci_manifests WHERE repo=? AND blob=?",(repo,digest(manifest))).fetchone()
     else:r=c.execute("SELECT m.blob,m.media FROM oci_tags t JOIN oci_manifests m USING(repo,blob) WHERE t.repo=? AND t.tag=?",(repo,manifest)).fetchone()
     if not r:return error(h,404,"MANIFEST_UNKNOWN","Manifest not found")
     return send_blob(h,S.checked_blob(c,r[0]),r[0],r[1])
    if m=="PUT":
     b=read(h,1024*1024);sha=hashlib.sha256(b).hexdigest()
     if manifest.startswith("sha256:") and digest(manifest)!=sha:return error(h,400,"DIGEST_INVALID","Manifest digest mismatch")
     try:
      obj=S.strict_json(b);media=obj.get("mediaType",h.headers.get("Content-Type","").split(";")[0])
      if obj.get("schemaVersion")!=2 or media not in MANIFEST_TYPES:raise ValueError()
      index=media.endswith("index.v1+json") or media.endswith("list.v2+json")
      refs=obj["manifests"] if index else [obj["config"]]+obj["layers"]
      if not isinstance(refs,list) or len(refs)>1024:raise ValueError()
      for ref in refs:
       d=digest(ref["digest"]);sz=ref["size"]
       if type(sz)!=int or sz<0:raise ValueError()
       table="oci_manifests" if index else "oci_blobs"
       r=c.execute(f"SELECT b.size FROM {table} m JOIN blobs b ON m.blob=b.id WHERE m.repo=? AND m.blob=?",(repo,d)).fetchone()
       if not r or r[0]!=sz:return error(h,400,"MANIFEST_BLOB_UNKNOWN","Referenced descriptor missing or size differs")
     except (ValueError,KeyError,AttributeError,TypeError,UnicodeError,RecursionError):return error(h,400,"MANIFEST_INVALID","Invalid manifest or descriptor")
     prior=c.execute("SELECT media FROM oci_manifests WHERE repo=? AND blob=?",(repo,sha)).fetchone()
     if prior and prior[0]!=media:return error(h,409,"MANIFEST_INVALID","Digest is already registered with a different media type")
     new_tag=not manifest.startswith("sha256:") and not c.execute("SELECT 1 FROM oci_tags WHERE repo=? AND tag=?",(repo,manifest)).fetchone()
     metadata_capacity(c,int(not prior)+int(new_tag))
     put_bytes(c,b,sha);c.execute("INSERT OR IGNORE INTO oci_manifests VALUES(?,?,?)",(repo,sha,media))
     if not manifest.startswith("sha256:"):c.execute("INSERT INTO oci_tags VALUES(?,?,?) ON CONFLICT(repo,tag) DO UPDATE SET blob=excluded.blob",(repo,manifest,sha))
     S.audit(c,"oci.manifest",repo+" sha256:"+sha);c.commit()
     return response(h,201,headers={"Location":"/v2/"+repo+"/manifests/sha256:"+sha,"Docker-Content-Digest":"sha256:"+sha})
   return error(h,405,"UNSUPPORTED","Method not supported")
 except S.Err as e:return error(h,e.status,"DENIED" if e.status==403 else "UNKNOWN",e.msg)
