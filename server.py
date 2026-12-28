#!/usr/bin/env python3
"""GitDrive Workspace: authenticated private file and release vault."""
from hashutil import file_digest
from jsonutil import strict_json
import os, sys, json, sqlite3, hashlib, hmac, secrets, time, re, mimetypes, tempfile, shutil, zipfile, base64, logging, threading, struct, urllib.request, urllib.error, math, ipaddress
from pathlib import Path, PurePosixPath
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlsplit, parse_qs, quote, unquote
from http.cookies import SimpleCookie
from contextlib import contextmanager
import ultimate as U
import v6 as V
import v7 as W
import registry as R
from network_policy import trusted_networks, client_address, RequestWindow

BASE = Path(__file__).resolve().parent
DATA = Path(os.getenv("DRIVE_DATA", str(BASE / "data"))).resolve()
CHUNK = 4 * 1024 * 1024
MAX_FILE = int(os.getenv("DRIVE_MAX_FILE", str(512 * 1024**2)))
QUOTA = int(os.getenv("DRIVE_QUOTA", str(5 * 1024**3)))
MAX_UPLOADS = int(os.getenv("DRIVE_MAX_UPLOADS", "100"))
MAX_NODES = int(os.getenv("DRIVE_MAX_NODES", "10000"))
MAX_DEPTH = int(os.getenv("DRIVE_MAX_DEPTH", "64"))
MAX_EXPORT = int(os.getenv("DRIVE_MAX_EXPORT", str(min(QUOTA, 2*1024**3))))
ALLOWED_HOSTS = {i.strip().lower() for i in os.getenv("DRIVE_ALLOWED_HOSTS","").split(",") if i.strip()}
VERSION = "7.1.2"
TRUSTED_PROXY_NETWORKS=trusted_networks(os.getenv("DRIVE_TRUSTED_PROXY_CIDRS",""))
SHARE_IP_WINDOW=RequestWindow(60)
SHARE_LINK_WINDOW=RequestWindow(120)
GC_INTERVAL=60


PASSWORD = os.getenv("DRIVE_PASSWORD", "")
SECURE = os.getenv("DRIVE_SECURE_COOKIE", "0") == "1"
TOKEN = os.getenv("GITHUB_TOKEN", "")
LOCK = threading.RLock()
LOGIN_TRIES = {}
LOGIN_WINDOW = 300
LOGIN_LIMIT = 8
LOGIN_CAPACITY = 4096

def login_buckets(ip, username, t):
    # Caller holds LOCK. Expire individual attempts in a rolling window.
    # Never evict a live bucket to make room; that could reopen a locked account.
    for k, values in list(LOGIN_TRIES.items()):
        recent = [v for v in values if t-v < LOGIN_WINDOW]
        if recent: LOGIN_TRIES[k] = recent
        else: LOGIN_TRIES.pop(k, None)
    keys = ("ip:"+ip, "user:"+username)
    if any(len(LOGIN_TRIES.get(k,[]))>=LOGIN_LIMIT for k in keys):
        fail(429,"Too many attempts; retry in five minutes")
    if len(LOGIN_TRIES)+sum(k not in LOGIN_TRIES for k in keys)>LOGIN_CAPACITY:
        fail(429,"Login temporarily rate limited; retry in five minutes")
    return keys
LOG = logging.getLogger("gitdrive")
ENVIRONMENTS = {"production", "staging", "development", "client-delivery", "backup"}
SAFE_INLINE = {"image/png", "image/jpeg", "image/gif", "image/webp", "video/mp4", "video/webm", "audio/mpeg", "audio/ogg", "audio/wav"}
TEXT_TYPES = {"application/json", "application/xml", "application/javascript"}
SCHEMA = """
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS blobs(id TEXT PRIMARY KEY, size INTEGER NOT NULL CHECK(size>=0));
CREATE TABLE IF NOT EXISTS files(id TEXT PRIMARY KEY, parent TEXT NOT NULL DEFAULT '', name TEXT NOT NULL COLLATE NOCASE, kind TEXT NOT NULL CHECK(kind IN ('folder','file')), blob TEXT REFERENCES blobs(id), mime TEXT NOT NULL DEFAULT '', starred INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL, updated INTEGER NOT NULL, opened INTEGER NOT NULL DEFAULT 0, UNIQUE(parent,name));
CREATE TABLE IF NOT EXISTS projects(id TEXT PRIMARY KEY,name TEXT NOT NULL COLLATE NOCASE UNIQUE,description TEXT NOT NULL,repo TEXT NOT NULL,environment TEXT NOT NULL,created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS builds(id TEXT PRIMARY KEY,project TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,version TEXT NOT NULL,environment TEXT NOT NULL,status TEXT NOT NULL CHECK(status IN ('stable','production','archived')),pinned INTEGER NOT NULL DEFAULT 0,notes TEXT NOT NULL,branch TEXT NOT NULL,commit_sha TEXT NOT NULL,created INTEGER NOT NULL,UNIQUE(project,version));
CREATE UNIQUE INDEX IF NOT EXISTS one_production ON builds(project) WHERE status='production';
CREATE TABLE IF NOT EXISTS artifacts(id TEXT PRIMARY KEY,build TEXT NOT NULL REFERENCES builds(id) ON DELETE CASCADE,name TEXT NOT NULL COLLATE NOCASE,blob TEXT NOT NULL REFERENCES blobs(id),mime TEXT NOT NULL,UNIQUE(build,name));
CREATE TABLE IF NOT EXISTS uploads(id TEXT PRIMARY KEY,parent TEXT NOT NULL,name TEXT NOT NULL COLLATE NOCASE,size INTEGER NOT NULL,mime TEXT NOT NULL,created INTEGER NOT NULL,updated INTEGER NOT NULL, UNIQUE(parent,name));
CREATE TABLE IF NOT EXISTS parts(upload TEXT REFERENCES uploads(id) ON DELETE CASCADE,idx INTEGER NOT NULL,size INTEGER NOT NULL,sha256 TEXT NOT NULL,PRIMARY KEY(upload,idx));
CREATE TABLE IF NOT EXISTS sessions(hash TEXT PRIMARY KEY,csrf TEXT NOT NULL,expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT,time INTEGER NOT NULL,action TEXT NOT NULL,detail TEXT NOT NULL);

"""
def now(): return int(time.time()*1000)
def uid(): return secrets.token_hex(16)
def sha(data): return hashlib.sha256(data).hexdigest()
def lock_data():
    DATA.mkdir(mode=0o700,parents=True,exist_ok=True)
    f=(DATA/".instance.lock").open("a+b")
    try:
        if os.name=="nt":
            import msvcrt
            f.seek(0);msvcrt.locking(f.fileno(),msvcrt.LK_NBLCK,1)
        else:
            import fcntl
            fcntl.flock(f.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
    except OSError:
        f.close();raise RuntimeError("Another GitDrive process owns DRIVE_DATA")
    return f
def fsync_dir(path):
    if os.name=="nt":return
    fd=os.open(path,os.O_RDONLY|getattr(os,"O_DIRECTORY",0))
    try:os.fsync(fd)
    finally:os.close(fd)
def free_space(size):
    if shutil.disk_usage(DATA).free<size+1024**2:fail(507,"Insufficient disk space")
def expire_uploads(c):
    cutoff=now()-7*86400000
    old=[r[0] for r in c.execute("SELECT id FROM uploads WHERE updated<?",(cutoff,))]
    oci=[r[0] for r in c.execute("SELECT id FROM oci_uploads WHERE updated<?",(cutoff,))]
    c.executemany("DELETE FROM uploads WHERE id=?",[(x,) for x in old])
    c.executemany("DELETE FROM oci_uploads WHERE id=?",[(x,) for x in oci])
    c.execute("DELETE FROM sessions WHERE expires<=?",(now(),))
    c.execute("DELETE FROM api_tokens WHERE expires<=?",(now(),))
    c.commit()
    for i in old:shutil.rmtree(DATA/"uploads"/i,ignore_errors=True)
    for i in oci:(DATA/"oci-uploads"/i).unlink(missing_ok=True)

def session_hash(token): return hmac.new(PASSWORD.encode(),token.encode(),hashlib.sha256).hexdigest()
def row(x): return dict(x) if x else None
def rows(x): return [dict(v) for v in x]
def init():
    DATA.mkdir(mode=0o700,parents=True,exist_ok=True)
    for p in ("blobs","uploads","tmp"): (DATA/p).mkdir(mode=0o700,exist_ok=True)
    with db() as c:
        c.executescript(SCHEMA)
        c.execute("PRAGMA journal_mode=WAL")
        U.initialize(sys.modules[__name__],c)
        V.initialize(sys.modules[__name__],U,c)
        W.initialize(sys.modules[__name__],U,V,c)
    # Ephemeral ZIP/assembly files and abandoned parts after a service crash.
    for p in (DATA/"tmp").iterdir():
        if p.is_file(): p.unlink()
        elif p.is_dir(): shutil.rmtree(p,ignore_errors=True)
    with db() as c:
        valid={r[0] for r in c.execute("SELECT id FROM uploads")}
        for p in (DATA/"uploads").iterdir():
            if p.name not in valid and p.is_dir(): shutil.rmtree(p)
        # Remove any part written before a crash but not committed.
        orphan_cutoff=now()-7*86400000
        for r in c.execute("SELECT id FROM uploads WHERE updated<?",(orphan_cutoff,)).fetchall():
            c.execute("DELETE FROM uploads WHERE id=?",(r[0],))
            shutil.rmtree(DATA/"uploads"/r[0],ignore_errors=True)
        gc(c)
        known={r[0] for r in c.execute("SELECT id FROM blobs")}
        for p in (DATA/"blobs").iterdir():
            if p.is_file() and p.name not in known: p.unlink()
@contextmanager
def db():
    c=sqlite3.connect(DATA/"drive.sqlite3",timeout=15)
    c.row_factory=sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    try:
        with c: yield c
    finally: c.close()
class Err(Exception):
    def __init__(self,status,msg): self.status,self.msg=status,msg
def fail(status,msg): raise Err(status,msg)
def text(v,maximum=200,required=False):
    if not isinstance(v,str) or len(v)>maximum or (required and not v.strip()): fail(400,"Invalid text field")
    return v.strip()
def name(v):
    v=text(v,180,True)
    if v.casefold()==".gitdrive-sync.json" or v.endswith(".") or re.fullmatch(r"(?i)(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\..*)?",v) or any(x in v for x in '<>:"|?*') or v in {".",".."} or re.search(r'[\\/\x00-\x1f\x7f]',v): fail(400,"Invalid file or folder name")
    return v
def ident(v):
    if not isinstance(v,str) or not re.fullmatch(r"[a-f0-9]{32}",v): fail(400,"Invalid identifier")
    return v
def number(v,lo,hi):
    if type(v) is not int or not lo<=v<=hi: fail(400,"Invalid number")
    return v
def env(v):
    if not isinstance(v,str) or v not in ENVIRONMENTS: fail(400,"Invalid environment")
    return v
def get(c,table,i):
    x=c.execute(f"SELECT * FROM {table} WHERE id=?",(ident(i),)).fetchone()
    if not x: fail(404,"Not found")
    return dict(x)
def parent(c,p):
    if p!="":
        if get(c,"files",p)["kind"]!="folder": fail(400,"Parent is not a folder")
    return p
def depth(c,p):
    seen=set();total=0
    while p:
        if p in seen or total>=MAX_DEPTH:fail(400,"Invalid or overly deep folder hierarchy")
        seen.add(p);total+=1;p=get(c,"files",p)["parent"]
    return total
def node_capacity(c,amount=1):
    if c.execute("SELECT COUNT(*) FROM files").fetchone()[0]+amount>MAX_NODES:fail(429,"Workspace item limit reached")
def tree_depth(c,i):
    return c.execute("WITH RECURSIVE d(id,n) AS (SELECT ?,1 UNION ALL SELECT f.id,d.n+1 FROM files f JOIN d ON f.parent=d.id) SELECT MAX(n) FROM d",(i,)).fetchone()[0]
def move_depth(c,i,p):
    if depth(c,p)+tree_depth(c,i)>MAX_DEPTH:fail(400,"Folder depth exceeds limit")
def collision(c,p,n,exclude=""):
    if c.execute("SELECT 1 FROM files WHERE parent=? AND name=? AND id<>?",(p,n,exclude)).fetchone(): fail(409,"Name already exists")
def audit(c,a,d): U.record_audit(c,a,d)
def usage(c): return c.execute("SELECT COALESCE(SUM(size),0) FROM blobs").fetchone()[0]
def reserved(c): return c.execute("SELECT (SELECT COALESCE(SUM(size),0) FROM uploads)+(SELECT COALESCE(SUM(size),0) FROM oci_uploads)").fetchone()[0]
def space(c,size): 
    if usage(c)+reserved(c)+size>QUOTA: fail(413,"Storage quota exceeded")
def blob_path(h): return DATA/"blobs"/h
def checked_blob(c,h):
    row=c.execute("SELECT size FROM blobs WHERE id=?",(h,)).fetchone()
    p=blob_path(h)
    try:
        if not row or p.is_symlink() or not p.is_file() or p.stat().st_size!=row["size"]:raise OSError("Blob missing or size mismatch")
    except OSError:
        LOG.warning("Stored blob unavailable or size mismatch")
        fail(500,"Stored bytes missing or corrupt; run integrity scan and recover from a verified backup")
    return p

def store(c,path,h,size):
    dest=blob_path(h)
    with open(path,"rb") as f:os.fsync(f.fileno())
    os.replace(path,dest);fsync_dir(dest.parent)
    c.execute("INSERT OR IGNORE INTO blobs VALUES(?,?)",(h,size))
def gc(c):
    # Commit reference changes before deleting bytes; orphan files are reconciled on startup.
    dead=[r[0] for r in c.execute("SELECT id FROM blobs WHERE id NOT IN(SELECT blob FROM files WHERE blob IS NOT NULL) AND id NOT IN(SELECT blob FROM artifacts) AND id NOT IN(SELECT blob FROM versions) AND id NOT IN(SELECT blob FROM trash_items WHERE blob IS NOT NULL) AND id NOT IN(SELECT blob FROM trash_versions) AND id NOT IN(SELECT blob FROM shares) AND id NOT IN(SELECT blob FROM oci_blobs) AND id NOT IN(SELECT blob FROM oci_manifests)")]
    c.executemany("DELETE FROM blobs WHERE id=?",[(h,) for h in dead])
    c.commit()
    for h in dead:
        try:blob_path(h).unlink(missing_ok=True)
        except OSError:LOG.warning("Orphan blob cleanup deferred")
def mime_for(n): return mimetypes.guess_type(n)[0] or "application/octet-stream"
def add_file(c,p,n,kind,blob=None,mime=""):
    parent(c,p); collision(c,p,n); node_capacity(c)
    if depth(c,p)+1>MAX_DEPTH:fail(400,"Folder depth exceeds limit")
    i=uid(); t=now()
    c.execute("INSERT INTO files(id,parent,name,kind,blob,mime,created,updated) VALUES(?,?,?,?,?,?,?,?)",(i,p,n,kind,blob,mime,t,t))
    audit(c,"file.created",n)
    U.index_one(c,i)
    return get(c,"files",i)
def from_bytes(c,p,n,b,existing=None):
    parent(c,p)
    if len(b)>MAX_FILE:fail(413,"File exceeds configured per-file limit")
    free_space(len(b))
    if not existing: collision(c,p,n);node_capacity(c)
    if depth(c,p)+1>MAX_DEPTH:fail(400,"Folder depth exceeds limit")
    h=sha(b)
    if not c.execute("SELECT 1 FROM blobs WHERE id=?",(h,)).fetchone(): space(c,len(b))
    with tempfile.NamedTemporaryFile(dir=DATA/"tmp",delete=False) as f:
        f.write(b); temp=f.name
    try: store(c,temp,h,len(b))
    finally: Path(temp).unlink(missing_ok=True)
    if existing:
        U.save_version(c,existing,get(c,"files",existing)["blob"],h)
        c.execute("UPDATE files SET blob=?,mime=?,updated=? WHERE id=?",(h,mime_for(n),now(),existing))
        audit(c,"file.edited",n)
        U.index_one(c,existing)
        return get(c,"files",existing)
    return add_file(c,p,n,"file",h,mime_for(n))
def shape_file(r):
    d=dict(r); d["size"]=d.get("size") or 0; d["sha256"]=d.pop("blob"); return d
def list_files(c):
    return [shape_file(r) for r in c.execute("SELECT f.*,b.size FROM files f LEFT JOIN blobs b ON b.id=f.blob ORDER BY f.name")]
def list_builds(c):
    b=rows(c.execute("SELECT b.*,p.name AS project_name FROM builds b JOIN projects p ON p.id=b.project ORDER BY b.created DESC"))
    for v in b:
        v["artifacts"]=rows(c.execute("SELECT a.id,a.name,a.blob AS sha256,a.mime,s.size FROM artifacts a JOIN blobs s ON s.id=a.blob WHERE a.build=? ORDER BY a.name",(v["id"],)))
        v["size"]=sum(a["size"] for a in v["artifacts"])
    return b
def upload_info(c,i):
    u=get(c,"uploads",i); u["parts"]=rows(c.execute("SELECT idx,size,sha256 FROM parts WHERE upload=? ORDER BY idx",(i,))); u["chunk_size"]=CHUNK
    return u
def descendants(c,i):
    return rows(c.execute("WITH RECURSIVE d(id) AS (SELECT ? UNION ALL SELECT f.id FROM files f JOIN d ON f.parent=d.id) SELECT f.* FROM files f JOIN d ON f.id=d.id",(i,)))
def archive_entries(c,ids):
    if not isinstance(ids,list) or not 1<=len(ids)<=500: fail(400,"Select 1–500 items")
    out={}; paths=set()
    # Use full drive-relative paths so same-named files from different folders don't collide.
    fs={r["id"]:r for r in list_files(c)}
    def path(i):
        parts=[];seen=set()
        while i:
            if i in seen or len(parts)>=MAX_DEPTH:fail(400,"Invalid or overly deep folder hierarchy")
            seen.add(i);v=fs.get(i)
            if not v:fail(409,"Broken folder hierarchy")
            parts.append(v["name"]);i=v["parent"]
        return "/".join(reversed(parts))
    for i in ids:
        get(c,"files",i)
        for f in descendants(c,i):
            if f["id"] not in out:
                p=path(f["id"]); out[f["id"]]=(p+("/" if f["kind"]=="folder" else ""),f["blob"])
    return list(out.values())
def zip_tmp(c,entries):
    if len(entries)>20000: fail(413,"Archive has too many entries")
    total=sum(checked_blob(c,h).stat().st_size for _,h in entries if h)
    if total>MAX_EXPORT:fail(413,"Export exceeds configured logical byte limit")
    free_space(total+sum(len(n.encode("utf-8"))*2+256 for n,_ in entries))
    p=DATA/"tmp"/(uid()+".zip")
    try:
        with zipfile.ZipFile(p,"w",compression=zipfile.ZIP_STORED,allowZip64=True) as z:
            for n,h in entries:
                if h: z.write(blob_path(h),n)
                else: z.writestr(n,b"")
        return p
    except: p.unlink(missing_ok=True); raise
def guard_zip(path):
    # Bound central directory parsing before zipfile allocates entry objects.
    with path.open("rb") as f:
        f.seek(max(0,path.stat().st_size-65557)); tail=f.read()
    start=tail.rfind(b"PK\x05\x06")
    if start<0 or len(tail)-start<22: fail(400,"Invalid ZIP end record")
    _,disk,central_disk,disk_count,count,size,offset,comment=struct.unpack_from("<4s4H2LH",tail,start)
    if disk or central_disk or disk_count!=count or count>10000 or size>8*1024**2 or count==65535 or size==0xffffffff: fail(413,"ZIP directory exceeds preview bounds or uses unsupported format")
    if start+22+comment!=len(tail): fail(400,"Invalid ZIP comment length")
def safe_zip_entries(z):
    infos=z.infolist()
    if len(infos)>10000: fail(413,"ZIP has too many entries")
    return infos
def github_get(path): return U.github_request(path)
def repo(v):
    v=text(v,200,True)
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+",v) or any(x in (".","..") for x in v.split("/")): fail(400,"Use owner/repository")
    return v
def github_path(v):
    v=text(v,500,True)
    if any(x in ("",".","..") for x in v.split("/")) or "\\" in v: fail(400,"Invalid repository path")
    return "/".join(quote(x,safe="") for x in v.split("/"))
class Handler(BaseHTTPRequestHandler):
    server_version="GitDrive"
    sys_version=""
    protocol_version="HTTP/1.1"
    def setup(self):
        super().setup(); self.connection.settimeout(45)
    def log_message(self,fmt,*args):
        # Do not log arbitrary paths, credentials or query data.
        path=getattr(self,"path","").split("?",1)[0];family=path.split("/",2)[1] if path.startswith("/") else ""
        LOG.info("%s %s %s",getattr(self,"command","") if getattr(self,"command","") in ("GET","HEAD","POST","PUT","PATCH","DELETE","OPTIONS","PROPFIND") else "OTHER",family if family in ("api","v2","dav","share","hooks","health") else "public",getattr(self,"_metric_status",0))
    def send_response(self,code,message=None):
        self._metric_status=code
        if code>=200:
            self._response_started=True
            # Final response status and time-to-response headers; do not count 1xx.
            self.record_metric()
        super().send_response(code,message)
    def record_metric(self):
        if getattr(self,"_metric_recorded",False):return
        self._metric_recorded=True
        try: V.metric(getattr(self,"command",""),getattr(self,"path",""),getattr(self,"_metric_status",500),(time.monotonic()-getattr(self,"_metric_started",time.monotonic()))*1000)
        except Exception: pass
    def headers_common(self):
        self.send_header("X-Content-Type-Options","nosniff")
        self.send_header("X-Frame-Options","DENY")
        self.send_header("Referrer-Policy","no-referrer")
        wasm_policy=" 'wasm-unsafe-eval'" if getattr(self,"path","").split("?",1)[0]=="/wasm-worker.js" else ""
        self.send_header("Content-Security-Policy","default-src 'self'; script-src 'self'"+wasm_policy+"; worker-src 'self'; style-src 'self'; img-src 'self' blob:; media-src 'self' blob:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
        self.send_header("Permissions-Policy","camera=(), microphone=(), geolocation=()")
        self.send_header("Cross-Origin-Opener-Policy","same-origin")
        self.send_header("Cross-Origin-Resource-Policy","same-origin")
        self.send_header("X-Permitted-Cross-Domain-Policies","none")
        if SECURE: self.send_header("Strict-Transport-Security","max-age=31536000")
    def respond(self,status,data,extra=None,ctype="application/json; charset=utf-8"):
        b=json.dumps(data,ensure_ascii=False).encode() if ctype.startswith("application/json") else data
        self.send_response(status); self.headers_common(); self.send_header("Content-Type",ctype); self.send_header("Content-Length",str(len(b))); self.send_header("Cache-Control","no-store"); self.send_header("Connection","close")
        for k,v in (extra or {}).items(): self.send_header(k,v)
        self.end_headers()
        if self.command!="HEAD": self.wfile.write(b)
    def framing(self):
        if not self.path.startswith("/") or self.path.startswith("//") or len(self.path)>8192 or re.search(r"[\x00-\x20\x7f]",self.path):fail(400,"Invalid request target")
        for name in ("Host","Content-Length","Authorization","Cookie","Origin","X-CSRF-Token","Transfer-Encoding","Expect"):
            if len(self.headers.get_all(name,[]))>1:fail(400,"Ambiguous request header")
        host=self.headers.get("Host","")
        if not host or not re.fullmatch(r"(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?",host):fail(400,"Invalid Host header")
        try:
            authority=urlsplit("//"+host); hostname=authority.hostname.lower()
            if authority.port is not None and not 1<=authority.port<=65535:raise ValueError()
        except (ValueError,AttributeError):fail(400,"Invalid Host header")
        allowed=ALLOWED_HOSTS
        if not allowed and not SECURE and os.getenv("HOST","127.0.0.1") in ("127.0.0.1","localhost","::1") and not os.getenv("DRIVE_IPC_DIR"):
            allowed={"127.0.0.1","localhost","::1"}
        # Loopback clients (health checks and local administration) are always available for explicitly configured names.
        if allowed and host.lower() not in allowed and hostname not in allowed and hostname not in ("localhost","127.0.0.1","::1"):fail(421,"Host not allowed")
        if self.headers.get("Transfer-Encoding") is not None:fail(400,"Transfer-Encoding is not supported")
        length=self.headers.get("Content-Length")
        if length is not None and not re.fullmatch(r"[0-9]{1,10}",length):fail(400,"Invalid Content-Length")
        if length is not None and int(length)>max(64*1024**2,CHUNK):fail(413,"Request too large")
        if self.command in ("GET","HEAD") and length is not None and int(length)!=0:fail(400,"Unexpected request body")
    def handle_expect_100(self):
        try:self.framing()
        except Err as e:
            self.close_connection=True;self.respond(e.status,{"error":e.msg});return False
        return super().handle_expect_100()
    def body(self,limit=1024*1024):
        if self.headers.get("Transfer-Encoding") or len(self.headers.get_all("Content-Length",[]))!=1: fail(400,"Unsupported transfer encoding or ambiguous Content-Length")
        try: n=int(self.headers.get("Content-Length","-1"))
        except ValueError: fail(400,"Invalid Content-Length")
        if not 0<=n<=limit: self.close_connection=True; fail(413,"Request too large or missing length")
        b=self.rfile.read(n)
        if len(b)!=n: fail(400,"Incomplete body")
        return b
    def js(self):
        try: v=strict_json(self.body())
        except (ValueError,UnicodeError,RecursionError): fail(400,"Invalid JSON")
        if not isinstance(v,dict): fail(400,"Expected an object")
        return v
    def session(self,c):
        try:
            cookie=SimpleCookie(self.headers.get("Cookie","")); token=cookie["drive_session"].value
            x=c.execute("SELECT * FROM sessions WHERE hash=? AND expires>?",(session_hash(token),now())).fetchone()
        except (KeyError,ValueError,UnicodeError): x=None
        if not x: fail(401,"Sign in required")
        return x
    def cookie(self,t,maxage): return f"drive_session={t}; HttpOnly; SameSite=Strict; Path=/; Max-Age={maxage}"+("; Secure" if SECURE else "")
    def rate_address(self):
        peer=self.client_address[0]
        # The private IPC transport accepts a peer field only from the Node bridge,
        # which strips any incoming copy and inserts its actual socket address.
        if peer=="local-proxy":
            values=self.headers.get_all("X-GitDrive-Transport-Peer",[])
            if len(values)!=1:fail(400,"Missing managed transport identity")
            peer=values[0]
        try:return client_address(peer,self.headers.get_all("X-Real-IP",[]),TRUSTED_PROXY_NETWORKS)
        except ValueError:fail(400,"Invalid trusted proxy client address")
    def same_origin(self):
        origin=self.headers.get("Origin")
        host=self.headers.get("Host")
        if origin and origin not in ("http://"+host,"https://"+host): fail(403,"Cross-origin request rejected")
        if self.headers.get("Sec-Fetch-Site")=="cross-site": fail(403,"Cross-site request rejected")
    def download(self,path,n,mime,inline=False):
        if not path.is_file(): fail(500,"Stored bytes unavailable")
        f=path.open("rb")
        try:
            size=os.fstat(f.fileno()).st_size; start=0; end=size-1; status=200
            r=self.headers.get("Range")
            if r:
                m=re.fullmatch(r"bytes=([0-9]{0,20})-([0-9]{0,20})",r)
                if not m or not (m[1] or m[2]) or not size:
                    self.respond(416,{"error":"Invalid range"},{"Content-Range":f"bytes */{size}"}); return
                if m[1]: start=int(m[1]); end=min(int(m[2]),end) if m[2] else end
                else: start=max(0,size-int(m[2]))
                if start>end: self.respond(416,{"error":"Invalid range"},{"Content-Range":f"bytes */{size}"}); return
                status=206
            self.send_response(status); self.headers_common(); self.send_header("Content-Type",mime if inline and mime in SAFE_INLINE else "application/octet-stream")
            self.send_header("Content-Disposition",("inline" if inline and mime in SAFE_INLINE else "attachment")+"; filename*=UTF-8''"+quote(n,safe=""))
            self.send_header("Content-Length",str(max(0,end-start+1))); self.send_header("Cache-Control","no-store"); self.send_header("Accept-Ranges","bytes"); self.send_header("Connection","close")
            if status==206: self.send_header("Content-Range",f"bytes {start}-{end}/{size}")
            self.end_headers()
            if self.command!="HEAD":
                f.seek(start); left=end-start+1
                while left>0:
                    b=f.read(min(left,1024*1024))
                    if not b: break
                    self.wfile.write(b); left-=len(b)
        finally: f.close()
    def dispatch(self):
        try:u=urlsplit(self.path);p=u.path;q=parse_qs(u.query,max_num_fields=100)
        except ValueError:fail(400,"Invalid request query")
        method=self.command
        if method in ("GET","HEAD") and p in ("/","/app.js","/ultimate.js","/v6.js","/v7.js","/sync.html","/sync-offline.js","/vault-crypto.js","/wasm-worker.js","/v6.css","/style.css","/ultimate.css","/favicon.svg","/manifest.webmanifest","/sw.js","/icon-192.png","/icon-512.png"):
            f=BASE/"public"/("index.html" if p=="/" else p[1:]); return self.respond(200,f.read_bytes(),ctype="application/manifest+json; charset=utf-8" if p=="/manifest.webmanifest" else mime_for(f.name))
        if method=="GET" and p=="/health": return self.respond(200,{"status":"ok","version":VERSION})
        if p=="/v2" or p.startswith("/v2/"): return R.registry(self,p,q,method)
        if p=="/dav" or p.startswith("/dav/"): return V.dav(self,p,method)
        if p.startswith("/share/"): return U.share_access(self,p,method)
        if p=="/hooks/github" and method=="POST": return U.webhook(self)
        if not p.startswith("/api/"): fail(404,"Not found")
        if method not in ("GET","HEAD"): self.same_origin()
        if p=="/api/login" and method=="POST":
            d=self.js(); pw=d.get("password","")
            with LOCK,db() as c:
                ip=self.rate_address()
                t=time.monotonic(); keys=login_buckets(ip,U.member_name(d.get("username","admin")),t)
                identity=U.authenticate(c,d)
                if not identity:
                    for k in keys: LOGIN_TRIES.setdefault(k,[]).append(t)
                    fail(401,"Invalid password")
                for k in keys: LOGIN_TRIES.pop(k,None)
                tok=secrets.token_urlsafe(32); csrf=secrets.token_urlsafe(32)
                c.execute("DELETE FROM sessions WHERE expires<?",(now(),))
                c.execute("INSERT INTO sessions(hash,csrf,expires,username) VALUES(?,?,?,?)",(session_hash(tok),csrf,now()+12*3600000,identity[0]))
                U.set_actor(identity[0]); audit(c,"session.login",identity[0])
            return self.respond(200,{"csrf":csrf,"username":identity[0],"role":identity[1]},{"Set-Cookie":self.cookie(tok,43200)})
        with db() as c:
            s=U.authorize(self,c,p,method)
            if p=="/api/session" and method=="GET": return self.respond(200,{"csrf":s["csrf"],"username":U.actor(),"role":U.role()})
            if p=="/api/logout" and method=="POST":
                if self.headers.get("Content-Length") not in (None,"0"): self.js()
                c.execute("DELETE FROM sessions WHERE hash=?",(s["hash"],)); audit(c,"session.logout",U.actor()); c.commit()
                return self.respond(200,{"ok":True},{"Set-Cookie":self.cookie("",0)})
        if U.dispatch(self,p,q,method): return
        if V.dispatch(self,p,q,method): return
        if W.dispatch(self,p,q,method): return
        if p=="/api/state" and method=="GET":
            with db() as c:
                return self.respond(200,{"files":list_files(c),"projects":rows(c.execute("SELECT * FROM projects ORDER BY name")),"builds":list_builds(c),"uploads":[upload_info(c,r[0]) for r in c.execute("SELECT id FROM uploads ORDER BY created DESC")],"audit":rows(c.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 100")),"usage":usage(c),"reserved":reserved(c),"quota":QUOTA,"max_file":MAX_FILE,"chunk_size":CHUNK,"github_token_configured":bool(TOKEN),**U.state_extension(c)})
        if p=="/api/github/repository" and method=="GET":
            r=repo(q.get("repo",[""])[0]); g=github_get("/repos/"+r)
            return self.respond(200,{k:g.get(k) for k in ("full_name","description","default_branch","private","html_url","updated_at")})
        if p=="/api/github/import" and method=="POST":
            d=self.js(); r=repo(d.get("repo")); path=github_path(d.get("path")); ref=text(d.get("ref",""),200)
            g=github_get("/repos/"+r+"/contents/"+path+("?ref="+quote(ref,safe="") if ref else ""))
            if not isinstance(g,dict) or g.get("type")!="file" or g.get("encoding")!="base64" or not isinstance(g.get("size"),int) or g["size"]>1024**2: fail(400,"Only repository files up to 1 MiB can be imported")
            try: b=base64.b64decode("".join(g["content"].split()),validate=True)
            except (ValueError,KeyError): fail(502,"Invalid GitHub content")
            if len(b)!=g["size"] or len(b)>1024**2: fail(502,"GitHub content size mismatch")
            git_object=b"blob "+str(len(b)).encode()+b"\0"+b
            expected=g.get("sha")
            if not isinstance(expected,str) or not re.fullmatch(r"(?:[a-f0-9]{40}|[a-f0-9]{64})",expected):fail(502,"Invalid GitHub blob digest")
            actual=(hashlib.sha1 if len(expected)==40 else hashlib.sha256)(git_object).hexdigest()
            if expected!=actual:fail(502,"GitHub blob hash mismatch")
            with LOCK,db() as c:
                out=from_bytes(c,parent(c,d.get("parent","")),name(d.get("name") or g.get("name")),b)
                audit(c,"github.import",r+"/"+unquote(path))
            return self.respond(201,out)
        m=re.fullmatch(r"/api/(files|artifacts)/([a-f0-9]{32})/(download|preview|verify|zip|entry)",p)
        if m and method in ("GET","HEAD"):
            table,i,op=m.groups()
            with LOCK,db() as c:
                f=get(c,table,i)
                if not f.get("blob"): fail(400,"Not a file")
                path=checked_blob(c,f["blob"])
                if op=="download":
                    if table=="files": c.execute("UPDATE files SET opened=? WHERE id=?",(now(),i)); c.commit()
                    return self.download(path,f["name"],f["mime"],q.get("inline")==["1"])
                if op=="verify":
                    with path.open("rb") as stream: actual=file_digest(stream,"sha256").hexdigest()
                    return self.respond(200,{"expected":f["blob"],"actual":actual,"verified":actual==f["blob"]})
                if table=="files": c.execute("UPDATE files SET opened=? WHERE id=?",(now(),i));c.commit()
                if op=="preview":
                    if path.stat().st_size>1024**2: fail(413,"Text preview limited to 1 MiB")
                    try: content=path.read_bytes().decode()
                    except UnicodeError: fail(415,"Binary file; download it instead")
                    if "\0" in content: fail(415,"Binary file; download it instead")
                    return self.respond(200,{"content":content})
                try:
                    guard_zip(path)
                    with zipfile.ZipFile(path) as z:
                        infos=safe_zip_entries(z)
                        if op=="zip": return self.respond(200,{"entries":[{"index":i,"name":x.filename[:500],"size":x.file_size,"directory":x.is_dir()} for i,x in enumerate(infos)]})
                        try: idx=int(q.get("index",["-1"])[0])
                        except ValueError: fail(400,"Invalid entry")
                        if not 0<=idx<len(infos): fail(404,"ZIP entry not found")
                        x=infos[idx]
                        if x.is_dir() or x.file_size>16*1024**2 or x.flag_bits&1: fail(413,"Encrypted, directory, or oversized entry")
                        n=name(PurePosixPath(x.filename.replace("\\","/")).name)
                        with z.open(x) as stream: data=stream.read(16*1024**2+1)
                        if len(data)!=x.file_size: fail(400,"Invalid ZIP entry")
                        return self.respond(200,data,{"Content-Disposition":"attachment; filename*=UTF-8''"+quote(n,safe="")},ctype="application/octet-stream")
                except (zipfile.BadZipFile,RuntimeError,NotImplementedError): fail(400,"Invalid or unsupported ZIP")
        if p=="/api/files/zip" and method=="POST":
            d=self.js()
            with LOCK,db() as c: temp=zip_tmp(c,archive_entries(c,d.get("ids")))
            try: return self.download(temp,"drive-export.zip","application/zip")
            finally: temp.unlink(missing_ok=True)
        m=re.fullmatch(r"/api/builds/([a-f0-9]{32})/(manifest|zip)",p)
        if m and method=="GET":
            i,op=m.groups()
            with LOCK,db() as c:
                b=next((x for x in list_builds(c) if x["id"]==i),None)
                if not b: fail(404,"Build not found")
                manifest={"schema":1,**b}
                if op=="manifest": return self.respond(200,manifest,{"Content-Disposition":"attachment; filename=build.json"})
                proof=U.release_proof(b)
                temp=zip_tmp(c,[("artifacts/"+a["name"],a["sha256"]) for a in b["artifacts"]])
                with zipfile.ZipFile(temp,"a") as z:
                    z.writestr("build.json",json.dumps(manifest,indent=2)); z.writestr("proof.json",json.dumps(proof,indent=2))
            try: return self.download(temp,"build-"+b["version"]+".zip","application/zip")
            finally: temp.unlink(missing_ok=True)
        m=re.fullmatch(r"/api/uploads/([a-f0-9]{32})/parts/([0-9]{1,10})",p)
        if m and method=="PUT":
            i,idx=m[1],int(m[2]); b=self.body(CHUNK); h=sha(b)
            if self.headers.get("X-Chunk-SHA256")!=h: fail(400,"Chunk checksum mismatch")
            with LOCK,db() as c:
                u=get(c,"uploads",i); count=(u["size"]+CHUNK-1)//CHUNK
                if idx>=count or len(b)!=min(CHUNK,u["size"]-idx*CHUNK): fail(400,"Invalid chunk index or length")
                prior=c.execute("SELECT sha256 FROM parts WHERE upload=? AND idx=?",(i,idx)).fetchone()
                if prior and prior[0]!=h: fail(409,"Chunk already exists with different bytes")
                dest=DATA/"uploads"/i/str(idx)
                free_space(len(b))
                tmp=dest.with_suffix(".tmp")
                with tmp.open("wb") as stream:stream.write(b);stream.flush();os.fsync(stream.fileno())
                os.replace(tmp,dest);fsync_dir(dest.parent)
                c.execute("INSERT OR IGNORE INTO parts VALUES(?,?,?,?)",(i,idx,len(b),h))
                c.execute("UPDATE uploads SET updated=? WHERE id=?",(now(),i))
            return self.respond(200,{"sha256":h,"index":idx})
        if p=="/api/uploads" and method=="POST":
            d=self.js(); n=name(d.get("name")); size=number(d.get("size"),0,MAX_FILE)
            with LOCK,db() as c:
                pa=parent(c,d.get("parent","")); collision(c,pa,n)
                if c.execute("SELECT 1 FROM uploads WHERE parent=? AND name=?",(pa,n)).fetchone(): fail(409,"Upload already pending: resume or cancel it")
                if c.execute("SELECT COUNT(*) FROM uploads").fetchone()[0]>=MAX_UPLOADS:fail(429,"Too many pending uploads")
                if depth(c,pa)+1>MAX_DEPTH:fail(400,"Folder depth exceeds limit")
                space(c,size); i=uid(); (DATA/"uploads"/i).mkdir(mode=0o700); t=now()
                c.execute("INSERT INTO uploads VALUES(?,?,?,?,?,?,?)",(i,pa,n,size,mime_for(n),t,t)); out=upload_info(c,i)
            return self.respond(201,out)
        m=re.fullmatch(r"/api/uploads/([a-f0-9]{32})(/complete)?",p)
        if m and method in ("DELETE","POST"):
            i,op=m.groups()
            with LOCK,db() as c:
                u=get(c,"uploads",i)
                if method=="DELETE" and not op:
                    if self.headers.get("Content-Length") not in (None,"0"): self.js()
                    c.execute("DELETE FROM uploads WHERE id=?",(i,)); c.commit(); shutil.rmtree(DATA/"uploads"/i,ignore_errors=True)
                    return self.respond(200,{"ok":True})
                if method!="POST" or not op: fail(405,"Method not allowed")
                self.js(); parent(c,u["parent"]); collision(c,u["parent"],u["name"])
                parts=rows(c.execute("SELECT * FROM parts WHERE upload=? ORDER BY idx",(i,)))
                if len(parts)!=(u["size"]+CHUNK-1)//CHUNK: fail(409,"Missing chunks")
                node_capacity(c);free_space(u["size"])
                h=hashlib.sha256(); total=0; temp=DATA/"tmp"/uid()
                try:
                    with temp.open("wb") as f:
                        for j,x in enumerate(parts):
                            b=(DATA/"uploads"/i/str(j)).read_bytes()
                            if x["idx"]!=j or len(b)!=x["size"] or sha(b)!=x["sha256"]: fail(409,"Stored chunk failed verification; cancel and retry")
                            f.write(b); h.update(b); total+=len(b)
                    if total!=u["size"]: fail(409,"Size mismatch")
                    digest=h.hexdigest(); store(c,temp,digest,total)
                    result=add_file(c,u["parent"],u["name"],"file",digest,u["mime"])
                    c.execute("DELETE FROM uploads WHERE id=?",(i,)); c.commit(); shutil.rmtree(DATA/"uploads"/i,ignore_errors=True)
                finally: temp.unlink(missing_ok=True)
            return self.respond(201,{**result,"sha256":digest,"size":total})
        # All other writes are short, serialized transactions.
        if method not in ("POST","PATCH","DELETE"): fail(404,"Unknown endpoint")
        d=self.js()
        with LOCK,db() as c:
            out=self.mutate(c,p,method,d)
            U.sync_index(c)
            gc(c)
        return self.respond(201 if method=="POST" else 200,out)
    def mutate(self,c,p,m,d):
        if p=="/api/files/bulk" and m=="POST":
            ids=d.get("ids")
            if not isinstance(ids,list) or not 1<=len(ids)<=500 or any(not isinstance(i,str) for i in ids) or len(set(ids))!=len(ids): fail(400,"Choose 1–500 unique items")
            items=[get(c,"files",i) for i in ids]
            # Only selected roots are operated on; descendants move/delete with them.
            selected=set(ids)
            by={r["id"]:r for r in rows(c.execute("SELECT id,parent FROM files"))}
            def is_nested(f):
                p=f["parent"]
                while p:
                    if p in selected: return True
                    p=by[p]["parent"]
                return False
            roots=[f for f in items if not is_nested(f)]
            if d.get("operation")=="delete":
                all_ids={x["id"] for f in roots for x in descendants(c,f["id"])}
                for k in all_ids:
                    if c.execute("SELECT 1 FROM uploads WHERE parent=?",(k,)).fetchone(): fail(409,"Cancel pending uploads in selected folders first")
                c.executemany("DELETE FROM files WHERE id=?",[(k,) for k in all_ids])
                audit(c,"file.bulk_deleted",str(len(all_ids))+" items")
                return {"deleted":len(all_ids)}
            if d.get("operation")=="move":
                pa=parent(c,d.get("parent",""))
                for f in roots:
                    if pa in {x["id"] for x in descendants(c,f["id"])}: fail(400,"Cannot move into a selected folder")
                    move_depth(c,f["id"],pa);collision(c,pa,f["name"],f["id"])
                    c.execute("UPDATE files SET parent=?,updated=? WHERE id=?",(pa,now(),f["id"]))
                audit(c,"file.bulk_moved",str(len(roots))+" items")
                return {"moved":len(roots)}
            fail(400,"Invalid bulk operation")
        if p=="/api/files" and m=="POST":
            n=name(d.get("name")); pa=parent(c,d.get("parent","")); kind=d.get("kind")
            if kind=="folder": return add_file(c,pa,n,"folder")
            if kind!="file": fail(400,"Invalid kind")
            v=d.get("content","")
            if not isinstance(v,str): fail(400,"Invalid content")
            b=v.encode()
            if len(b)>512*1024: fail(413,"Text editor limited to 512 KiB")
            collision(c,pa,n); return from_bytes(c,pa,n,b)
        a=re.fullmatch(r"/api/files/([a-f0-9]{32})",p)
        if a:
            i=a[1]; f=get(c,"files",i)
            if m=="DELETE":
                tree=descendants(c,i); ids=[x["id"] for x in tree]
                for k in ids:
                    if c.execute("SELECT 1 FROM uploads WHERE parent=?",(k,)).fetchone(): fail(409,"Cancel pending uploads in this folder first")
                c.executemany("DELETE FROM files WHERE id=?",[(k,) for k in ids]); audit(c,"file.deleted",f["name"]); return {"deleted":len(ids)}
            if m=="PATCH":
                n=name(d.get("name",f["name"])); pa=parent(c,d.get("parent",f["parent"])); collision(c,pa,n,i)
                if pa in {x["id"] for x in descendants(c,i)}: fail(400,"Cannot move a folder into itself or a descendant")
                move_depth(c,i,pa)
                st=d.get("starred",bool(f["starred"]))
                if type(st) is not bool: fail(400,"Invalid starred value")
                c.execute("UPDATE files SET name=?,parent=?,starred=?,updated=? WHERE id=?",(n,pa,int(st),now(),i))
                if "content" in d:
                    if f["kind"]!="file" or not isinstance(d["content"],str): fail(400,"Invalid text edit")
                    b=d["content"].encode()
                    if len(b)>512*1024: fail(413,"Text editor limited to 512 KiB")
                    if d.get("expected_sha256")!=f["blob"]: fail(409,"File changed; reopen before editing")
                    return from_bytes(c,pa,n,b,i)
                audit(c,"file.updated",n); return get(c,"files",i)
        if p=="/api/projects" and m=="POST":
            i=uid(); n=text(d.get("name"),100,True); r=text(d.get("repo",""),200)
            if r: repo(r)
            c.execute("INSERT INTO projects VALUES(?,?,?,?,?,?)",(i,n,text(d.get("description",""),1000),r,env(d.get("environment","development")),now()))
            audit(c,"project.created",n); return get(c,"projects",i)
        a=re.fullmatch(r"/api/projects/([a-f0-9]{32})",p)
        if a and m=="DELETE":
            pr=get(c,"projects",a[1])
            if c.execute("SELECT 1 FROM builds WHERE project=?",(a[1],)).fetchone(): fail(409,"Delete builds before deleting project")
            c.execute("DELETE FROM projects WHERE id=?",(a[1],)); audit(c,"project.deleted",pr["name"]); return {"ok":True}
        if p=="/api/builds" and m=="POST":
            pr=get(c,"projects",d.get("project")); ver=text(d.get("version"),80,True)
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,79}",ver): fail(400,"Invalid version")
            cs=text(d.get("commit_sha",""),64)
            if cs and not re.fullmatch(r"[a-fA-F0-9]{7,64}",cs): fail(400,"Invalid commit hash")
            ids=d.get("files",[])
            if not isinstance(ids,list) or not 1<=len(ids)<=100 or any(not isinstance(x,str) for x in ids) or len(set(ids))!=len(ids): fail(400,"Choose 1–100 unique files")
            i=uid(); en=env(d.get("environment",pr["environment"]))
            c.execute("INSERT INTO builds VALUES(?,?,?,?,?,?,?,?,?,?)",(i,pr["id"],ver,en,"stable",0,text(d.get("notes",""),10000),text(d.get("branch",""),200),cs,now()))
            for fid in ids:
                f=get(c,"files",fid)
                if f["kind"]!="file": fail(400,"Artifact must be a file")
                c.execute("INSERT INTO artifacts VALUES(?,?,?,?,?)",(uid(),i,f["name"],f["blob"],f["mime"]))
            audit(c,"build.created",pr["name"]+" "+ver); return get(c,"builds",i)
        a=re.fullmatch(r"/api/builds/([a-f0-9]{32})",p)
        if a:
            i=a[1]; b=get(c,"builds",i)
            if m=="DELETE":
                if b["pinned"] or b["status"]=="production": fail(409,"Unpin and demote this build before deleting")
                c.execute("DELETE FROM builds WHERE id=?",(i,)); audit(c,"build.deleted",b["version"]); return {"ok":True}
            if m=="PATCH":
                st=d.get("status",b["status"]); pin=d.get("pinned",bool(b["pinned"]))
                if st not in ("stable","production","archived") or type(pin) is not bool: fail(400,"Invalid build status")
                if b["status"]=="production" and st!="production": U.require_admin()
                if st=="production" and b["status"]!="production":
                    U.require_admin()
                    if b["environment"]!="production": fail(409,"Only production-environment builds may be promoted")
                    U.verify_artifacts(next(x for x in list_builds(c) if x["id"]==i))
                    c.execute("UPDATE builds SET status='stable' WHERE project=? AND status='production' AND id<>?",(b["project"],i))
                c.execute("UPDATE builds SET status=?,pinned=?,notes=? WHERE id=?",(st,int(pin),text(d.get("notes",b["notes"]),10000),i))
                audit(c,"build.updated",b["version"]+" "+st); return get(c,"builds",i)
        fail(404,"Unknown endpoint")
    def handle_request(self):
        self._metric_started=time.monotonic(); self._metric_recorded=False; self._metric_status=500;self._response_started=False
        try:
            U.ACTOR.username,U.ACTOR.role="anonymous","viewer"
            self.close_connection=True
            self.framing()
            self.dispatch()
        except Err as e:
            self.close_connection=True
            if not self._response_started:self.respond(e.status,{"error":e.msg},{"Retry-After":"300" if self.path.startswith("/api/login") else "60"} if e.status==429 and self.path.startswith(("/api/login","/share/")) else None)
        except sqlite3.IntegrityError:
            self.close_connection=True
            if not self._response_started:self.respond(409,{"error":"Conflicting or duplicate record"})
        except (BrokenPipeError,ConnectionResetError,TimeoutError): self.close_connection=True
        except Exception:
            LOG.exception("Request failed"); self.close_connection=True
            try:
                if not self._response_started:self.respond(500,{"error":"Internal server error"})
            except OSError: pass
        finally:
            # No-op when send_response already recorded this request.
            self.record_metric()
    do_GET=do_HEAD=do_POST=do_PATCH=do_PUT=do_DELETE=do_PROPFIND=do_OPTIONS=handle_request
class BoundedHTTPServer(ThreadingHTTPServer):
    request_queue_size=64
    daemon_threads=True
    def __init__(self,*args,**kwargs):
        self.slots=threading.BoundedSemaphore(32)
        super().__init__(*args,**kwargs)
    def process_request(self,request,address):
        if not self.slots.acquire(blocking=False):
            try:
                request.settimeout(1);request.sendall(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            except OSError:pass
            self.shutdown_request(request);return
        try:super().process_request(request,address)
        except BaseException:self.slots.release();raise
    def process_request_thread(self,request,address):
        try:super().process_request_thread(request,address)
        finally:self.slots.release()
def main():
    if not 12<=len(PASSWORD)<=512: sys.exit("Set DRIVE_PASSWORD to a strong password of at least 12 characters.")
    if not 0<MAX_FILE<=QUOTA or not 1<=MAX_UPLOADS<=1000 or not 1<=MAX_NODES<=50000 or not 1<=MAX_DEPTH<=100 or MAX_EXPORT<=0: sys.exit("Invalid storage limits")
    os.umask(0o077); logging.basicConfig(level=logging.INFO,format="%(asctime)s %(levelname)s %(message)s")
    try:owner=lock_data()
    except RuntimeError as e:sys.exit(str(e))
    init(); U.start_worker(); host=os.getenv("HOST","127.0.0.1"); port=int(os.getenv("PORT","8080"))
    ipc=os.getenv("DRIVE_IPC_DIR","")
    if ipc:
        # Node managed hosting transport: actual HTTP bytes via private spool files,
        # with request IDs framed over the child process pipes.
        import ipc_transport
        return ipc_transport.run(sys.modules[__name__],Path(ipc))
    server=BoundedHTTPServer((host,port),Handler); server.daemon_threads=True
    print(f"CodesbyFebin GitDrive Workspace Ultimate {VERSION} listening on http://{host}:{port}",flush=True)
    try: server.serve_forever()
    except KeyboardInterrupt: pass
    finally: server.server_close()
if __name__=="__main__": main()
