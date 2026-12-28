"""Ultimate 6.0: real intake evidence, approval-gated operations, developer tools and DAV."""
from hashutil import file_digest
import os, re, json, time, hashlib, hmac, base64, difflib, zipfile, sqlite3, threading, shutil, collections, urllib.request, urllib.error, urllib.parse, xml.etree.ElementTree as ET, email.utils, stat
from pathlib import PurePosixPath
from html.parser import HTMLParser
from proof import canonical,digest,verify_receipt
S=U=None
START=time.monotonic()
METRIC_LOCK=threading.Lock()
METRICS=collections.defaultdict(lambda:{"requests":0,"errors":0,"elapsed_ms":0,"max_ms":0})
SCHEMA="""
CREATE TABLE IF NOT EXISTS approvals(id TEXT PRIMARY KEY,kind TEXT NOT NULL,payload TEXT NOT NULL,payload_sha256 TEXT NOT NULL,proposer TEXT NOT NULL,status TEXT NOT NULL CHECK(status IN('pending','approved','rejected','executing','executed','failed','uncertain')),reviewer TEXT,created INTEGER NOT NULL,reviewed INTEGER,finished INTEGER,result TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS intakes(id TEXT PRIMARY KEY,file_id TEXT NOT NULL,name TEXT NOT NULL,sha256 TEXT NOT NULL,expected TEXT NOT NULL,report TEXT NOT NULL,verified INTEGER NOT NULL,actor TEXT NOT NULL,created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS staging_tasks(id TEXT PRIMARY KEY,label TEXT NOT NULL,status TEXT NOT NULL CHECK(status IN('todo','recorded','verified')),evidence TEXT NOT NULL,updated INTEGER NOT NULL,actor TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS agent_runs(id TEXT PRIMARY KEY,agent TEXT NOT NULL,actor TEXT NOT NULL,created INTEGER NOT NULL,result TEXT NOT NULL);
"""
STAGING={
 "package":"Verify uploaded package checksum and ZIP",
 "browser":"Complete browser desktop/mobile E2E",
 "github":"Exercise authorized GitHub provider",
 "ai":"Exercise configured model provider",
 "storage":"Verify backup restore and remote storage",
 "hosting":"Verify staging TLS and deployment",
 "security":"Complete independent security review"
}
AGENTS={
 "repository-manager":"Repository inventory (local projects; live GitHub metadata on request)",
 "code-auditor":"Heuristic code review of stored UTF-8 source",
 "build-engineer":"Read actual GitHub workflow runs or local release registry",
 "release-manager":"Changelog from real build artifacts and notes",
 "dependency-manager":"Dependency inventory job",
 "documentation":"Generate project documentation from stored project and releases",
 "deployment":"Propose an explicitly approved GitHub workflow dispatch",
 "security":"Redacted secret-indicator job",
 "backup":"Verified local backup job",
 "qa":"Integrity and audit-chain job (not arbitrary test execution)",
 "seo":"Static metadata assessment of an actual uploaded HTML file",
 "research":"Ranked search of workspace documents"
}
APPROVAL_KINDS={"promote_build","create_text","github_issue","github_dispatch","github_merge","github_rerun","github_branch","github_release_draft","github_publish_release","webhook_notify"}
def initialize(server,u,c):
 global S,U
 S,U=server,u
 c.executescript(SCHEMA)
 c.execute("UPDATE approvals SET status='uncertain',result=?,finished=? WHERE status='executing'",(json.dumps({"error":"Service restarted during execution; reconcile external state before proposing again"}),S.now()))
 for i,label in STAGING.items():c.execute("INSERT OR IGNORE INTO staging_tasks VALUES(?,?,'todo','',?,?)",(i,label,S.now(),"system"))
 if c.execute("PRAGMA user_version").fetchone()[0]<6:c.execute("PRAGMA user_version=6")
def metric(method,path,status,elapsed):
 # Aggregate route family only (never filenames, IDs, URLs, secrets or query text).
 p=urllib.parse.urlsplit(path).path
 if p.startswith("/api/v7/"):key="v7/"+p.split("/")[3]
 elif p=="/v2" or p.startswith("/v2/"):key="oci"
 elif p.startswith("/api/v6/"):key="v6/"+p.split("/")[3]
 elif p.startswith("/api/v5/"):key="v5/"+p.split("/")[3]
 elif p.startswith("/api/"):key="api/"+p.split("/")[2]
 elif p.startswith("/dav"):key="dav"
 elif p.startswith("/share/"):key="share"
 elif p=="/hooks/github":key="webhook"
 else:key="public"
 # Unknown input must not create unbounded metric keys.
 families={"v7/"+x for x in ("status","inventory","scan","deploy","sandbox","attestations","operations")} | {"v6/"+x for x in ("approvals","intakes","staging","editor","releases","proof","agents","metrics","github","storage","sbom","health","seo","code-audit","ecosystem")} | {"v5/"+x for x in ("admin","files","builds","capabilities","search","trash","shares","jobs","schedules","backups","github","ai","webhooks","public-key")} | {"api/"+x for x in ("login","logout","session","state","files","uploads","projects","builds","artifacts","github")}
 if key not in families and key not in ("dav","share","webhook","public","oci"):key="other"
 key=method+" "+key
 with METRIC_LOCK:
  if len(METRICS)>=150 and key not in METRICS:key="other"
  r=METRICS[key];r["requests"]+=1;r["errors"]+=int(status>=400);r["elapsed_ms"]+=round(elapsed,2);r["max_ms"]=max(r["max_ms"],round(elapsed,2))
def observability(c):
 disk=shutil.disk_usage(S.DATA)
 with METRIC_LOCK:
  routes=[{"route":k,**v,"average_ms":round(v["elapsed_ms"]/max(1,v["requests"]),2)} for k,v in METRICS.items()]
 return {"uptime_seconds":int(time.monotonic()-START),"routes":routes,"requests":sum(r["requests"] for r in routes),"errors":sum(r["errors"] for r in routes),"database_schema":c.execute("PRAGMA user_version").fetchone()[0],"database_quick_check":c.execute("PRAGMA quick_check").fetchone()[0],"disk":{"total":disk.total,"free":disk.free},"blob_bytes":S.usage(c),"reserved_bytes":S.reserved(c),"jobs":dict(c.execute("SELECT status,COUNT(*) FROM jobs GROUP BY status")),"audit":U.verify_audit(c)}
def storage_info(c):
 logical=c.execute("SELECT COALESCE(SUM(b.size),0) FROM files f JOIN blobs b ON b.id=f.blob").fetchone()[0]
 unique=c.execute("SELECT COALESCE(SUM(size),0) FROM blobs WHERE id IN(SELECT DISTINCT blob FROM files WHERE blob IS NOT NULL)").fetchone()[0]
 versions=c.execute("SELECT COUNT(*) FROM versions").fetchone()[0]
 return {"logical_file_bytes":logical,"unique_file_bytes":unique,"deduplicated_file_bytes":logical-unique,"total_blob_bytes":S.usage(c),"reserved":S.reserved(c),"quota":S.QUOTA,"versions":versions,"uploads":c.execute("SELECT COUNT(*) FROM uploads").fetchone()[0],"webdav_path":"/dav/","webdav_scope":"read-only token; Depth 0 or 1; no remote sync","s3_backup_configured":bool(os.getenv("S3_BUCKET"))}
def utf8_file(c,i,limit=512*1024):
 f=S.get(c,"files",i)
 if f["kind"]!="file":S.fail(400,"Select a file")
 p=S.checked_blob(c,f["blob"])
 if p.stat().st_size>limit:S.fail(413,"Text file exceeds operation limit")
 try:s=p.read_text("utf-8")
 except (UnicodeError,OSError):S.fail(415,"File is not readable UTF-8 text")
 if "\x00" in s:S.fail(415,"File is not text")
 return f,s
def file_diff(c,d):
 f,original=utf8_file(c,d.get("file"))
 if d.get("expected_sha256")!=f["blob"]:S.fail(409,"File changed; reload before comparing")
 new=d.get("content")
 if not isinstance(new,str) or len(new.encode())>512*1024:S.fail(413,"Draft must be text up to 512 KiB")
 # Bound pathological diff cost by line count, and response by bytes.
 a,b=original.splitlines(),new.splitlines()
 if len(a)+len(b)>12000:S.fail(413,"Diff limited to 12,000 combined lines")
 lines=list(difflib.unified_diff(a,b,fromfile=f["name"]+" (stored)",tofile=f["name"]+" (draft)",lineterm="",n=3))
 text="\n".join(lines)
 if len(text.encode())>512*1024:S.fail(413,"Diff exceeds output limit")
 return {"diff":text,"changed":original!=new,"stored_sha256":f["blob"],"draft_sha256":digest(new.encode())}
def build(c,i):
 S.ident(i)
 b=next((x for x in S.list_builds(c) if x["id"]==i),None)
 if not b:S.fail(404,"Build not found")
 return b
def compare(c,a,b):
 old,new=build(c,a),build(c,b)
 if old["project"]!=new["project"]:S.fail(400,"Compare releases from the same project")
 a1={x["name"]:x for x in old["artifacts"]};b1={x["name"]:x for x in new["artifacts"]}
 changes=[]
 for n in sorted(a1.keys()|b1.keys()):
  x,y=a1.get(n),b1.get(n);status="added" if x is None else "removed" if y is None else "unchanged" if x["sha256"]==y["sha256"] else "changed"
  changes.append({"name":n,"status":status,"before":None if x is None else {"sha256":x["sha256"],"size":x["size"]},"after":None if y is None else {"sha256":y["sha256"],"size":y["size"]}})
 summary=dict(collections.Counter(x["status"] for x in changes))
 return {"project":old["project_name"],"from":old["version"],"to":new["version"],"changes":changes,"summary":summary,"size_delta":new["size"]-old["size"]}
def release_document(c,bid,old_id=None,kind="changelog"):
 b=build(c,bid)
 if kind not in ("changelog","announcement","video-script"):S.fail(400,"Unknown document kind")
 if kind=="video-script":
  lines=[f"# Demo video script draft — {b['project_name']} {b['version']}","0:00 — Introduce the project and version.","0:10 — Describe recorded release notes.",b["notes"] or "No release notes provided.","0:35 — Show stored artifact names and independent verification.","0:50 — Explain download and rollback. End card: CodesbyFebin."]
 elif kind=="announcement":
  lines=[f"# Release announcement draft — {b['project_name']} {b['version']}",f"Environment: {b['environment']}. Registry status: {b['status']}.","Deployment has not been independently confirmed by this draft.",b["notes"] or "No release notes provided."]
 else:lines=[f"# {b['project_name']} {b['version']} changelog",f"Environment: {b['environment']} · registry status: {b['status']}",b["notes"] or "No release notes recorded."]
 lines.extend(["## Artifacts",*[f"- {x['name']}: {x['size']} bytes; SHA-256 {x['sha256']}" for x in b["artifacts"]]])
 if old_id:
  r=compare(c,old_id,bid);lines.extend(["## Changes",*[f"- {x['status']}: {x['name']}" for x in r["changes"]]])
 return {"kind":kind,"markdown":"\n\n".join(lines),"build_id":bid,"external_publish_performed":False}
def code_audit(c,i):
 f,s=utf8_file(c,i,256*1024);patterns=[
 ("potential_eval","high",r"\beval\s*\("),("dynamic_exec","high",r"\bexec\s*\("),
 ("debug_logging","low",r"console\.(?:log|debug|trace)\s*\("),("todo_marker","low",r"\b(?:TODO|FIXME|HACK|XXX)\b"),
 ("empty_catch","medium",r"catch\s*(?:\([^)]*\))?\s*\{\s*\}"),("potential_private_key","high",r"-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----"),
 ("potential_token","high",r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b")]
 findings=[]
 for n,line in enumerate(s.splitlines(),1):
  for rule,severity,pattern in patterns:
   if re.search(pattern,line):findings.append({"rule":rule,"severity":severity,"line":n})
  if len(line)>180:findings.append({"rule":"long_line","severity":"low","line":n})
  if len(findings)>=500:break
 return {"file":i,"name":f["name"],"sha256":f["blob"],"lines":len(s.splitlines()),"findings":findings[:500],"truncated":len(findings)>=500,"note":"Heuristic static indicators, no code execution, no secret values, not a vulnerability verdict"}
class MetadataParser(HTMLParser):
 def __init__(self):super().__init__(convert_charrefs=True);self.titles=[];self.h1=0;self.in_title=False;self.meta={};self.canon=[];self.images=0;self.noalt=0;self.lang=""
 def handle_starttag(self,tag,attrs):
  d=dict(attrs)
  if tag=="html":self.lang=d.get("lang","")
  if tag=="title":self.in_title=True;self.titles.append("")
  if tag=="h1":self.h1+=1
  if tag=="meta":
   k=d.get("name") or d.get("property")
   if k:self.meta[k.lower()]=d.get("content","")
  if tag=="link" and "canonical" in (d.get("rel") or "").lower().split():self.canon.append(d.get("href",""))
  if tag=="img":self.images+=1;self.noalt+=int("alt" not in d)
 def handle_endtag(self,tag):
  if tag=="title":self.in_title=False
 def handle_data(self,data):
  if self.in_title and self.titles:self.titles[-1]+=data
def seo_audit(c,i):
 f,s=utf8_file(c,i,256*1024);p=MetadataParser();p.feed(s);titles=[x.strip() for x in p.titles]
 return {"file":i,"name":f["name"],"sha256":f["blob"],"checks":{"single_nonempty_title":len(titles)==1 and bool(titles[0]),"meta_description":bool(p.meta.get("description")),"single_h1":p.h1==1,"canonical_count":len(p.canon),"og_image":bool(p.meta.get("og:image")),"html_lang":bool(p.lang),"images_without_alt":p.noalt,"robots":p.meta.get("robots","not specified")},"note":"Static uploaded HTML only; no live site crawl, Search Console, speed, or indexing claim"}
def sbom(c):
 inv=U.dependencies(c);components=[];seen=set()
 for x in inv["components"]:
  key=(x["ecosystem"],x["name"],x["version_or_range"],x["kind"])
  if key in seen:continue
  seen.add(key)
  item={"type":"library","name":x["name"],"properties":[{"name":"gitdrive:ecosystem","value":x["ecosystem"]},{"name":"gitdrive:sourceKind","value":x["kind"]},{"name":"gitdrive:manifest","value":x["manifest"]}]}
  if x["kind"]=="locked":item["version"]=x["version_or_range"]
  else:item["properties"].append({"name":"gitdrive:declaredVersionOrRange","value":x["version_or_range"]})
  components.append(item)
 return {"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"metadata":{"properties":[{"name":"gitdrive:scope","value":"Parsed uploaded manifests; incomplete inventory, no CVE assessment"},{"name":"gitdrive:manifestCount","value":str(inv["manifests"])},{"name":"gitdrive:truncated","value":str(inv["truncated"]).lower()}]},"components":components}
def parse_expected(c,d,f):
 given=d.get("expected_sha256","")
 if d.get("checksum_file"):
  _,txt=utf8_file(c,d["checksum_file"],256*1024)
  matches=[]
  for line in txt.splitlines():
   m=re.fullmatch(r"([a-fA-F0-9]{64})\s+\*?(.+?)\s*",line.strip())
   if m and m[2]==f["name"]:matches.append(m[1].lower())
  if len(matches)!=1:S.fail(400,"Checksum file must contain exactly one entry with the uploaded filename")
  if given and (not isinstance(given,str) or given.lower()!=matches[0]):S.fail(400,"Conflicting checksum inputs")
  given=matches[0]
 if not isinstance(given,str) or not re.fullmatch("[a-fA-F0-9]{64}",given):S.fail(400,"Supply trusted expected SHA-256 or checksum-list file")
 return given.lower()
def inspect_zip(path):
 result={"entries":[],"count":0,"crc_verified":False,"issues":[]}
 try:
  S.guard_zip(path)
  with zipfile.ZipFile(path) as z:
   infos=S.safe_zip_entries(z);result["count"]=len(infos)
   if len(infos)>2000:S.fail(413,"Intake entry limit exceeded")
   total=sum(x.file_size for x in infos)
   if total>128*1024**2:S.fail(413,"Intake uncompressed limit exceeds 128 MiB")
   names=set()
   for x in infos:
    n=x.filename
    if (not n or "\\" in n or n.startswith("/") or re.match(r"^[A-Za-z]:",n) or any(p in ("..",".") for p in n.split("/")) or "//" in n or n in names or x.flag_bits&1 or stat.S_ISLNK(x.external_attr>>16)):
     result["issues"].append("Unsafe, duplicate, encrypted or symbolic entry: "+n[:200])
    names.add(n)
    result["entries"].append({"name":n[:300],"size":x.file_size,"directory":x.is_dir()})
   if not result["issues"]:
    for x in infos:
     if x.is_dir():continue
     with z.open(x) as f:
      total_read=0
      while b:=f.read(1024*1024):
       total_read+=len(b)
       if total_read>x.file_size:S.fail(400,"ZIP decompression exceeds declared size")
      if total_read!=x.file_size:S.fail(400,"ZIP member size mismatch")
    result["crc_verified"]=True
 except S.Err as e:result["issues"].append(e.msg)
 except (zipfile.BadZipFile,RuntimeError,NotImplementedError,OSError,ValueError):result["issues"].append("Invalid or unsupported ZIP data")
 return result
def intake(c,d):
 f=S.get(c,"files",d.get("file"))
 if f["kind"]!="file":S.fail(400,"Select uploaded binary")
 expected=parse_expected(c,d,f);p=S.checked_blob(c,f["blob"])
 with p.open("rb") as src:actual=file_digest(src,"sha256").hexdigest()
 matched=actual==expected and actual==f["blob"]
 z=inspect_zip(p) if f["name"].lower().endswith(".zip") else None
 verified=matched and (z is None or (z["crc_verified"] and not z["issues"]))
 i=S.uid();report={"id":i,"file_id":f["id"],"name":f["name"],"size":p.stat().st_size,"actual_sha256":actual,"expected_sha256":expected,"checksum_match":matched,"zip":z,"verified":verified,"note":"Checks byte integrity against supplied expected digest; not authenticity, malware scanning, or test execution"}
 c.execute("INSERT INTO intakes VALUES(?,?,?,?,?,?,?,?,?)",(i,f["id"],f["name"],actual,expected,json.dumps(report),int(verified),U.actor(),S.now()))
 S.audit(c,"intake.verified" if verified else "intake.failed",f["name"]);return report
def staging_update(c,i,d):
 if i not in STAGING:S.fail(404,"Unknown staging gate")
 if d.get("intake_id"):
  if i!="package":S.fail(400,"Package intake evidence applies only to package gate")
  rec=S.get(c,"intakes",d["intake_id"])
  if not rec["verified"] or not (json.loads(rec["report"]).get("zip") or {}).get("crc_verified"):S.fail(409,"A verified ZIP intake is required")
  status="verified";evidence="Verified byte intake "+rec["id"]+" · "+rec["sha256"]
 else:
  status=d.get("status")
  if status not in ("todo","recorded"):S.fail(400,"Use recorded for manual evidence; verified requires a successful intake")
  evidence=S.text(d.get("evidence",""),2000,status=="recorded")
 c.execute("UPDATE staging_tasks SET status=?,evidence=?,updated=?,actor=? WHERE id=?",(status,evidence,S.now(),U.actor(),i))
 S.audit(c,"staging.updated",i+" "+status);return {"id":i,"status":status,"evidence":evidence}
def ref(v):
 v=S.text(v,200,True)
 if not re.fullmatch(r"[A-Za-z0-9._/-]+",v) or v.startswith(("/", ".")) or v.endswith(("/", ".")) or ".." in v or "//" in v or "@{" in v or any(x.endswith(".lock") or x.startswith(".") for x in v.split("/")):S.fail(400,"Invalid Git ref")
 return v
def validate_approval(c,kind,d):
 if not isinstance(kind,str) or kind not in APPROVAL_KINDS or not isinstance(d,dict):S.fail(400,"Unsupported approval operation")
 if kind=="promote_build":
  b=build(c,d.get("build"));return {"build":b["id"],"artifact_digest":digest(canonical(b["artifacts"]))}
 if kind=="create_text":
  name=S.name(d.get("name"));pa=S.parent(c,d.get("parent",""));content=d.get("content")
  if not isinstance(content,str) or len(content.encode())>256*1024:S.fail(413,"Text draft limited to 256 KiB")
  return {"name":name,"parent":pa,"content":content}
 if kind=="webhook_notify":
  return {"message":S.text(d.get("message"),2000,True)}
 r=S.repo(d.get("repo"));v={"repo":r}
 if kind=="github_issue":v.update(title=S.text(d.get("title"),200,True),body=S.text(d.get("body",""),10000))
 elif kind=="github_dispatch":
  w=S.text(d.get("workflow"),120,True)
  if not re.fullmatch(r"[A-Za-z0-9_.-]+",w) or w in (".",".."):S.fail(400,"Invalid workflow ID or filename")
  v.update(workflow=w,ref=ref(d.get("ref")))
 elif kind=="github_merge":
  head=S.text(d.get("head_sha"),64,True)
  if not re.fullmatch(r"[a-fA-F0-9]{40}",head):S.fail(400,"Exact GitHub head commit SHA required")
  method=d.get("merge_method","merge")
  if method not in ("merge","squash","rebase"):S.fail(400,"Invalid merge method")
  v.update(number=S.number(d.get("number"),1,2**31-1),head_sha=head.lower(),merge_method=method)
 elif kind=="github_rerun":v["run_id"]=S.number(d.get("run_id"),1,2**63-1)
 elif kind=="github_branch":
  sha=S.text(d.get("sha"),40,True)
  if not re.fullmatch(r"[a-fA-F0-9]{40}",sha):S.fail(400,"Exact base commit SHA required")
  v.update(branch=ref(d.get("branch")),sha=sha.lower())
 elif kind=="github_release_draft":v.update(tag=ref(d.get("tag")),name=S.text(d.get("name"),200,True),body=S.text(d.get("body",""),10000),target=ref(d.get("target","main")))
 elif kind=="github_publish_release":v["release_id"]=S.number(d.get("release_id"),1,2**63-1)
 return v
def propose(c,kind,payload):
 p=validate_approval(c,kind,payload);i=S.uid();h=digest(canonical(p))
 if c.execute("SELECT COUNT(*) FROM approvals WHERE status IN('pending','approved','executing')").fetchone()[0]>=100:S.fail(409,"Active approval limit reached")
 c.execute("INSERT INTO approvals(id,kind,payload,payload_sha256,proposer,status,created) VALUES(?,?,?,?,?,'pending',?)",(i,kind,json.dumps(p),h,U.actor(),S.now()))
 S.audit(c,"approval.proposed",kind+" "+i)
 return {"id":i,"kind":kind,"status":"pending","payload_sha256":h}
def approval_row(c,i):
 r=S.get(c,"approvals",i);r["payload"]=json.loads(r["payload"]);r["result"]=json.loads(r["result"]) if r["result"] else None;return r
def review(c,i,d):
 U.require_admin();a=approval_row(c,i)
 decision=d.get("decision")
 if a["status"]!="pending":S.fail(409,"Approval is not pending")
 if decision not in ("approved","rejected") or d.get("confirm") is not True:S.fail(400,"Confirm approval/rejection explicitly")
 if d.get("payload_sha256")!=a["payload_sha256"] or digest(canonical(a["payload"]))!=a["payload_sha256"]:S.fail(409,"Payload changed")
 c.execute("UPDATE approvals SET status=?,reviewer=?,reviewed=? WHERE id=?",(decision,U.actor(),S.now(),i));S.audit(c,"approval."+decision,i)
 return {"id":i,"status":decision}
def webhook_notify(p):
 endpoint=os.getenv("OUTBOUND_WEBHOOK_URL","");secret=os.getenv("OUTBOUND_WEBHOOK_SECRET","")
 if not endpoint or not secret:S.fail(503,"Configure outbound webhook URL and secret")
 u=urllib.parse.urlsplit(endpoint)
 if u.scheme!="https" or not u.hostname or u.username or u.password or u.fragment:S.fail(503,"Outbound webhook requires an operator-configured HTTPS URL")
 body=canonical({"event":"gitdrive.notification","message":p["message"],"time":S.now()})
 class NoRedirect(urllib.request.HTTPRedirectHandler):
  def redirect_request(self,*args,**kwargs):return None
 try:
  req=urllib.request.Request(endpoint,data=body,headers={"Content-Type":"application/json","X-GitDrive-Signature":"sha256="+hmac.new(secret.encode(),body,hashlib.sha256).hexdigest()},method="POST")
  with urllib.request.build_opener(NoRedirect()).open(req,timeout=20) as r:return {"http_status":r.status,"accepted":True}
 except (urllib.error.URLError,TimeoutError):S.fail(502,"Outbound notification outcome uncertain")
def external_execute(kind,p):
 if kind=="webhook_notify":return webhook_notify(p)
 r="/repos/"+p["repo"]
 if kind=="github_issue":return U.github_request(r+"/issues","POST",{"title":p["title"],"body":p["body"]})
 if kind=="github_dispatch":return U.github_request(r+"/actions/workflows/"+p["workflow"]+"/dispatches","POST",{"ref":p["ref"]})
 if kind=="github_merge":
  result=U.github_request(r+"/pulls/"+str(p["number"])+"/merge","PUT",{"sha":p["head_sha"],"merge_method":p["merge_method"]})
  if not isinstance(result,dict) or result.get("merged") is not True:S.fail(409,"GitHub did not report a successful merge")
  return result
 if kind=="github_rerun":return U.github_request(r+"/actions/runs/"+str(p["run_id"])+"/rerun","POST",{})
 if kind=="github_branch":return U.github_request(r+"/git/refs","POST",{"ref":"refs/heads/"+p["branch"],"sha":p["sha"]})
 if kind=="github_release_draft":return U.github_request(r+"/releases","POST",{"tag_name":p["tag"],"target_commitish":p["target"],"name":p["name"],"body":p["body"],"draft":True})
 if kind=="github_publish_release":return U.github_request(r+"/releases/"+str(p["release_id"]),"PATCH",{"draft":False})
 S.fail(400,"Unknown external operation")
def execute(h,i,d):
 U.require_admin()
 if d.get("confirm") is not True:S.fail(400,"Explicit execution confirmation required")
 with S.LOCK,S.db() as c:
  a=approval_row(c,i)
  if a["status"]!="approved":S.fail(409,"Approval must be reviewed and executable exactly once")
  if d.get("payload_sha256")!=a["payload_sha256"] or digest(canonical(a["payload"]))!=a["payload_sha256"]:S.fail(409,"Approval payload hash mismatch")
  kind,p=a["kind"],a["payload"]
  c.execute("UPDATE approvals SET status='executing' WHERE id=?",(i,));S.audit(c,"approval.executing",i)
 # Commit executing before external write; no replay after timeout or crash.
 try:
  if kind in ("create_text","promote_build"):
   with S.LOCK,S.db() as c:
    if kind=="create_text":result=h.mutate(c,"/api/files","POST",{"kind":"file",**p})
    else:
     b=build(c,p["build"])
     if digest(canonical(b["artifacts"]))!=p["artifact_digest"]:S.fail(409,"Build artifact metadata changed")
     result=h.mutate(c,"/api/builds/"+p["build"],"PATCH",{"status":"production"})
    U.sync_index(c);c.execute("UPDATE approvals SET status='executed',result=?,finished=? WHERE id=?",(json.dumps(result),S.now(),i));S.audit(c,"approval.executed",i);S.gc(c)
    return {"id":i,"status":"executed","result":result}
  result=external_execute(kind,p);status="executed"
 except S.Err as e:
  result={"error":e.msg};status="uncertain" if e.status==502 else "failed"
 except Exception as e:result={"error":"Operation failed: "+type(e).__name__};status="uncertain" if kind not in ("create_text","promote_build") else "failed"
 with S.LOCK,S.db() as c:
  c.execute("UPDATE approvals SET status=?,result=?,finished=? WHERE id=?",(status,json.dumps(result),S.now(),i));S.audit(c,"approval."+status,i)
 return {"id":i,"status":status,"result":result}
def github_read(q):
 U.require_admin();r=S.repo(q.get("repo",[""])[0]);kind=q.get("kind",["pages"])[0];base="/repos/"+r
 if kind=="pages":path=base+"/pages"
 elif kind=="file-history":path=base+"/commits?per_page=30&path="+urllib.parse.quote(S.text(q.get("path",[""])[0],500,True),safe="")
 elif kind=="dependabot":path=base+"/dependabot/alerts?per_page=30"
 elif kind=="jobs":
  rid=q.get("run_id",[""])[0]
  if not re.fullmatch(r"\d{1,19}",rid):S.fail(400,"Run ID required")
  path=base+"/actions/runs/"+rid+"/jobs?per_page=30"
 elif kind=="rate":path="/rate_limit"
 else:S.fail(400,"Unknown live resource")
 raw=U.github_request(path)
 # Display actual GitHub response, not synthesized state. Truncate to bounded result.
 return {"repo":r,"kind":kind,"data":raw}
def documentation(c,i):
 p=S.get(c,"projects",i);bs=[b for b in S.list_builds(c) if b["project"]==i]
 return {"markdown":f"# {p['name']}\n\n{p['description'] or 'No description recorded.'}\n\nRepository reference: {p['repo'] or 'not set'}\n\nDefault environment: {p['environment']}\n\n## Stored releases\n"+"\n".join(f"- {b['version']} — {b['status']}, {len(b['artifacts'])} artifacts, {b['size']} bytes" for b in bs),"note":"Generated from stored metadata; not a repository code analysis"}
def agent_run(h,d):
 kind=d.get("agent")
 if not isinstance(kind,str) or kind not in AGENTS:S.fail(400,"Unknown agent")
 result=None
 if kind in ("repository-manager","build-engineer") and d.get("repo"):
  U.require_admin();result=U.github_overview({"repo":[d["repo"]],"kind":["runs" if kind=="build-engineer" else "branches"]})
 else:
  with S.LOCK,S.db() as c:
   if kind=="repository-manager":result={"projects":S.rows(c.execute("SELECT * FROM projects ORDER BY name"))}
   elif kind=="build-engineer":result={"builds":[{"name":b["project_name"],"version":b["version"],"status":b["status"],"artifacts":len(b["artifacts"])} for b in S.list_builds(c)],"note":"Local artifact registry; not evidence of CI execution"}
   elif kind=="code-auditor":result=code_audit(c,d.get("file"))
   elif kind=="release-manager":result=release_document(c,d.get("build"),d.get("previous") or None)
   elif kind=="documentation":result=documentation(c,d.get("project"))
   elif kind in ("dependency-manager","security","backup","qa"):
    U.require_admin();result=U.enqueue(c,{"dependency-manager":"dependencies","security":"security","backup":"backup","qa":"integrity"}[kind])
   elif kind=="deployment":result=propose(c,"github_dispatch",d.get("payload",{}))
   elif kind=="seo":result=seo_audit(c,d.get("file"))
   elif kind=="research":result={"results":U.search(c,d.get("query","")),"note":"Workspace search only"}
   else:S.fail(400,"Unsupported agent")
 with S.LOCK,S.db() as c:
  i=S.uid();c.execute("INSERT INTO agent_runs VALUES(?,?,?,?,?)",(i,kind,U.actor(),S.now(),json.dumps(result)));S.audit(c,"agent.run",kind)
 return {"id":i,"agent":kind,"result":result}
def dav_auth(h,c):
 auth=h.headers.get("Authorization","")
 token=None
 if auth.startswith("Bearer "):token=auth[7:]
 elif auth.startswith("Basic "):
  try:
   raw=base64.b64decode(auth[6:],validate=True).decode();user,token=raw.split(":",1)
   if user!="gitdrive":token=None
  except (UnicodeError,ValueError):pass
 if not token or len(token)>128 or not c.execute("SELECT 1 FROM api_tokens WHERE token_hash=? AND expires>?",(digest(token.encode()),S.now())).fetchone():return False
 return True
def dav(h,path,m):
 if m not in ("GET","HEAD","PROPFIND","OPTIONS"):return h.respond(405,{"error":"Read-only DAV access"},{"Allow":"GET, HEAD, PROPFIND, OPTIONS"})
 with S.LOCK,S.db() as c:
  if not dav_auth(h,c):return h.respond(401,{"error":"DAV read token required"},{"WWW-Authenticate":'Basic realm="GitDrive read-only DAV"'})
  if m=="OPTIONS":return h.respond(200,b"",{"Allow":"GET, HEAD, PROPFIND, OPTIONS"},ctype="text/plain")
  if path not in ("/dav","/dav/") and not path.startswith("/dav/"):S.fail(404,"DAV path not found")
  tail=path[5:].strip("/") if path.startswith("/dav/") else "";segments=[]
  if tail:
   for x in tail.split("/"):
    n=urllib.parse.unquote(x)
    if S.name(n)!=n:S.fail(400,"Invalid DAV path")
    segments.append(n)
  current=None;pa=""
  for idx,n in enumerate(segments):
   row=c.execute("SELECT * FROM files WHERE parent=? AND name=? COLLATE NOCASE",(pa,n)).fetchone()
   if not row:S.fail(404,"DAV item not found")
   current=dict(row);pa=current["id"]
   if current["kind"]!="folder" and idx!=len(segments)-1:S.fail(404,"DAV path not found")
  if m in ("GET","HEAD"):
   if not current or current["kind"]!="file":S.fail(400,"Use PROPFIND on folders")
   return h.download(S.checked_blob(c,current["blob"]),current["name"],current["mime"])
  depth=h.headers.get("Depth","1")
  if depth not in ("0","1"):S.fail(403,"Only DAV Depth 0 or 1 supported")
  if h.headers.get("Content-Length") not in (None,"0"):h.body(32*1024) # bounded, never resolve client XML
  ns="DAV:";ET.register_namespace("D",ns);root=ET.Element("{DAV:}multistatus")
  items=[(current,segments)]
  if depth=="1" and (not current or current["kind"]=="folder"):
   children=S.rows(c.execute("SELECT * FROM files WHERE parent=? ORDER BY name LIMIT 1001",(pa,)))
   if len(children)>1000:S.fail(413,"Folder listing exceeds DAV limit")
   items.extend((x,segments+[x["name"]]) for x in children)
  for f,parts in items:
   rr=ET.SubElement(root,"{DAV:}response");isdir=not f or f["kind"]=="folder"
   ET.SubElement(rr,"{DAV:}href").text="/dav/"+"/".join(urllib.parse.quote(n,safe="") for n in parts)+("/" if isdir and parts else "")
   ps=ET.SubElement(rr,"{DAV:}propstat");prop=ET.SubElement(ps,"{DAV:}prop")
   ET.SubElement(prop,"{DAV:}displayname").text=f["name"] if f else "GitDrive"
   rt=ET.SubElement(prop,"{DAV:}resourcetype")
   if isdir:ET.SubElement(rt,"{DAV:}collection")
   else:
    sz=c.execute("SELECT size FROM blobs WHERE id=?",(f["blob"],)).fetchone()[0]
    ET.SubElement(prop,"{DAV:}getcontentlength").text=str(sz)
    ET.SubElement(prop,"{DAV:}getetag").text='"'+f["blob"]+'"'
    ET.SubElement(prop,"{DAV:}getcontenttype").text=f["mime"]
   if f:ET.SubElement(prop,"{DAV:}getlastmodified").text=email.utils.formatdate(f["updated"]/1000,usegmt=True)
   ET.SubElement(ps,"{DAV:}status").text="HTTP/1.1 200 OK"
  return h.respond(207,ET.tostring(root,encoding="utf-8",xml_declaration=True),ctype="application/xml; charset=utf-8")
def dispatch(h,p,q,m):
 if not p.startswith("/api/v6/"):return False
 d=h.js() if m in ("POST","PATCH","DELETE") else None
 if p=="/api/v6/github/read" and m=="GET":h.respond(200,github_read(q));return True
 if p=="/api/v6/agents/run" and m=="POST":h.respond(201,agent_run(h,d));return True
 if (a:=re.fullmatch(r"/api/v6/approvals/([a-f0-9]{32})/execute",p)) and m=="POST":h.respond(200,execute(h,a[1],d));return True
 with S.LOCK,S.db() as c:
  out=None;code=200
  if p=="/api/v6/metrics" and m=="GET":out=observability(c)
  elif p=="/api/v6/storage" and m=="GET":out=storage_info(c)
  elif p=="/api/v6/editor/diff" and m=="POST":out=file_diff(c,d)
  elif p=="/api/v6/code-audit" and m=="POST":out=code_audit(c,d.get("file"))
  elif p=="/api/v6/seo" and m=="POST":out=seo_audit(c,d.get("file"))
  elif p=="/api/v6/sbom" and m=="GET":out=sbom(c)
  elif p=="/api/v6/releases/compare" and m=="GET":out=compare(c,q.get("from",[""])[0],q.get("to",[""])[0])
  elif p=="/api/v6/releases/document" and m=="GET":out=release_document(c,q.get("build",[""])[0],q.get("previous",[None])[0] or None,q.get("kind",["changelog"])[0])
  elif (a:=re.fullmatch(r"/api/v6/releases/latest/([a-f0-9]{32})",p)) and m=="GET":
   S.get(c,"projects",a[1]);b=c.execute("SELECT id FROM builds WHERE project=? AND status='production'",(a[1],)).fetchone()
   out={"production":build(c,b[0]) if b else None}
  elif p=="/api/v6/proof/verify" and m=="POST":
   try:payload=verify_receipt(d.get("receipt"),d.get("trusted_fingerprint"))
   except (ValueError,TypeError,KeyError,AttributeError):S.fail(400,"Invalid signature, trusted key or Merkle receipt")
   out={"verified":True,"payload":payload,"note":"Receipt signature only; independently verify artifact bytes from release ZIP using proof.py"}
  elif p=="/api/v6/intakes" and m=="POST":out=intake(c,d);code=201
  elif p=="/api/v6/intakes" and m=="GET":out={"intakes":S.rows(c.execute("SELECT id,file_id,name,sha256,expected,verified,actor,created FROM intakes ORDER BY created DESC LIMIT 100"))}
  elif (a:=re.fullmatch(r"/api/v6/intakes/([a-f0-9]{32})",p)) and m=="GET":out=json.loads(S.get(c,"intakes",a[1])["report"])
  elif (a:=re.fullmatch(r"/api/v6/intakes/([a-f0-9]{32})/build",p)) and m=="POST":
   rec=S.get(c,"intakes",a[1]);f=S.get(c,"files",rec["file_id"])
   if not rec["verified"] or f["blob"]!=rec["sha256"]:S.fail(409,"Verified source file changed or intake failed")
   with S.checked_blob(c,f["blob"]).open("rb") as stream:actual=file_digest(stream,"sha256").hexdigest()
   if actual!=rec["sha256"]:S.fail(409,"Stored intake bytes no longer verify")
   out=h.mutate(c,"/api/builds","POST",{"project":d.get("project"),"version":d.get("version"),"environment":d.get("environment","development"),"notes":d.get("notes",""),"files":[f["id"]]});code=201
  elif p=="/api/v6/staging" and m=="GET":out={"tasks":S.rows(c.execute("SELECT * FROM staging_tasks ORDER BY id"))}
  elif (a:=re.fullmatch(r"/api/v6/staging/([a-z]+)",p)) and m=="PATCH":U.require_admin();out=staging_update(c,a[1],d)
  elif p=="/api/v6/approvals" and m=="POST":out=propose(c,d.get("kind"),d.get("payload"));code=201
  elif p=="/api/v6/approvals" and m=="GET":
   if U.role()=="admin":out={"approvals":S.rows(c.execute("SELECT id,kind,payload_sha256,proposer,status,reviewer,created,reviewed,finished FROM approvals ORDER BY created DESC LIMIT 100"))}
   else:out={"approvals":S.rows(c.execute("SELECT id,kind,payload_sha256,proposer,status,reviewer,created,reviewed,finished FROM approvals WHERE proposer=? ORDER BY created DESC LIMIT 100",(U.actor(),)))}
  elif (a:=re.fullmatch(r"/api/v6/approvals/([a-f0-9]{32})",p)) and m=="GET":
   x=approval_row(c,a[1])
   if U.role()!="admin" and x["proposer"]!=U.actor():S.fail(403,"Not your proposal")
   out=x
  elif (a:=re.fullmatch(r"/api/v6/approvals/([a-f0-9]{32})/review",p)) and m=="POST":out=review(c,a[1],d)
  elif p=="/api/v6/agents" and m=="GET":out={"catalog":[{"id":k,"description":v} for k,v in AGENTS.items()],"runs":S.rows(c.execute("SELECT id,agent,actor,created FROM agent_runs WHERE actor=? OR ?='admin' ORDER BY created DESC LIMIT 100",(U.actor(),U.role())))}
  elif (a:=re.fullmatch(r"/api/v6/agents/([a-f0-9]{32})",p)) and m=="GET":
   x=S.get(c,"agent_runs",a[1])
   if U.role()!="admin" and x["actor"]!=U.actor():S.fail(403,"Agent run belongs to another account")
   x["result"]=json.loads(x["result"]);out=x
  if out is None:S.fail(404,"Unknown Ultimate 6.0 endpoint")
  if m in ("POST","PATCH","DELETE"):U.sync_index(c);S.gc(c)
  c.commit();h.respond(code,out);return True
