"""GitDrive 7.0: production operations and independently verifiable evidence."""
from hashutil import file_digest
import base64, hashlib, hmac, json, os, re, shutil, subprocess, tempfile, urllib.request, urllib.error, urllib.parse
from pathlib import Path
import registry as R
S=U=V=None
SCHEMA="""
CREATE TABLE IF NOT EXISTS v7_operations(id TEXT PRIMARY KEY,kind TEXT NOT NULL,payload TEXT NOT NULL,payload_sha256 TEXT NOT NULL,status TEXT NOT NULL,result TEXT NOT NULL,actor TEXT NOT NULL,created INTEGER NOT NULL,updated INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS v7_attestations(id TEXT PRIMARY KEY,artifact_sha256 TEXT NOT NULL,mode TEXT NOT NULL,identity TEXT NOT NULL,statement TEXT NOT NULL,evidence TEXT NOT NULL,created INTEGER NOT NULL,actor TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS v7_scans(id TEXT PRIMARY KEY,status TEXT NOT NULL,result TEXT NOT NULL,created INTEGER NOT NULL,actor TEXT NOT NULL);
"""
def initialize(server,u,v,c):
 global S,U,V
 S,U,V=server,u,v;c.executescript(SCHEMA);R.init(server,c)
 c.execute("UPDATE v7_operations SET status='uncertain',result=?,updated=? WHERE status='running'",(json.dumps({"error":"Interrupted execution; reconcile before retrying"}),S.now()))
 c.execute("PRAGMA user_version=7")
def canonical(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode()
def decode(s,limit=512*1024):
 if not isinstance(s,str) or len(s)>limit*2:S.fail(400,"Invalid evidence")
 try:b=base64.b64decode(s,validate=True)
 except (ValueError,TypeError):S.fail(400,"Invalid base64")
 if len(b)>limit:S.fail(413,"Evidence exceeds limit")
 return b
def sha_file(p):
 with p.open("rb") as f:return file_digest(f,"sha256").hexdigest()
def artifact(c,id):
 a=c.execute("SELECT a.*,b.size FROM artifacts a JOIN blobs b ON a.blob=b.id WHERE a.id=?",(S.ident(id),)).fetchone()
 if not a:S.fail(404,"Artifact not found")
 if sha_file(S.checked_blob(c,a["blob"]))!=a["blob"]:S.fail(409,"Artifact integrity check failed")
 return dict(a)
def exact_statement(payload,sha):
 try:
  j=S.strict_json(payload);
  if j["_type"]!="https://in-toto.io/Statement/v1" or j["predicateType"]!="https://slsa.dev/provenance/v1":raise ValueError()
  if not (isinstance(j["predicate"],dict) and isinstance(j["predicate"].get("buildDefinition"),dict) and isinstance(j["predicate"].get("runDetails"),dict)):raise ValueError()
  if not isinstance(j["subject"],list) or not j["subject"] or not any(isinstance(s,dict) and s.get("digest",{}).get("sha256")==sha for s in j["subject"]):raise ValueError()
 except (ValueError,TypeError,KeyError,AssertionError,AttributeError,UnicodeError,RecursionError):S.fail(400,"SLSA statement must bind the actual artifact digest and contain v1 provenance")
 return j
def attest(c,d):
 a=artifact(c,d.get("artifact"));sha=a["blob"];mode=d.get("mode");e=d.get("evidence")
 if not isinstance(e,dict) or len(canonical(e))>512*1024:S.fail(400,"Bounded JSON evidence required")
 with tempfile.TemporaryDirectory(dir=S.DATA/"tmp") as temp:
  p=Path(temp)
  if mode=="dsse-ed25519":
   pinned=os.getenv("ATTESTATION_PUBLIC_KEY","")
   fingerprint=os.getenv("ATTESTATION_KEY_SHA256","").lower()
   if not pinned or not re.fullmatch(r"[a-f0-9]{64}",fingerprint):S.fail(503,"Pinned Ed25519 attestation public key is not configured")
   try:key=Path(pinned).read_bytes()
   except OSError:S.fail(503,"Pinned public key unavailable")
   if hashlib.sha256(key).hexdigest()!=fingerprint:S.fail(503,"Pinned public-key fingerprint mismatch")
   try:
    pt=e["payloadType"]
    if pt!="application/vnd.in-toto+json":raise ValueError()
    payload=decode(e["payload"])
    sigs=e["signatures"]
    if not isinstance(sigs,list) or not 1<=len(sigs)<=8:raise ValueError()
   except (KeyError,ValueError,TypeError):S.fail(400,"Invalid DSSE envelope")
   statement=exact_statement(payload,sha)
   pt=pt.encode();pae=b"DSSEv1 "+str(len(pt)).encode()+b" "+pt+b" "+str(len(payload)).encode()+b" "+payload
   (p/"key.pem").write_bytes(key);(p/"pae").write_bytes(pae);verified=False
   try:
    der=subprocess.run(["openssl","pkey","-pubin","-in",str(p/"key.pem"),"-outform","DER"],check=True,capture_output=True,timeout=10).stdout
    if len(der)!=44 or not der.startswith(bytes.fromhex("302a300506032b6570032100")):S.fail(503,"Pinned public key is not Ed25519")
   except (OSError,subprocess.SubprocessError):S.fail(503,"Invalid pinned attestation key")
   for sig in sigs:
    if not isinstance(sig,dict):continue
    raw=decode(sig.get("sig"),64)
    if len(raw)!=64:continue
    (p/"sig").write_bytes(raw)
    try:
     r=subprocess.run(["openssl","pkeyutl","-verify","-pubin","-inkey",str(p/"key.pem"),"-rawin","-in",str(p/"pae"),"-sigfile",str(p/"sig")],capture_output=True,timeout=10)
    except (OSError,subprocess.TimeoutExpired):S.fail(503,"OpenSSL verification unavailable")
    if r.returncode==0:verified=True;break
   if not verified:S.fail(400,"DSSE signature verification failed")
   identity=fingerprint
  elif mode=="sigstore":
   tool=shutil.which("cosign");identity=os.getenv("SIGSTORE_IDENTITY","");issuer=os.getenv("SIGSTORE_ISSUER","")
   if not tool or not identity or not issuer:S.fail(503,"Cosign and pinned Sigstore identity/issuer are required")
   # Sigstore bundle v0.3 DSSE envelope. Verify exact bundle and subject, not a caller-supplied verdict.
   try:
    env=e["dsseEnvelope"]
    if env["payloadType"]!="application/vnd.in-toto+json":raise ValueError()
    payload=decode(env["payload"])
   except (KeyError,ValueError,TypeError):S.fail(400,"Sigstore DSSE bundle required")
   statement=exact_statement(payload,sha);(p/"bundle.json").write_bytes(canonical(e))
   try:r=subprocess.run([tool,"verify-blob-attestation","--bundle",str(p/"bundle.json"),"--certificate-identity",identity,"--certificate-oidc-issuer",issuer,"--type","slsaprovenance",str(S.checked_blob(c,sha))],capture_output=True,timeout=45)
   except (OSError,subprocess.TimeoutExpired):S.fail(503,"Sigstore verification unavailable")
   if r.returncode!=0:S.fail(400,"Cosign rejected attestation or trust-root retrieval failed")
  else:S.fail(400,"Unknown attestation mode")
 i=S.uid();c.execute("INSERT INTO v7_attestations VALUES(?,?,?,?,?,?,?,?)",(i,sha,mode,identity,canonical(statement).decode(),canonical(e).decode(),S.now(),U.actor()));S.audit(c,"v7.attestation",mode+" "+sha)
 return {"id":i,"verified":True,"mode":mode,"artifact_sha256":sha,"identity":identity,"statement":statement}
class NoRedirect(urllib.request.HTTPRedirectHandler):
 def redirect_request(self,*a,**k):return None
def request_json(url,method="GET",data=None,headers=None):
 u=urllib.parse.urlsplit(url)
 if u.scheme!="https" or not u.hostname or u.username or u.password or u.fragment:S.fail(503,"Provider requires an operator-configured HTTPS URL")
 req=urllib.request.Request(url,method=method,data=None if data is None else canonical(data),headers={"Accept":"application/json","Content-Type":"application/json",**(headers or {})})
 try:
  with urllib.request.build_opener(NoRedirect()).open(req,timeout=20) as r:
   b=r.read(2*1024**2+1)
   if len(b)>2*1024**2:raise ValueError()
   return json.loads(b) if b else {}
 except (urllib.error.URLError,OSError,ValueError,TimeoutError):S.fail(502,"Provider response unavailable or rejected")
def cfg(provider):
 if provider=="coolify":
  return [os.getenv("COOLIFY_URL","").rstrip("/"),os.getenv("COOLIFY_TOKEN",""),os.getenv("COOLIFY_RESOURCE_UUID","")]
 if provider=="dokploy":
  return [os.getenv("DOKPLOY_URL","").rstrip("/"),os.getenv("DOKPLOY_API_KEY",""),os.getenv("DOKPLOY_APPLICATION_ID","")]
 if provider=="hostinger":
  return [os.getenv("HOSTINGER_SSH_HOST",""),os.getenv("HOSTINGER_SSH_USER",""),os.getenv("HOSTINGER_SSH_KEY",""),os.getenv("HOSTINGER_KNOWN_HOSTS","")]
 return []
def config_stamp(provider):
 # Bind target parameters without exposing secrets; credential rotation invalidates old proposals.
 return hmac.new(S.PASSWORD.encode(),canonical(cfg(provider)),hashlib.sha256).hexdigest()
def prepare_deploy(c,d):
 provider=d.get("provider")
 if provider not in ("coolify","dokploy","hostinger"):S.fail(400,"Unknown deployment provider")
 if not cfg(provider) or not all(cfg(provider)):S.fail(503,"Deployment provider not configured")
 b=V.build(c,d.get("build"))
 if b["status"]!="production" or b["environment"]!="production":S.fail(409,"Select a promoted production release")
 U.verify_artifacts(b);a=artifact(c,d.get("artifact"))
 if a["build"]!=b["id"]:S.fail(400,"Artifact does not belong to the selected release")
 if provider!="hostinger" and not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}",b["commit_sha"]):S.fail(409,"Immutable Git commit required for provider Git redeployment")
 if provider=="hostinger" and not a["name"].lower().endswith(".zip"):S.fail(400,"Hostinger receiver requires a ZIP artifact")
 return {"provider":provider,"build":b["id"],"artifact":a["id"],"sha256":a["blob"],"commit":b["commit_sha"],"target_sha256":config_stamp(provider)}
def deploy(payload):
 provider=payload["provider"]
 if payload["target_sha256"]!=config_stamp(provider):S.fail(409,"Provider configuration changed; propose again")
 with S.db() as c:
  current=prepare_deploy(c,payload)
  if current!=payload:S.fail(409,"Production selection changed; propose again")
 if provider=="coolify":
  url,key,i=cfg(provider)
  q=urllib.parse.urlencode({"uuid":i,"force":"false"})
  r=request_json(url+"/api/v1/deploy?"+q,"POST",headers={"Authorization":"Bearer "+key})
  # Coolify can return deployment UUIDs; no provider acceptance is equated with a successful deployment.
  records=r.get("deployments",[]) if isinstance(r,dict) else []
  ids=[x.get("deployment_uuid") for x in records if isinstance(x,dict) and isinstance(x.get("deployment_uuid"),str)]
  if not ids:S.fail(502,"Coolify returned no deployment identifier")
  return {"status":"accepted","provider":provider,"deployment_ids":ids[:20],"commit_requested":payload["commit"],"artifact_sha256":payload["sha256"],"note":"Configured Git resource redeployed; verify actual provider commit and runtime independently."}
 if provider=="dokploy":
  url,key,i=cfg(provider)
  request_json(url+"/api/application.deploy","POST",{"applicationId":i},{"x-api-key":key})
  return {"status":"accepted","provider":provider,"commit_requested":payload["commit"],"artifact_sha256":payload["sha256"],"note":"Configured Git app redeployment accepted; artifact bytes were not uploaded."}
 host,user,key,known=cfg(provider)
 if not re.fullmatch(r"[A-Za-z0-9.-]+",host) or not re.fullmatch(r"[A-Za-z0-9_-]+",user) or not Path(key).is_file() or not Path(known).is_file():S.fail(503,"SSH target, pinned known_hosts, or key invalid")
 cmd=["ssh","-oBatchMode=yes","-oStrictHostKeyChecking=yes","-oUserKnownHostsFile="+known,"-oConnectTimeout=15","-oIdentitiesOnly=yes","-i",key,user+"@"+host,"gitdrive-deploy",payload["sha256"]]
 try:
  with S.blob_path(payload["sha256"]).open("rb") as f:r=subprocess.run(cmd,stdin=f,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=120)
 except (OSError,subprocess.TimeoutExpired):S.fail(502,"SSH deployment uncertain; inspect remote receiver")
 if r.returncode!=0:S.fail(502,"SSH receiver rejected artifact or activation failed")
 try:
  res=json.loads(r.stdout)
  if res["sha256"]!=payload["sha256"] or res["activated"] is not True:raise ValueError()
 except (ValueError,AssertionError,KeyError,TypeError):S.fail(502,"Remote activation evidence absent")
 return {"status":"activated","provider":"hostinger","artifact_sha256":payload["sha256"],"note":"Pinned SSH receiver acknowledged exact digest and activation; externally verify health."}
def sandbox_config():
 image=os.getenv("SANDBOX_IMAGE","")
 return bool(shutil.which("podman") and os.geteuid()!=0 and re.fullmatch(r"[a-zA-Z0-9./:_-]+@sha256:[a-f0-9]{64}",image))
def sandbox(payload):
 if not sandbox_config():S.fail(503,"Rootless Podman with a digest-pinned Python image is required")
 tool=shutil.which("podman");image=os.getenv("SANDBOX_IMAGE")
 try:info=subprocess.run([tool,"info","--format","{{.Host.Security.Rootless}}"],capture_output=True,timeout=10)
 except (OSError,subprocess.TimeoutExpired):S.fail(503,"Podman unavailable")
 if info.returncode or info.stdout.strip()!=b"true":S.fail(503,"Rootless execution is mandatory")
 name="gitdrive-"+S.uid()
 cmd=[tool,"run","--rm","--pull=never","--name",name,"-i","--network=none","--read-only","--cap-drop=ALL","--security-opt=no-new-privileges","--memory=128m","--pids-limit=32","--cpus=0.5","--user=65534:65534","--tmpfs","/tmp:rw,noexec,nosuid,nodev,size=16m","--ulimit","fsize=1048576:1048576","--log-driver=none","--entrypoint","python3",image,"-I","-S","-"]
 # Bound stdout/stderr via a streaming supervisor, not unlimited capture.
 import selectors,time
 proc=None;out=bytearray()
 try:
  with tempfile.TemporaryFile() as inp:
   inp.write(payload["code"].encode());inp.seek(0)
   proc=subprocess.Popen(cmd,stdin=inp,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
   with selectors.DefaultSelector() as sel:
    sel.register(proc.stdout,selectors.EVENT_READ);deadline=time.monotonic()+15
    while True:
     left=deadline-time.monotonic()
     if left<=0 or not sel.select(left):S.fail(408,"Sandbox deadline exceeded")
     chunk=os.read(proc.stdout.fileno(),4096)
     if not chunk:break
     out.extend(chunk)
     if len(out)>65536:S.fail(413,"Sandbox output limit exceeded")
   rc=proc.wait(timeout=3)
   if rc in (125,126,127):S.fail(503,"Container runtime could not execute configured image")
   return {"status":"completed","exit_code":rc,"stdout":out.decode("utf-8","replace"),"isolation":"rootless Podman, network none, read-only, no host mounts"}
 except (OSError,subprocess.TimeoutExpired):S.fail(502,"Sandbox runner failed")
 finally:
  if proc and proc.poll() is None:proc.kill();proc.wait()
  if proc:
   proc.stdout.close()
   try:subprocess.run([tool,"rm","-f",name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)
   except (OSError,subprocess.TimeoutExpired):pass
def operation_row(c,i):
 r=S.get(c,"v7_operations",i);r["payload"]=json.loads(r["payload"]);r["result"]=json.loads(r["result"]);return r
def operation(h,d,kind):
 U.require_admin()
 with S.LOCK,S.db() as c:
  if kind=="deploy":payload=prepare_deploy(c,d)
  elif kind=="sandbox":
   if not sandbox_config():S.fail(503,"Sandbox runner not configured")
   payload={"code":S.text(d.get("code"),16384,True),"image":os.getenv("SANDBOX_IMAGE")}
  else:S.fail(400,"Unknown operation")
  if c.execute("SELECT COUNT(*) FROM v7_operations WHERE status IN ('pending','running')").fetchone()[0]>=100:S.fail(429,"Too many pending operations")
  i=S.uid();stamp=S.sha(canonical(payload));t=S.now();c.execute("INSERT INTO v7_operations VALUES(?,?,?,?,?,?,?,?,?)",(i,kind,canonical(payload).decode(),stamp,"pending","{}",U.actor(),t,t));S.audit(c,"v7.proposed",kind+" "+i)
  return operation_row(c,i)
def execute(i,d):
 U.require_admin()
 with S.LOCK,S.db() as c:
  r=operation_row(c,i)
  if r["status"]!="pending" or r["created"]<S.now()-86400000:S.fail(409,"Operation already processed or expired")
  if d.get("confirm") is not True or d.get("payload_sha256")!=r["payload_sha256"]:S.fail(409,"Confirm exact proposal digest")
  if S.sha(canonical(r["payload"]))!=r["payload_sha256"]:S.fail(409,"Stored proposal digest mismatch")
  if r["kind"]=="sandbox" and r["payload"]["image"]!=os.getenv("SANDBOX_IMAGE"):S.fail(409,"Sandbox image changed; propose again")
  c.execute("UPDATE v7_operations SET status='running',updated=? WHERE id=?",(S.now(),i));S.audit(c,"v7.confirmed",i)
 try:
  result=deploy(r["payload"]) if r["kind"]=="deploy" else sandbox(r["payload"]);status=result["status"]
 except S.Err as e:status="uncertain" if r["kind"]=="deploy" and e.status==502 else "failed";result={"error":e.msg}
 except Exception:status="uncertain";result={"error":"Execution interrupted; inspect operator logs"}
 with S.LOCK,S.db() as c:
  c.execute("UPDATE v7_operations SET status=?,result=?,updated=? WHERE id=?",(status,canonical(result).decode(),S.now(),i));S.audit(c,"v7.result",i+" "+status);return operation_row(c,i)
def inventory(c):
 inv=U.dependencies(c);pinned=[];skipped=[];seen=set()
 eco={"npm":"npm","pypi":"PyPI","cargo":"crates.io","go":"Go"}
 for x in inv["components"]:
  v=x["version_or_range"];v=v[2:] if v.startswith("==") else v
  if not re.fullmatch(r"v?\d+(?:\.\d+)+(?:[-+._][A-Za-z0-9.+_-]+)?",v) or not re.fullmatch(r"[@A-Za-z0-9_.+/-]+",x["name"]) or x["ecosystem"] not in eco:
   skipped.append(x);continue
  k=(eco[x["ecosystem"]],x["name"],v)
  if k not in seen:seen.add(k);pinned.append({"package":{"ecosystem":k[0],"name":k[1]},"version":v})
 return {"queries":pinned,"skipped":skipped,"parse_errors":inv["errors"],"truncated":inv["truncated"]}
def vulnerability_scan(d):
 U.require_admin()
 if d.get("confirm") is not True:S.fail(400,"Confirm transmission of package names and exact versions to OSV")
 with S.db() as c:inv=inventory(c)
 queries=inv["queries"]
 if not queries:S.fail(409,"No exact dependency versions available")
 if len(queries)>200:S.fail(413,"Limit scans to 200 exact dependencies")
 out=[];status="completed"
 try:
  for i in range(0,len(queries),50):
   batch=queries[i:i+50];res=request_json("https://api.osv.dev/v1/querybatch","POST",{"queries":batch})
   records=res.get("results",[])
   if len(records)!=len(batch):S.fail(502,"OSV returned incomplete results")
   for q,r in zip(batch,records):
    if r.get("next_page_token"):S.fail(502,"OSV pagination requires reconciliation")
    vulns=r.get("vulns",[])
    if not isinstance(vulns,list) or any(not isinstance(v,dict) or not isinstance(v.get("id"),str) for v in vulns):S.fail(502,"Invalid OSV result")
    out.append({**q,"vulnerabilities":[{"id":v["id"],"modified":v.get("modified")} for v in vulns]})
 except (S.Err,AttributeError,TypeError):status="failed"
 result={"provider":"OSV","status":status,"queried":len(out),"requested":len(queries),"results":out,"skipped":inv["skipped"],"parse_errors":inv["parse_errors"],"truncated":inv["truncated"],"note":"OSV reported matches for exact versions only. No match is not proof of safety." if status=="completed" else "Provider unreachable or incomplete; no complete vulnerability verdict."}
 i=S.uid()
 with S.LOCK,S.db() as c:c.execute("INSERT INTO v7_scans VALUES(?,?,?,?,?)",(i,status,canonical(result).decode(),S.now(),U.actor()));S.audit(c,"v7.osv",i+" "+status)
 return {"id":i,**result}
def reconcile(i):
 U.require_admin()
 with S.db() as c:r=operation_row(c,i)
 if r["kind"]!="deploy" or r["status"] not in ("accepted","activated","verified","mismatch"):S.fail(409,"No accepted deployment to inspect")
 p=r["payload"];provider=p["provider"]
 if p["target_sha256"]!=config_stamp(provider):S.fail(409,"Provider configuration changed")
 if provider=="coolify":
  url,key,_=cfg(provider);ids=r["result"].get("deployment_ids",[]);observations=[]
  for id in ids:
   if not re.fullmatch(r"[A-Za-z0-9_-]{1,100}",id):S.fail(502,"Invalid provider deployment ID")
   x=request_json(url+"/api/v1/deployments/"+id,headers={"Authorization":"Bearer "+key})
   observations.append({"id":id,"status":str(x.get("status",""))[:80],"commit":str(x.get("commit",""))[:80]})
  return {"provider":provider,"expected_commit":p["commit"],"observations":observations,"commit_matches":bool(observations) and all(x["commit"]==p["commit"] for x in observations),"note":"Provider reports revision/status; runtime health must be verified separately."}
 if provider=="dokploy":
  url,key,id=cfg(provider);x=request_json(url+"/api/deployment.all?"+urllib.parse.urlencode({"applicationId":id}),headers={"x-api-key":key})
  if not isinstance(x,list):S.fail(502,"Unrecognized Dokploy deployment response")
  return {"provider":provider,"expected_commit":p["commit"],"recent":[{k:str(y[k])[:160] for k in ("deploymentId","status","commit","createdAt") if k in y} for y in x[:20] if isinstance(y,dict)],"note":"History is application-level; manually correlate the exact accepted deployment."}
 return {"provider":provider,"artifact_sha256":p["sha256"],"note":"Receiver acknowledged activation; verify external health independently."}
def dispatch(h,p,q,m):
 if not p.startswith("/api/v7/"):return False
 d=h.js() if m=="POST" else None
 if p=="/api/v7/scan" and m=="POST":h.respond(201,vulnerability_scan(d));return True
 if p in ("/api/v7/deploy","/api/v7/sandbox") and m=="POST":h.respond(201,operation(h,d,p.rsplit("/",1)[1]));return True
 a=re.fullmatch(r"/api/v7/operations/([a-f0-9]{32})/execute",p)
 if a and m=="POST":h.respond(200,execute(a[1],d));return True
 with S.db() as c:
  U.require_admin()
  if (a:=re.fullmatch(r"/api/v7/operations/([a-f0-9]{32})/provider-status",p)) and m=="GET":out=reconcile(a[1])
  elif p=="/api/v7/status" and m=="GET":
   out={"providers":{x:bool(all(cfg(x))) for x in ("coolify","dokploy","hostinger")},"registry":R.config(),"sandbox_configured":sandbox_config(),"dsse_configured":bool(os.getenv("ATTESTATION_PUBLIC_KEY") and os.getenv("ATTESTATION_KEY_SHA256")),"sigstore_configured":bool(shutil.which("cosign") and os.getenv("SIGSTORE_IDENTITY") and os.getenv("SIGSTORE_ISSUER")),"operations":S.rows(c.execute("SELECT id,kind,status,payload_sha256,created,updated FROM v7_operations ORDER BY created DESC LIMIT 50")),"attestations":S.rows(c.execute("SELECT id,artifact_sha256,mode,identity,created FROM v7_attestations ORDER BY created DESC LIMIT 50")),"scans":S.rows(c.execute("SELECT id,status,created FROM v7_scans ORDER BY created DESC LIMIT 50")),"registry_repositories":S.rows(c.execute("SELECT repo,COUNT(*) AS tags FROM oci_tags GROUP BY repo ORDER BY repo LIMIT 100"))}
  elif p=="/api/v7/attestations" and m=="POST":
   with S.LOCK:out=attest(c,d);c.commit()
  elif p=="/api/v7/inventory" and m=="GET":out=inventory(c)
  elif (a:=re.fullmatch(r"/api/v7/operations/([a-f0-9]{32})",p)) and m=="GET":out=operation_row(c,a[1])
  elif (a:=re.fullmatch(r"/api/v7/scans/([a-f0-9]{32})",p)) and m=="GET":out=json.loads(S.get(c,"v7_scans",a[1])["result"])
  elif (a:=re.fullmatch(r"/api/v7/attestations/([a-f0-9]{32})",p)) and m=="GET":
   out=S.get(c,"v7_attestations",a[1]);out["statement"]=json.loads(out["statement"]);out["evidence"]=json.loads(out["evidence"])
  else:S.fail(404,"Unknown 7.0 endpoint")
  h.respond(201 if m=="POST" else 200,out)
 return True
