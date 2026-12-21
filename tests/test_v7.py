"""Real HTTP, cryptography, persistence, sync and failure-mode tests; no provider stubs."""
import base64, hashlib, io, json, os, pathlib, subprocess, sys, tempfile, unittest, zipfile, time
import test_api as base
import test_ultimate as prev
import sync_client
class Ultimate7(unittest.TestCase):
 setUp=base.Integration.setUp
 tearDown=base.Integration.tearDown
 stop=base.Integration.stop
 req=base.Integration.req
 ok=base.Integration.ok
 login=base.Integration.login
 file=base.Integration.file
 upload=base.Integration.upload
 member_login=prev.Ultimate.member_login
 wait_job=prev.Ultimate.wait_job
 def start(self):
  root=pathlib.Path(self.tmp.name);key=root/"attester-private.pem";pub=root/"attester-public.pem"
  if not key.exists():
   subprocess.run(["openssl","genpkey","-algorithm","ED25519","-out",str(key)],check=True,capture_output=True)
   subprocess.run(["openssl","pkey","-in",str(key),"-pubout","-out",str(pub)],check=True,capture_output=True)
  env={**os.environ,"DRIVE_DATA":str(root),"DRIVE_PASSWORD":"test-long-password-2026","PORT":str(self.port),"DRIVE_QUOTA":str(32*1024**2),"DRIVE_MAX_FILE":str(16*1024**2),"OCI_PUSH_TOKEN":"test-push-token-actual-32chars","OCI_PULL_TOKEN":"test-pull-token-actual-32chars","ATTESTATION_PUBLIC_KEY":str(pub),"ATTESTATION_KEY_SHA256":hashlib.sha256(pub.read_bytes()).hexdigest(),"COOLIFY_URL":"","DOKPLOY_URL":"","HOSTINGER_SSH_HOST":"","SANDBOX_IMAGE":"","SIGSTORE_IDENTITY":""}
  self.proc=subprocess.Popen([sys.executable,str(base.ROOT/"server.py")],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
  for _ in range(100):
   try:
    if self.req("GET","/health")[0]==200:return
   except OSError:time.sleep(.05)
  self.fail("server unavailable")
 def registry_auth(self,push=True):
  return {"Authorization":"Basic "+base64.b64encode(("gitdrive:"+("test-push-token-actual-32chars" if push else "test-pull-token-actual-32chars")).encode()).decode(),"Cookie":""}
 def push(self,repo,data):
  h=self.registry_auth();path="/v2/"+repo+"/blobs/uploads/"
  st,_,hdr=self.req("POST",path,b"",h);self.assertEqual(st,202)
  loc=hdr["Location"];sha=hashlib.sha256(data).hexdigest()
  self.assertEqual(self.req("PATCH",loc,data[:2],h)[0],202)
  self.assertEqual(self.req("PUT",loc+"?digest=sha256:"+"0"*64,data[2:],h)[0],400)
  self.assertEqual(self.req("PUT",loc+"?digest=sha256:"+sha,data[2:],h)[0],201)
  return {"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"sha256:"+sha,"size":len(data)}
 def test_oci_push_pull_manifest_index_and_restart(self):
  self.assertEqual(self.req("GET","/v2/")[0],401)
  h=self.registry_auth();pull=self.registry_auth(False);repo="team/demo"
  self.assertEqual(self.req("GET","/v2/",extra=pull)[0],200)
  self.assertEqual(self.req("POST","/v2/"+repo+"/blobs/uploads/",b"",pull)[0],401)
  cfg=self.push(repo,b'{"architecture":"amd64"}');cfg["mediaType"]="application/vnd.oci.image.config.v1+json"
  layer=self.push(repo,b"genuine layer bytes")
  obj={"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":cfg,"layers":[layer]}
  raw=json.dumps(obj).encode();sha=hashlib.sha256(raw).hexdigest();path="/v2/"+repo+"/manifests/"
  bad={**obj,"layers":[{**layer,"digest":"sha256:"+"0"*64}]}
  self.assertEqual(self.req("PUT",path+"bad",json.dumps(bad).encode(),h)[0],400)
  self.assertEqual(self.req("PUT",path+"v1",raw,h)[0],201)
  index={"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":obj["mediaType"],"digest":"sha256:"+sha,"size":len(raw)}]}
  self.assertEqual(self.req("PUT",path+"index",json.dumps(index).encode(),h)[0],201)
  self.stop();self.start()
  st,b,hdr=self.req("GET",path+"v1",extra=pull);self.assertEqual(st,200);self.assertEqual(b,raw);self.assertEqual(hdr["Docker-Content-Digest"],"sha256:"+sha)
  self.assertEqual(self.req("HEAD",path+"sha256:"+sha,extra=pull)[0],200)
  self.assertEqual(self.ok("GET","/v2/"+repo+"/blobs/"+layer["digest"],extra=pull),b"genuine layer bytes")
  self.assertEqual(self.req("GET","/v2/other/blobs/"+layer["digest"],extra=pull)[0],404)
  self.assertEqual(self.ok("GET","/v2/"+repo+"/tags/list",extra=pull)["tags"],["index","v1"])
  self.login();f=self.file("unrelated.txt","delete me");self.ok("DELETE","/api/files/"+f["id"],{})
  self.assertEqual(self.ok("GET","/v2/"+repo+"/blobs/"+layer["digest"],extra=pull),b"genuine layer bytes")
  self.assertTrue(self.ok("GET","/api/v6/metrics")["audit"]["verified"])
 def make_artifact(self):
  self.login();f=self.file("artifact.txt","real release bytes")
  p=self.ok("POST","/api/projects",{"name":"Provenance","environment":"production"},201)
  b=self.ok("POST","/api/builds",{"project":p["id"],"version":"1","files":[f["id"]]},201)
  return self.ok("GET","/api/state")["builds"][0]["artifacts"][0],b
 def test_actual_dsse_signature_and_tamper(self):
  a,b=self.make_artifact();root=pathlib.Path(self.tmp.name)
  j={"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"artifact.txt","digest":{"sha256":a["sha256"]}}],"predicateType":"https://slsa.dev/provenance/v1","predicate":{"buildDefinition":{"buildType":"urn:test:local","externalParameters":{},"internalParameters":{},"resolvedDependencies":[]},"runDetails":{"builder":{"id":"urn:test:openssl"},"metadata":{}}}}
  payload=json.dumps(j).encode();typ=b"application/vnd.in-toto+json";pae=b"DSSEv1 "+str(len(typ)).encode()+b" "+typ+b" "+str(len(payload)).encode()+b" "+payload
  (root/"pae").write_bytes(pae)
  sig=subprocess.check_output(["openssl","pkeyutl","-sign","-inkey",str(root/"attester-private.pem"),"-rawin","-in",str(root/"pae")])
  env={"payloadType":typ.decode(),"payload":base64.b64encode(payload).decode(),"signatures":[{"sig":base64.b64encode(sig).decode()}]}
  data={"artifact":a["id"],"mode":"dsse-ed25519","evidence":env}
  r=self.ok("POST","/api/v7/attestations",data,201);self.assertTrue(r["verified"]);self.assertEqual(r["artifact_sha256"],a["sha256"])
  self.assertEqual(self.ok("GET","/api/v7/attestations/"+r["id"])["statement"],j)
  env["signatures"][0]["sig"]=base64.b64encode(b"\x00"*64).decode();self.assertEqual(self.req("POST","/api/v7/attestations",data)[0],400)
  j["subject"][0]["digest"]["sha256"]="0"*64;env["payload"]=base64.b64encode(json.dumps(j).encode()).decode()
  self.assertEqual(self.req("POST","/api/v7/attestations",data)[0],400)
 def test_sync_digests_and_conflicts(self):
  self.login();folder=self.file("Documents",kind="folder");f=self.file("notes.txt","version one",folder["id"])
  token=self.ok("POST","/api/v5/admin/tokens",{"label":"sync","days":1},201)["token"]
  url="http://127.0.0.1:"+str(self.port)
  with tempfile.TemporaryDirectory() as root:
   path=pathlib.Path(root)/"Documents"/"notes.txt"
   r=sync_client.pull(url,token,root);self.assertEqual(r["downloaded"],1);self.assertEqual(path.read_text(),"version one")
   self.assertEqual(sync_client.pull(url,token,root)["unchanged"],1)
   self.ok("PATCH","/api/files/"+f["id"],{"content":"version two","expected_sha256":hashlib.sha256(b"version one").hexdigest()})
   self.assertEqual(sync_client.pull(url,token,root)["downloaded"],1);self.assertEqual(path.read_text(),"version two")
   path.write_text("local change");self.ok("PATCH","/api/files/"+f["id"],{"content":"version three","expected_sha256":hashlib.sha256(b"version two").hexdigest()})
   self.assertEqual(sync_client.pull(url,token,root)["conflicts"],["Documents/notes.txt"]);self.assertEqual(path.read_text(),"local change")
   self.ok("DELETE","/api/files/"+f["id"],{});self.assertEqual(sync_client.pull(url,token,root)["not_deleted"],["Documents/notes.txt"]);self.assertTrue(path.exists())
 def test_configuration_and_inventory(self):
  self.login();self.assertEqual(self.ok("GET","/health")["version"],"7.0.0")
  status=self.ok("GET","/api/v7/status");self.assertTrue(status["registry"]["push"]);self.assertFalse(status["sandbox_configured"])
  self.assertEqual(self.req("POST","/api/v7/sandbox",{"code":"print(42)"})[0],503)
  self.assertEqual(self.req("POST","/api/v7/deploy",{"provider":"coolify"})[0],503)
  self.file("package.json",json.dumps({"dependencies":{"lodash":"4.17.20","react":"^18.2.0"}}))
  inv=self.ok("GET","/api/v7/inventory");self.assertEqual(inv["queries"],[{"package":{"name":"lodash","ecosystem":"npm"},"version":"4.17.20"}]);self.assertEqual(inv["skipped"][0]["name"],"react")
  self.assertEqual(self.req("POST","/api/v7/scan",{"confirm":False})[0],400)
  self.ok("POST","/api/v5/admin/members",{"username":"reader","role":"viewer","password":"reader-long-password-123"},201)
  self.member_login("reader","reader-long-password-123");self.assertEqual(self.req("GET","/api/v7/status")[0],403)
 def test_oci_backup_includes_real_blobs(self):
  layer=self.push("helm/chart",b"chart tar bytes");self.login()
  job=self.ok("POST","/api/v5/jobs",{"kind":"backup"},202);j=self.wait_job(job["id"]);self.assertEqual(j["status"],"succeeded")
  backup=next((pathlib.Path(self.tmp.name)/"backups").glob("*.zip"))
  with zipfile.ZipFile(backup) as z:self.assertEqual(z.read("blobs/"+layer["digest"][7:]),b"chart tar bytes")
if __name__=="__main__":unittest.main()
