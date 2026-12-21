import sys,os,time,hashlib,hmac,json,unittest,pathlib,sqlite3,zipfile,io,tempfile,subprocess,concurrent.futures,socket
import test_api as base
ROOT=base.ROOT
sys.path.insert(0,str(ROOT))
from proof import verify_zip,verify_receipt
from restore_backup import restore
from gitdrive_cli import Client
from mcp_stdio import rpc
class Ultimate(unittest.TestCase):
    setUp=base.Integration.setUp
    tearDown=base.Integration.tearDown
    stop=base.Integration.stop
    req=base.Integration.req
    ok=base.Integration.ok
    login=base.Integration.login
    file=base.Integration.file
    upload=base.Integration.upload
    def start(self):
        self.proc=subprocess.Popen([sys.executable,str(ROOT/"server.py")],env={**os.environ,"DRIVE_DATA":self.tmp.name,"DRIVE_PASSWORD":"test-long-password-2026","PORT":str(self.port),"DRIVE_MAX_FILE":str(32*1024**2),"DRIVE_QUOTA":str(64*1024**2),"GITHUB_WEBHOOK_SECRET":"test-webhook-secret-for-integration","GITHUB_TOKEN":"","AI_BASE_URL":"","AI_MODEL":"","S3_BUCKET":""},stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        for _ in range(150):
            try:
                if self.req("GET","/health")[0]==200:return
            except OSError:time.sleep(.05)
        self.fail("server unavailable")
    def member_login(self,u,pw):
        self.cookie="";self.csrf="";st,d,h=self.req("POST","/api/login",{"username":u,"password":pw});self.assertEqual(st,200,d);self.csrf=d["csrf"];self.cookie=h["Set-Cookie"].split(";")[0];return d
    def wait_job(self,i):
        for _ in range(100):
            j=self.ok("GET","/api/v5/jobs/"+i)
            if j["status"] not in ("queued","running"):return j
            time.sleep(.1)
        self.fail("background job did not complete")
    def queue(self,kind):
        j=self.ok("POST","/api/v5/jobs",{"kind":kind},202);return self.wait_job(j["id"])
    def test_roles_revocation_and_admin_boundaries(self):
        self.login();root_cookie,root_csrf=self.cookie,self.csrf
        f=self.file("readable.txt","shared text")
        self.ok("POST","/api/v5/admin/members",{"username":"Reader","role":"viewer","password":"reader-password-123"},201)
        self.ok("POST","/api/v5/admin/members",{"username":"writer","role":"editor","password":"writer-password-123"},201)
        self.assertEqual(self.member_login("Reader","reader-password-123")["role"],"viewer");reader_cookie,reader_csrf=self.cookie,self.csrf
        self.assertEqual(self.ok("GET","/api/files/"+f["id"]+"/download"),b"shared text")
        self.assertEqual(self.req("POST","/api/files",{"name":"no","kind":"folder"})[0],403)
        self.assertEqual(self.req("GET","/api/v5/admin/members")[0],403)
        self.assertEqual(self.req("GET","/api/github/repository?repo=owner/repo")[0],403)
        self.assertEqual(self.member_login("writer","writer-password-123")["role"],"editor")
        self.file("edited.txt","editor writes")
        self.assertEqual(self.req("POST","/api/v5/shares",{"file":f["id"],"confirm":True})[0],403)
        p=self.ok("POST","/api/projects",{"name":"P","environment":"production"},201)
        b=self.ok("POST","/api/builds",{"project":p["id"],"version":"v1","files":[f["id"]]},201)
        self.assertEqual(self.req("PATCH","/api/builds/"+b["id"],{"status":"production"})[0],403)
        self.cookie,self.csrf=root_cookie,root_csrf
        self.ok("PATCH","/api/v5/admin/members/reader",{"active":False})
        self.cookie,self.csrf=reader_cookie,reader_csrf;self.assertEqual(self.req("GET","/api/state")[0],401)
    def test_tokens_and_real_cli_mcp(self):
        self.login();f=self.file("guide.md","Meridian release notes")
        t=self.ok("POST","/api/v5/admin/tokens",{"label":"CLI test","days":1},201);token=t["token"]
        auth={"Authorization":"Bearer "+token,"Cookie":""}
        self.assertEqual(self.ok("GET","/api/state",extra=auth)["ultimate"]["role"],"viewer")
        self.assertEqual(self.req("POST","/api/files",{"name":"bad","kind":"folder"},auth)[0],403)
        self.assertEqual(self.req("GET","/api/v5/admin/tokens",extra=auth)[0],403)
        c=Client("http://127.0.0.1:"+str(self.port),token)
        self.assertTrue(c.verify(f["id"])["verified"])
        request={"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"gitdrive_search","arguments":{"query":"Meridian"}}}
        result=rpc(request,c);self.assertFalse(result["result"]["isError"])
        self.assertEqual(json.loads(result["result"]["content"][0]["text"])["results"][0]["id"],f["id"])
        # Real subprocess NDJSON MCP protocol against live REST server.
        inp="\n".join(json.dumps(x) for x in [{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}},{"jsonrpc":"2.0","method":"notifications/initialized"},{"jsonrpc":"2.0","id":2,"method":"tools/list"},request])+"\n"
        out=subprocess.run([sys.executable,str(ROOT/"mcp_stdio.py")],input=inp,text=True,capture_output=True,check=True,env={**os.environ,"GITDRIVE_URL":"http://127.0.0.1:"+str(self.port),"GITDRIVE_API_TOKEN":token})
        lines=[json.loads(x) for x in out.stdout.splitlines()];self.assertEqual(len(lines),3);self.assertEqual(len(lines[1]["result"]["tools"]),4);self.assertFalse(lines[2]["result"]["isError"])
        cli=subprocess.run([sys.executable,str(ROOT/"gitdrive_cli.py"),"verify",f["id"]],capture_output=True,text=True,check=True,env={**os.environ,"GITDRIVE_URL":"http://127.0.0.1:"+str(self.port),"GITDRIVE_API_TOKEN":token})
        self.assertTrue(json.loads(cli.stdout)["verified"])
        self.ok("DELETE","/api/v5/admin/tokens/"+t["id"],{});self.assertEqual(self.req("GET","/api/state",extra=auth)[0],401)
    def test_history_tags_comments_search_trash_restore(self):
        self.login();folder=self.file("tree",kind="folder");f=self.file("report.txt","alpha original",folder["id"])
        self.ok("PATCH","/api/files/"+f["id"],{"content":"bravo updated","expected_sha256":hashlib.sha256(b"alpha original").hexdigest()})
        h=self.ok("GET","/api/v5/files/"+f["id"]+"/history")["versions"];self.assertEqual(len(h),1)
        self.assertEqual(self.ok("GET","/api/v5/files/"+f["id"]+"/history/"+h[0]["id"]+"/download"),b"alpha original")
        self.ok("PATCH","/api/v5/files/"+f["id"]+"/tags",{"tags":["finance","release"]})
        self.ok("POST","/api/v5/files/"+f["id"]+"/comments",{"body":"Review completed"},201)
        self.assertEqual(self.ok("GET","/api/v5/search?q=bravo%20finance")["results"][0]["id"],f["id"])
        self.assertEqual(self.ok("GET","/api/v5/search?q=alpha")["results"],[])
        self.assertEqual(self.req("POST","/api/v5/files/"+f["id"]+"/history/"+h[0]["id"],{"expected_sha256":"bad"})[0],409)
        self.ok("POST","/api/v5/files/"+f["id"]+"/history/"+h[0]["id"],{"expected_sha256":hashlib.sha256(b"bravo updated").hexdigest()})
        self.assertEqual(self.ok("GET","/api/files/"+f["id"]+"/download"),b"alpha original")
        self.assertEqual(len(self.ok("GET","/api/v5/files/"+f["id"]+"/history")["versions"]),2)
        t=self.ok("POST","/api/v5/trash",{"file":folder["id"]},201)
        self.assertEqual(self.ok("GET","/api/v5/search?q=alpha")["results"],[])
        self.assertEqual(self.req("GET","/api/files/"+f["id"]+"/download")[0],404)
        self.stop();self.start()
        self.file("tree",kind="folder")
        self.assertEqual(self.req("POST","/api/v5/trash/"+t["id"],{})[0],409)
        self.ok("POST","/api/v5/trash/"+t["id"],{"name":"restored tree"})
        self.assertEqual(self.ok("GET","/api/files/"+f["id"]+"/download"),b"alpha original")
        self.assertEqual(self.ok("GET","/api/v5/files/"+f["id"]+"/tags")["tags"],["finance","release"])
        self.assertEqual(self.ok("GET","/api/v5/files/"+f["id"]+"/comments")["comments"][0]["body"],"Review completed")
        self.assertEqual(len(self.ok("GET","/api/v5/files/"+f["id"]+"/history")["versions"]),2)
        self.assertEqual(self.ok("GET","/api/v5/search?q=alpha")["results"][0]["id"],f["id"])
        t=self.ok("POST","/api/v5/trash",{"file":folder["id"]},201)
        self.ok("DELETE","/api/v5/trash/"+t["id"],{})
        self.assertEqual(self.ok("GET","/api/state")["usage"],0)
    def test_share_snapshot_revoke_expiry(self):
        self.login();f=self.file("private.txt","snapshot")
        self.assertEqual(self.req("POST","/api/v5/shares",{"file":f["id"]})[0],400)
        share=self.ok("POST","/api/v5/shares",{"file":f["id"],"confirm":True,"minutes":1},201)
        self.ok("PATCH","/api/files/"+f["id"],{"content":"new bytes","expected_sha256":hashlib.sha256(b"snapshot").hexdigest()})
        self.ok("DELETE","/api/files/"+f["id"],{})
        self.assertEqual(self.ok("GET",share["path"],extra={"Cookie":""}),b"snapshot")
        self.assertEqual(self.ok("GET","/api/v5/shares")["shares"][0]["downloads"],1)
        self.ok("DELETE","/api/v5/shares/"+share["id"],{})
        self.assertEqual(self.req("GET",share["path"],extra={"Cookie":""})[0],404)
        g=self.file("expiry.txt","expires");t=self.ok("POST","/api/v5/shares",{"file":g["id"],"confirm":True,"minutes":1},201)
        with sqlite3.connect(pathlib.Path(self.tmp.name)/"drive.sqlite3") as c:c.execute("UPDATE shares SET expires=0 WHERE id=?",(t["id"],))
        self.assertEqual(self.req("GET",t["path"],extra={"Cookie":""})[0],404)
    def test_release_signature_merkle_tamper(self):
        self.login();x=self.file("first.txt","one");y=self.file("second.txt","two")
        p=self.ok("POST","/api/projects",{"name":"Proof","environment":"production"},201)
        b=self.ok("POST","/api/builds",{"project":p["id"],"version":"v5","files":[x["id"],y["id"]]},201)
        fp=self.ok("GET","/api/v5/public-key")["fingerprint"]
        receipt=self.ok("GET","/api/v5/builds/"+b["id"]+"/proof")
        self.assertEqual(verify_receipt(receipt,fp)["version"],"v5")
        z=self.ok("GET","/api/builds/"+b["id"]+"/zip")
        path=pathlib.Path(self.tmp.name)/"release.zip";path.write_bytes(z)
        self.assertTrue(verify_zip(path,fp)["verified"])
        with self.assertRaises(ValueError):verify_zip(path,"0"*64)
        tamper=pathlib.Path(self.tmp.name)/"tampered.zip"
        with zipfile.ZipFile(path) as src,zipfile.ZipFile(tamper,"w") as dst:
            for n in src.namelist():dst.writestr(n,b"TWO" if n=="artifacts/second.txt" else src.read(n))
        with self.assertRaises(ValueError):verify_zip(tamper,fp)
        with zipfile.ZipFile(path) as src,zipfile.ZipFile(tamper,"w") as dst:
            for n in src.namelist():dst.writestr(n,b"{}" if n=="build.json" else src.read(n))
        with self.assertRaises(ValueError):verify_zip(tamper,fp)
        # Tamper stored disk bytes: server refuses to sign or export.
        (pathlib.Path(self.tmp.name)/"blobs"/x["blob"]).write_bytes(b"bad")
        self.assertEqual(self.req("GET","/api/v5/builds/"+b["id"]+"/proof")[0],409)
        self.assertEqual(self.req("GET","/api/builds/"+b["id"]+"/zip")[0],409)
        self.assertEqual(self.req("PATCH","/api/builds/"+b["id"],{"status":"production"})[0],409)
    def test_parallel_chunks_and_persistence(self):
        self.login();parts=[b"A"*base.CHUNK,b"B"*base.CHUNK,b"C"*15]
        f=self.ok("POST","/api/uploads",{"name":"parallel.bin","size":sum(map(len,parts))},201)
        def put(i):return self.ok("PUT","/api/uploads/"+f["id"]+"/parts/"+str(i),parts[i],extra={"X-Chunk-SHA256":hashlib.sha256(parts[i]).hexdigest()})
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:list(ex.map(put,[2,1,0]))
        put(1);self.stop();self.start()
        r=self.ok("POST","/api/uploads/"+f["id"]+"/complete",{},201)
        self.assertEqual(self.ok("GET","/api/files/"+r["id"]+"/download"),b"".join(parts))
    def test_jobs_backup_restore_integrity_and_schedules(self):
        self.login();secret="ghp_"+"x"*36
        f=self.file("source.txt","TOKEN="+secret)
        self.file("package.json",'{"dependencies":{"demo-lib":"^1.2.3"}}')
        sec=self.queue("security");self.assertEqual(sec["status"],"succeeded",sec);self.assertTrue(any(x["indicator"]=="potential_github_token" for x in sec["result"]["findings"]));self.assertNotIn(secret,json.dumps(sec))
        dep=self.queue("dependencies");self.assertEqual(dep["result"]["components"][0]["name"],"demo-lib")
        integ=self.queue("integrity");self.assertTrue(integ["result"]["verified"]);self.assertTrue(integ["result"]["audit"]["verified"])
        sched=self.ok("POST","/api/v5/schedules",{"kind":"integrity","interval_minutes":1},201)
        with sqlite3.connect(pathlib.Path(self.tmp.name)/"drive.sqlite3") as c:c.execute("UPDATE schedules SET next_run=0 WHERE id=?",(sched["id"],))
        for _ in range(40):
            jobs=self.ok("GET","/api/v5/jobs")["jobs"]
            if len([j for j in jobs if j["kind"]=="integrity"])>=2:break
            time.sleep(.15)
        else:self.fail("Schedule did not enqueue actual job")
        self.ok("DELETE","/api/v5/schedules/"+sched["id"],{})
        b=self.queue("backup");self.assertEqual(b["status"],"succeeded",b)
        blob=self.ok("GET","/api/v5/backups/"+b["result"]["backup_id"]+"/download")
        self.assertEqual(hashlib.sha256(blob).hexdigest(),b["result"]["sha256"])
        src=pathlib.Path(self.tmp.name)/"backup_download.zip";src.write_bytes(blob)
        dest=pathlib.Path(self.tmp.name)/"restored";rr=restore(src,dest,b["result"]["sha256"]);self.assertTrue(rr["restored"])
        with sqlite3.connect(dest/"drive.sqlite3") as c:
            self.assertEqual(c.execute("SELECT COUNT(*) FROM files").fetchone()[0],2)
            self.assertEqual(c.execute("SELECT COUNT(*) FROM sessions").fetchone()[0],0)
        self.assertEqual((dest/"blobs"/f["blob"]).read_bytes(),("TOKEN="+secret).encode())
        # Boot restored data in a separate live server and retrieve the original bytes.
        with socket.socket() as sock:sock.bind(("127.0.0.1",0));restored_port=sock.getsockname()[1]
        proc=subprocess.Popen([sys.executable,str(ROOT/"server.py")],env={**os.environ,"DRIVE_DATA":str(dest),"DRIVE_PASSWORD":"restored-root-password","PORT":str(restored_port)},stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        original_port,original_cookie,original_csrf=self.port,self.cookie,self.csrf
        try:
            self.port=restored_port;self.cookie="";self.csrf=""
            for _ in range(100):
                try:
                    if self.req("GET","/health")[0]==200:break
                except OSError:time.sleep(.05)
            self.assertEqual(self.req("GET","/api/state")[0],401)
            self.member_login("admin","restored-root-password")
            self.assertEqual(self.ok("GET","/api/files/"+f["id"]+"/download"),("TOKEN="+secret).encode())
        finally:
            proc.terminate();proc.wait(timeout=5)
            self.port,self.cookie,self.csrf=original_port,original_cookie,original_csrf
        with self.assertRaises(ValueError):restore(src,dest,b["result"]["sha256"])
        with self.assertRaises(ValueError):restore(src,pathlib.Path(self.tmp.name)/"bad","0"*64)
        # Verify audit alteration is detectable.
        with sqlite3.connect(pathlib.Path(self.tmp.name)/"drive.sqlite3") as c:c.execute("UPDATE audit SET detail='altered' WHERE id=(SELECT MIN(id) FROM audit)")
        self.assertFalse(self.ok("GET","/api/v5/admin/audit/verify")["verified"])
        with sqlite3.connect(pathlib.Path(self.tmp.name)/"drive.sqlite3") as c:c.execute("UPDATE audit SET entry_hash='' WHERE id=(SELECT MIN(id) FROM audit)")
        self.stop();self.start();self.assertFalse(self.ok("GET","/api/v5/admin/audit/verify")["verified"])
    def test_signed_webhook_and_provider_fail_closed(self):
        self.login();payload=json.dumps({"repository":{"full_name":"CodesbyFebin/test"},"action":"completed"}).encode();hdr={"X-GitHub-Event":"workflow_run","X-GitHub-Delivery":"11111111-2222-3333-4444-555555555555"}
        self.assertEqual(self.req("POST","/hooks/github",payload,{**hdr,"X-Hub-Signature-256":"sha256=bad"})[0],403)
        hdr["X-Hub-Signature-256"]="sha256="+hmac.new(b"test-webhook-secret-for-integration",payload,hashlib.sha256).hexdigest()
        self.assertFalse(self.ok("POST","/hooks/github",payload,202,hdr)["duplicate"])
        self.assertTrue(self.ok("POST","/hooks/github",payload,200,hdr)["duplicate"])
        self.assertEqual(len(self.ok("GET","/api/v5/webhooks")["events"]),1)
        self.assertEqual(self.req("POST","/api/v5/github/dispatch",{"repo":"owner/repo","workflow":"build.yml","ref":"main","confirm":False})[0],400)
        self.assertEqual(self.req("POST","/api/v5/github/dispatch",{"repo":"owner/repo","workflow":"build.yml","ref":"main","confirm":True})[0],503)
        self.assertEqual(self.req("POST","/api/v5/ai",{"question":"Review","confirm":False})[0],400)
        self.assertEqual(self.req("POST","/api/v5/ai",{"question":"Review","confirm":True})[0],503)
        self.assertEqual(self.req("POST","/api/v5/jobs",{"kind":"cloud_backup"})[0],503)
    def test_upgrade_from_v2_database(self):
        self.stop()
        data=pathlib.Path(self.tmp.name);shutil=__import__("shutil")
        for item in data.iterdir():
            if item.is_dir():shutil.rmtree(item)
            else:item.unlink()
        (data/"blobs").mkdir();blob=b"migration real bytes";h=hashlib.sha256(blob).hexdigest();(data/"blobs"/h).write_bytes(blob)
        fid="a"*32
        with sqlite3.connect(data/"drive.sqlite3") as c:
            c.executescript((ROOT/"tests/fixtures/v2_schema.sql").read_text())
            c.execute("INSERT INTO blobs VALUES(?,?)",(h,len(blob)))
            c.execute("INSERT INTO files(id,parent,name,kind,blob,mime,created,updated) VALUES(?,'','legacy.txt','file',?,'text/plain',1,1)",(fid,h))
            c.execute("INSERT INTO audit(time,action,detail) VALUES(1,'file.created','old')")
        self.start();self.login()
        self.assertEqual(self.ok("GET","/api/files/"+fid+"/download"),blob)
        self.assertEqual(self.ok("GET","/api/v5/search?q=migration")["results"][0]["id"],fid)
        self.assertTrue(self.ok("GET","/api/v5/admin/audit/verify")["verified"])
        self.assertEqual(self.ok("GET","/health")["version"],"6.0.0")
    def test_pwa_shell(self):
        self.login()
        for path in ("/","/app.js","/ultimate.js","/style.css","/ultimate.css","/sw.js","/manifest.webmanifest","/icon-192.png","/icon-512.png"):
            st,b,h=self.req("GET",path);self.assertEqual(st,200,path);self.assertTrue(b)
        self.assertEqual(self.req("GET","/server.py")[0],404)
        self.assertEqual(self.req("GET","/ultimate.py")[0],404)
        self.assertEqual(self.req("GET","/data/keys/signing-private.pem")[0],404)
if __name__=="__main__":unittest.main(verbosity=2)
