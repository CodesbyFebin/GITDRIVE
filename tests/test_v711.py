"""Real HTTP, disk, signature and loopback transport regressions for 7.1.1."""
import http.client, hashlib, json, os, pathlib, sqlite3, subprocess, sys, time, unittest
import test_api as base
import test_ultimate as prev
from checkpoint_custody import verify_export,retain
from network_policy import RequestWindow, trusted_networks, client_address

class Operational(unittest.TestCase):
    setUp=base.Integration.setUp
    tearDown=base.Integration.tearDown
    stop=base.Integration.stop
    start=base.Integration.start
    req=base.Integration.req
    ok=base.Integration.ok
    login=base.Integration.login
    file=base.Integration.file
    member_login=prev.Ultimate.member_login
    wait_job=prev.Ultimate.wait_job
    queue=prev.Ultimate.queue
    def local(self,ip,method,path,data=None,headers=None):
        c=http.client.HTTPConnection("127.0.0.1",self.port,timeout=10,source_address=(ip,0))
        try:
            c.request(method,path,json.dumps(data) if data is not None else None,{"Content-Type":"application/json",**(headers or {})});r=c.getresponse();return r.status,r.read()
        finally:c.close()
    def test_spoofed_direct_headers_do_not_change_address_bucket(self):
        for n in range(8):
            self.assertEqual(self.req("POST","/api/login",{"username":f"unknown-{n}","password":"wrong"},{"X-Real-IP":f"192.0.2.{n+1}","X-Forwarded-For":f"192.0.2.{n+1}","X-GitDrive-Transport-Peer":f"192.0.2.{n+1}"})[0],401)
        st,_,headers=self.req("POST","/api/login",{"username":"other","password":"wrong"},{"X-Real-IP":"192.0.2.99"})
        self.assertEqual(st,429);self.assertEqual(headers["Retry-After"],"300")
        self.assertEqual(self.local("127.0.0.2","POST","/api/login",{"username":"other","password":"wrong"})[0],401)
    def test_explicit_proxy_and_untrusted_loopback(self):
        self.stop()
        env={**os.environ,"DRIVE_DATA":self.tmp.name,"DRIVE_PASSWORD":"test-long-password-2026","PORT":str(self.port),"DRIVE_TRUSTED_PROXY_CIDRS":"127.0.0.1/32"}
        self.proc=subprocess.Popen([sys.executable,str(base.ROOT/"server.py")],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        for _ in range(100):
            try:
                if self.req("GET","/health")[0]==200:break
            except OSError:time.sleep(.05)
        else:self.fail("Server not ready")
        self.assertEqual(self.req("POST","/api/login",{"password":"wrong"})[0],400)
        self.assertEqual(self.req("POST","/api/login",{"password":"wrong"},{"X-Real-IP":"192.0.2.1, 192.0.2.2"})[0],400)
        for n in range(9):
            self.assertEqual(self.req("POST","/api/login",{"username":f"remote-{n}","password":"wrong"},{"X-Real-IP":f"192.0.2.{n+1}"})[0],401)
        for n in range(8):
            self.assertEqual(self.local("127.0.0.2","POST","/api/login",{"username":f"local-{n}","password":"wrong"},{"X-Real-IP":f"192.0.2.{n+1}"})[0],401)
        self.assertEqual(self.local("127.0.0.2","POST","/api/login",{"username":"local-fresh","password":"wrong"},{"X-Real-IP":"198.51.100.1"})[0],429)
    def test_public_share_ip_and_link_limits(self):
        self.login();f=self.file("share.txt","share")
        path=self.ok("POST","/api/v5/shares",{"file":f["id"],"confirm":True},201)["path"]
        for n in range(60):self.assertEqual(self.req("HEAD",path,extra={"X-Real-IP":f"192.0.2.{n+1}"})[0],200)
        st,_,h=self.req("GET",path);self.assertEqual(st,429);self.assertEqual(h["Retry-After"],"60")
        for n in range(60):self.assertEqual(self.local("127.0.0.2","HEAD",path)[0],200)
        self.assertEqual(self.local("127.0.0.3","GET",path)[0],429)
        self.assertEqual(self.ok("GET","/api/v5/shares")["shares"][0]["downloads"],0)
    def test_blob_repair_refuses_running_owner_and_wrong_bytes(self):
        self.login();f=self.file("recovery.txt","correct recovered bytes");data=pathlib.Path(self.tmp.name)
        sha=hashlib.sha256(b"correct recovered bytes").hexdigest();blob=data/"blobs"/sha
        source=data/"recovery-source";source.write_bytes(blob.read_bytes());blob.unlink()
        for op in ("download","preview","verify","zip"):
            st,b,_=self.req("GET",f"/api/files/{f['id']}/{op}");self.assertEqual(st,500);self.assertIn("recover from a verified backup",b["error"])
        self.assertEqual(self.req("POST","/api/files/zip",{"ids":[f["id"]]})[0],500)
        job=self.queue("integrity");self.assertEqual(job["status"],"failed");self.assertIn(sha,job["result"]["failed"])
        cmd=[sys.executable,str(base.ROOT/"repair_blob.py"),"--data",str(data),"--sha256",sha,str(source)]
        self.assertNotEqual(subprocess.run(cmd,capture_output=True).returncode,0)
        self.stop()
        try:
            source.write_bytes(b"incorrect");self.assertNotEqual(subprocess.run(cmd,capture_output=True).returncode,0);self.assertFalse(blob.exists())
            source.write_bytes(b"correct recovered bytes");r=subprocess.run(cmd,capture_output=True);self.assertEqual(r.returncode,0,r.stderr);self.assertEqual(blob.read_bytes(),source.read_bytes())
        finally:self.start()
        self.assertEqual(self.ok("GET",f"/api/files/{f['id']}/download"),b"correct recovered bytes")
        self.assertTrue(self.ok("GET",f"/api/files/{f['id']}/verify")["verified"])
    def test_signed_incremental_off_host_verifier(self):
        self.login();self.file("one.txt","one");self.file("two.txt","two")
        pin=self.ok("GET","/api/v5/public-key")["fingerprint"]
        first=self.ok("GET","/api/v5/admin/audit/export?limit=1");p=verify_export(first,pin)
        self.assertEqual(p["count"],1);self.assertTrue(first["more"])
        out=pathlib.Path(self.tmp.name)/"independent-receipt.json";retain(out,first["checkpoint"])
        with self.assertRaises(FileExistsError):retain(out,first["checkpoint"])
        previous=json.loads(out.read_text())
        follow=self.ok("GET","/api/v5/admin/audit/export?after=1")
        self.assertGreater(verify_export(follow,pin,previous)["count"],1)
        with self.assertRaises(ValueError):verify_export(first,pin,previous)
        with self.assertRaises(ValueError):verify_export(follow,"0"*64,previous)
        altered=json.loads(json.dumps(follow));altered["events"][0]["detail"]="changed"
        with self.assertRaises(ValueError):verify_export(altered,pin,previous)
        self.assertEqual(self.req("GET","/api/v5/admin/audit/export?after=999999")[0],409)
        self.assertEqual(self.req("GET","/api/v5/admin/audit/export?limit=501")[0],400)
        self.ok("POST","/api/v5/admin/members",{"username":"reader","role":"viewer","password":"reader-password-123"},201)
        self.member_login("reader","reader-password-123")
        self.assertEqual(self.req("GET","/api/v5/admin/audit/export")[0],403)
    def test_orphan_full_sweep_not_every_second(self):
        self.login();f=self.file("event.txt","event")
        share=self.ok("POST","/api/v5/shares",{"file":f["id"],"confirm":True},201)
        time.sleep(1.3) # Allow the first worker maintenance tick.
        data=pathlib.Path(self.tmp.name);sha=hashlib.sha256(b"orphan").hexdigest();blob=data/"blobs"/sha;blob.write_bytes(b"orphan")
        with sqlite3.connect(data/"drive.sqlite3") as c:c.execute("INSERT INTO blobs VALUES(?,?)",(sha,6))
        time.sleep(2.1);self.assertTrue(blob.exists())
        with sqlite3.connect(data/"drive.sqlite3") as c:c.execute("UPDATE shares SET expires=0 WHERE id=?",(share["id"],))
        for _ in range(30):
            if not blob.exists():break
            time.sleep(.1)
        self.assertFalse(blob.exists())

class Policy(unittest.TestCase):
    def test_bounds_and_expiry(self):
        w=RequestWindow(2,60,2)
        self.assertTrue(w.hit("a",0));self.assertTrue(w.hit("a",1));self.assertFalse(w.hit("a",2));self.assertTrue(w.hit("b",2));self.assertFalse(w.hit("c",3))
        self.assertTrue(w.hit("c",62));self.assertEqual(len(w.buckets),1)
    def test_numeric_proxy_allowlist(self):
        with self.assertRaises(ValueError):trusted_networks("0.0.0.0/0")
        n=trusted_networks("127.0.0.1/32,2001:db8::1/128")
        self.assertEqual(client_address("::ffff:127.0.0.1",["192.0.2.100"],n),"192.0.2.100")
        self.assertEqual(client_address("127.0.0.2",["192.0.2.100"],n),"127.0.0.2")
        with self.assertRaises(ValueError):client_address("127.0.0.1",["192.0.2.1","192.0.2.2"],n)
if __name__=="__main__":unittest.main()
