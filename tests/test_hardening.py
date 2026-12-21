"""Real HTTP regression tests for the security and durability audit."""
import base64, hashlib, json, os, pathlib, socket, sqlite3, subprocess, sys, tempfile, time, unittest
import test_api as base
import sync_client

class Hardening(unittest.TestCase):
    setUp=base.Integration.setUp
    tearDown=base.Integration.tearDown
    stop=base.Integration.stop
    req=base.Integration.req
    ok=base.Integration.ok
    login=base.Integration.login
    file=base.Integration.file
    upload=base.Integration.upload
    def start(self):
        self.env={**os.environ,"DRIVE_DATA":self.tmp.name,"DRIVE_PASSWORD":"test-long-password-2026","PORT":str(self.port),"DRIVE_QUOTA":str(1024*1024),"DRIVE_MAX_FILE":"65536","DRIVE_MAX_UPLOADS":"3","DRIVE_MAX_NODES":"8","DRIVE_MAX_DEPTH":"3","DRIVE_MAX_EXPORT":"65536","SANDBOX_IMAGE":"","DRIVE_ALLOWED_HOSTS":"127.0.0.1,localhost","OCI_PUSH_TOKEN":"test-audit-push-token-1234567890","OCI_PULL_TOKEN":"test-audit-pull-token-1234567890"}
        self.proc=subprocess.Popen([sys.executable,str(base.ROOT/"server.py")],env=self.env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        for _ in range(100):
            try:
                if self.req("GET","/health")[0]==200:return
            except OSError:time.sleep(.05)
        self.fail("server unavailable")
    def raw(self,raw):
        with socket.create_connection(("127.0.0.1",self.port),timeout=5) as s:
            s.sendall(raw);s.shutdown(socket.SHUT_WR)
            b=b""
            while True:
                r=s.recv(65536)
                if not r:break
                b+=r
        return int(b.split(b" ")[1])
    def oci(self,push=True):
        return {"Authorization":"Basic "+base64.b64encode(("gitdrive:"+self.env["OCI_PUSH_TOKEN" if push else "OCI_PULL_TOKEN"]).encode()).decode()}
    def test_host_and_framing(self):
        self.assertEqual(self.req("GET","/health",extra={"Host":"evil.example"})[0],421)
        self.assertEqual(self.raw(b"GET /health HTTP/1.1\r\nHost: localhost\r\nHost: localhost\r\n\r\n"),400)
        self.assertEqual(self.raw(b"GET /health HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n"),400)
        self.assertEqual(self.raw(b"GET http://localhost/health HTTP/1.1\r\nHost: localhost\r\n\r\n"),400)
        self.assertEqual(self.req("GET","/health")[0],200)
    def test_invalid_json(self):
        self.login()
        for body in [b'{"name":"a","name":"b","kind":"folder"}',b'{"name":"a","kind":"folder","extra":NaN}',b'{"name":"\\ud800","kind":"folder"}',b'{"name":"a","kind":"folder","extra":'+b'['*150+b'0'+b']'*150+b'}']:
            with self.subTest(body=body[:100]):
                self.assertEqual(self.req("POST","/api/files",body,{"Content-Type":"application/json"})[0],400)
        self.assertEqual(self.ok("GET","/api/state")["files"],[])
    def test_metadata_and_max_file(self):
        self.login()
        for i in range(3):self.ok("POST","/api/uploads",{"name":str(i)+".bin","size":0},201)
        self.assertEqual(self.req("POST","/api/uploads",{"name":"fourth.bin","size":0})[0],429)
        self.assertEqual(self.req("POST","/api/files",{"name":"large.txt","kind":"file","content":"a"*65537})[0],413)
        parent=""
        for i in range(3):parent=self.file("level"+str(i),parent=parent,kind="folder")["id"]
        self.assertEqual(self.req("POST","/api/files",{"name":"deep","kind":"folder","parent":parent})[0],400)
        for i in range(5):self.file("empty"+str(i))
        self.assertEqual(self.req("POST","/api/files",{"name":"over","kind":"folder"})[0],429)
    def test_export_amplification(self):
        self.login();a=self.file("a.txt","x"*40000);b=self.file("b.txt","x"*40000)
        self.assertEqual(self.req("POST","/api/files/zip",{"ids":[a["id"],b["id"]]})[0],413)
    def test_oci_monolithic_upload_and_scope(self):
        h=self.oci();pull=self.oci(False);path="/v2/a/b/blobs/uploads/";data=b"real-binary\x00\xff";d=hashlib.sha256(data).hexdigest()
        self.assertEqual(self.req("POST",path,data,h)[0],400)
        self.assertEqual(self.req("POST",path+"?digest=sha256:"+"0"*64,data,h)[0],400)
        st,_,headers=self.req("POST",path+"?digest=sha256:"+d,data,h)
        self.assertEqual(st,201)
        self.assertEqual(self.ok("GET",headers["Location"],extra=pull),data)
        st,_,headers=self.req("POST",path,b"",h);self.assertEqual(st,202)
        self.assertEqual(self.req("GET",headers["Location"],extra=pull)[0],401)
    def test_oci_tags_pagination_and_media_type(self):
        h=self.oci();data=b"actual config";d=hashlib.sha256(data).hexdigest()
        self.assertEqual(self.req("POST","/v2/team/demo/blobs/uploads/?digest=sha256:"+d,data,h)[0],201)
        obj={"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"digest":"sha256:"+d,"size":len(data)},"layers":[]}
        raw=json.dumps(obj).encode()
        for tag in ("alpha","beta","gamma"):self.assertEqual(self.req("PUT","/v2/team/demo/manifests/"+tag,raw,h)[0],201)
        st,b,hdr=self.req("GET","/v2/team/demo/tags/list?n=1",extra=self.oci(False));self.assertEqual((st,b["tags"]),(200,["alpha"]))
        link=hdr["Link"].split(">")[0][1:];self.assertEqual(self.ok("GET",link,extra=self.oci(False))["tags"],["beta"])
        self.assertEqual(self.req("GET","/v2/team/demo/tags/list?n=0",extra=self.oci(False))[0],400)
    def test_oci_and_drive_expiry(self):
        self.login();u=self.ok("POST","/api/uploads",{"name":"expired.bin","size":1000},201)
        st,_,h=self.req("POST","/v2/team/demo/blobs/uploads/",b"",self.oci());self.assertEqual(st,202);oid=h["Docker-Upload-UUID"]
        with sqlite3.connect(pathlib.Path(self.tmp.name)/"drive.sqlite3",timeout=5) as c:
            c.execute("UPDATE uploads SET updated=0 WHERE id=?",(u["id"],));c.execute("UPDATE oci_uploads SET updated=0 WHERE id=?",(oid,))
        for _ in range(40):
            if not self.ok("GET","/api/state")["uploads"] and self.req("GET",h["Location"],extra=self.oci())[0]==404:break
            time.sleep(.1)
        else:self.fail("stale uploads not reclaimed while running")
        self.assertFalse((pathlib.Path(self.tmp.name)/"uploads"/u["id"]).exists())
        self.assertFalse((pathlib.Path(self.tmp.name)/"oci-uploads"/oid).exists())
    def test_single_data_owner(self):
        with socket.socket() as s:s.bind(("127.0.0.1",0));port=s.getsockname()[1]
        p=subprocess.Popen([sys.executable,str(base.ROOT/"server.py")],env={**self.env,"PORT":str(port)},stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        try:
            self.assertNotEqual(p.wait(timeout=3),0)
        finally:
            if p.poll() is None:p.terminate();p.wait(timeout=5)
            p.stderr.close()
        self.assertEqual(self.req("GET","/health")[0],200)
    def test_operation_payload_rehash(self):
        self.login();i="1"*32
        with sqlite3.connect(pathlib.Path(self.tmp.name)/"drive.sqlite3",timeout=5) as c:
            c.execute("INSERT INTO v7_operations VALUES(?,?,?,?,?,?,?,?,?)",(i,"sandbox",json.dumps({"code":"print(1)","image":""}),"a"*64,"pending","{}","admin",int(time.time()*1000),int(time.time()*1000)))
        self.assertEqual(self.req("POST","/api/v7/operations/"+i+"/execute",{"confirm":True,"payload_sha256":"a"*64})[0],409)
    def test_metrics_route_privacy(self):
        self.login();self.req("GET","/api/v7/status");self.req("GET","/v2/")
        routes={r["route"] for r in self.ok("GET","/api/v6/metrics")["routes"]}
        self.assertIn("GET v7/status",routes);self.assertIn("GET oci",routes)
    def test_move_subtree_depth_limit(self):
        self.login();a=self.file("a",kind="folder");b=self.file("b",kind="folder",parent=a["id"]);c=self.file("c",kind="folder",parent=b["id"]);x=self.file("x",kind="folder")
        self.assertEqual(self.req("PATCH","/api/files/"+a["id"],{"parent":x["id"]})[0],400)
        self.assertEqual(self.req("POST","/api/files/bulk",{"ids":[a["id"]],"operation":"move","parent":x["id"]})[0],400)
        self.assertEqual(next(i for i in self.ok("GET","/api/state")["files"] if i["id"]==a["id"])["parent"],"")
    def test_restore_requires_trusted_checksum(self):
        from restore_backup import restore
        with self.assertRaisesRegex(ValueError,"trusted backup SHA-256"):restore("not-read.zip",pathlib.Path(self.tmp.name)/"restore")
    def test_sync_root_reserved_name(self):
        self.login()
        self.assertEqual(self.req("POST","/api/files",{"name":".gitdrive-sync.json","kind":"file","content":"x"})[0],400)
if __name__=="__main__":unittest.main()
