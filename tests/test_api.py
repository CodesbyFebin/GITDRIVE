import unittest, tempfile, subprocess, os, sys, time, http.client, socket, json, hashlib, zipfile, io, pathlib
ROOT=pathlib.Path(__file__).resolve().parents[1]
CHUNK=4*1024**2
class Integration(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        with socket.socket() as s:s.bind(("127.0.0.1",0));self.port=s.getsockname()[1]
        self.cookie="";self.csrf="";self.start()
    def start(self):
        self.proc=subprocess.Popen([sys.executable,str(ROOT/"server.py")],env={**os.environ,"DRIVE_DATA":self.tmp.name,"DRIVE_PASSWORD":"test-long-password-2026","PORT":str(self.port),"DRIVE_MAX_FILE":str(16*1024**2),"DRIVE_QUOTA":str(32*1024**2)},stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        for _ in range(100):
            try:
                if self.req("GET","/health")[0]==200:return
            except OSError:time.sleep(.05)
        self.fail("server unavailable")
    def stop(self):
        self.proc.terminate();self.proc.wait(timeout=5)
    def tearDown(self):self.stop();self.tmp.cleanup()
    def req(self,m,p,d=None,extra=None):
        h={"Cookie":self.cookie,"X-CSRF-Token":self.csrf}
        if d is not None:
            if not isinstance(d,bytes):d=json.dumps(d).encode();h["Content-Type"]="application/json"
        if extra:h.update(extra)
        c=http.client.HTTPConnection("127.0.0.1",self.port,timeout=10)
        c.request(m,p,body=d,headers=h);r=c.getresponse();data=r.read();headers=dict(r.getheaders());c.close()
        if headers.get("Content-Type","").startswith("application/json"):data=json.loads(data)
        return r.status,data,headers
    def ok(self,m,p,d=None,code=200,extra=None):
        status,out,_=self.req(m,p,d,extra);self.assertEqual(status,code,out);return out
    def login(self):
        st,d,h=self.req("POST","/api/login",{"password":"test-long-password-2026"})
        self.assertEqual(st,200);self.csrf=d["csrf"];self.cookie=h["Set-Cookie"].split(";")[0]
        self.assertIn("HttpOnly",h["Set-Cookie"])
    def file(self,n,content="",parent="",kind="file"):return self.ok("POST","/api/files",{"name":n,"content":content,"kind":kind,"parent":parent},201)
    def upload(self,n,b):
        u=self.ok("POST","/api/uploads",{"name":n,"size":len(b)},201)
        for i in range(0,len(b),CHUNK):
            part=b[i:i+CHUNK];self.ok("PUT",f"/api/uploads/{u['id']}/parts/{i//CHUNK}",part,extra={"X-Chunk-SHA256":hashlib.sha256(part).hexdigest()})
        return self.ok("POST",f"/api/uploads/{u['id']}/complete",{},201)
    def test_auth_security(self):
        self.assertEqual(self.req("GET","/api/state")[0],401)
        self.assertEqual(self.req("POST","/api/login",{"password":"wrong"})[0],401)
        self.login()
        self.assertEqual(self.req("POST","/api/files",{"name":"a","kind":"folder"},{"X-CSRF-Token":"wrong"})[0],403)
        self.assertEqual(self.req("POST","/api/files",{"name":"a","kind":"folder"},{"Origin":"https://evil.example"})[0],403)
        self.assertEqual(self.req("GET","/../server.py")[0],404)
        self.assertEqual(self.req("POST","/api/files",{"name":"../x","kind":"file"})[0],400)
        self.assertEqual(self.req("GET","/")[2]["X-Content-Type-Options"],"nosniff")
        self.ok("POST","/api/logout",{})
        self.assertEqual(self.req("GET","/api/state")[0],401)
    def test_drive_persistence_edit_move(self):
        self.login()
        f=self.file("Projects",kind="folder");g=self.file("Sub",parent=f["id"],kind="folder");x=self.file("hello.txt","hello",g["id"])
        self.assertEqual(self.req("POST","/api/files",{"name":"HELLO.txt","kind":"file","parent":g["id"]})[0],409)
        self.assertEqual(self.req("PATCH","/api/files/"+f["id"],{"parent":g["id"]})[0],400)
        self.ok("PATCH","/api/files/"+f["id"],{"name":"Renamed"})
        self.ok("PATCH","/api/files/"+x["id"],{"starred":True})
        self.assertEqual(self.ok("GET","/api/files/"+x["id"]+"/preview")["content"],"hello")
        self.assertEqual(self.req("PATCH","/api/files/"+x["id"],{"content":"new","expected_sha256":"bad"})[0],409)
        self.ok("PATCH","/api/files/"+x["id"],{"content":"new","expected_sha256":hashlib.sha256(b"hello").hexdigest()})
        self.stop();self.start()
        s=self.ok("GET","/api/state");self.assertEqual(len(s["files"]),3);self.assertEqual(next(v for v in s["files"] if v["id"]==x["id"])["starred"],1)
        self.assertEqual(self.ok("GET","/api/files/"+x["id"]+"/download"),b"new")
        self.assertTrue(self.ok("GET","/api/files/"+x["id"]+"/verify")["verified"])
        self.assertEqual(self.ok("DELETE","/api/files/"+f["id"],{})["deleted"],3)
        self.assertEqual(self.ok("GET","/api/state")["usage"],0)
    def test_upload_resume_and_integrity(self):
        self.login();data=b"A"*CHUNK+b"\x00\xffhello";u=self.ok("POST","/api/uploads",{"name":"large.bin","size":len(data)},201)
        path="/api/uploads/"+u["id"]
        self.assertEqual(self.req("POST",path+"/complete",{})[0],409)
        self.assertEqual(self.req("PUT",path+"/parts/0",data[:CHUNK],{"X-Chunk-SHA256":"wrong"})[0],400)
        self.ok("PUT",path+"/parts/0",data[:CHUNK],extra={"X-Chunk-SHA256":hashlib.sha256(data[:CHUNK]).hexdigest()})
        self.stop();self.start();self.assertEqual(len(self.ok("GET","/api/state")["uploads"][0]["parts"]),1)
        wrong=b"B"*CHUNK
        self.assertEqual(self.req("PUT",path+"/parts/0",wrong,{"X-Chunk-SHA256":hashlib.sha256(wrong).hexdigest()})[0],409)
        self.ok("PUT",path+"/parts/1",data[CHUNK:],extra={"X-Chunk-SHA256":hashlib.sha256(data[CHUNK:]).hexdigest()})
        r=self.ok("POST",path+"/complete",{},201);self.assertEqual(r["sha256"],hashlib.sha256(data).hexdigest())
        self.assertEqual(self.ok("GET","/api/files/"+r["id"]+"/download"),data)
        st,part,h=self.req("GET","/api/files/"+r["id"]+"/download",extra={"Range":"bytes=0-7"})
        self.assertEqual((st,part),(206,data[:8]));self.assertEqual(h["Content-Range"],f"bytes 0-7/{len(data)}")
        self.assertEqual(self.req("GET","/api/files/"+r["id"]+"/download",extra={"Range":"bytes=99999999-"})[0],416)
        self.assertEqual(self.ok("GET","/api/state")["uploads"],[])
    def test_zip_preview_export(self):
        self.login();b=io.BytesIO()
        with zipfile.ZipFile(b,"w",compression=zipfile.ZIP_DEFLATED) as z:z.writestr("docs/a.txt","real binary ZIP");z.writestr("../escape.txt","safe attachment only")
        r=self.upload("test.zip",b.getvalue());path="/api/files/"+r["id"]
        entries=self.ok("GET",path+"/zip")["entries"];self.assertEqual(entries[0]["name"],"docs/a.txt")
        self.assertEqual(self.ok("GET",path+"/entry?index=0"),b"real binary ZIP")
        self.assertEqual(self.ok("GET",path+"/entry?index=1"),b"safe attachment only")
        folder=self.file("Folder",kind="folder");t=self.file("a.txt","a",folder["id"])
        out=self.ok("POST","/api/files/zip",{"ids":[r["id"],folder["id"],t["id"]]})
        with zipfile.ZipFile(io.BytesIO(out)) as z:self.assertEqual(z.read("Folder/a.txt"),b"a");self.assertEqual(z.read("test.zip"),b.getvalue());self.assertEqual(len(z.namelist()),3)
    def test_build_snapshot_promotion(self):
        self.login();f=self.file("artifact.txt","original")
        p=self.ok("POST","/api/projects",{"name":"Project","environment":"production","repo":"owner/repo"},201)
        def build(v,en="production"):return self.ok("POST","/api/builds",{"project":p["id"],"version":v,"environment":en,"files":[f["id"]]},201)
        b=build("v1");b2=build("v2");b3=build("v3","staging")
        self.ok("PATCH","/api/builds/"+b["id"],{"status":"production"})
        self.ok("PATCH","/api/builds/"+b2["id"],{"status":"production"})
        self.assertEqual(self.req("PATCH","/api/builds/"+b3["id"],{"status":"production"})[0],409)
        self.assertEqual(self.req("DELETE","/api/builds/"+b2["id"],{})[0],409)
        self.assertEqual(self.req("DELETE","/api/projects/"+p["id"],{})[0],409)
        self.ok("PATCH","/api/files/"+f["id"],{"content":"edited","expected_sha256":hashlib.sha256(b"original").hexdigest()})
        self.ok("DELETE","/api/files/"+f["id"],{})
        s=self.ok("GET","/api/state");by={x["id"]:x for x in s["builds"]};self.assertEqual(by[b["id"]]["status"],"stable");self.assertEqual(by[b2["id"]]["status"],"production")
        a=by[b["id"]]["artifacts"][0];self.assertEqual(self.ok("GET","/api/artifacts/"+a["id"]+"/download"),b"original")
        self.assertTrue(self.ok("GET","/api/artifacts/"+a["id"]+"/verify")["verified"])
        m=self.ok("GET","/api/builds/"+b["id"]+"/manifest");self.assertEqual(m["artifacts"][0]["sha256"],hashlib.sha256(b"original").hexdigest())
        z=self.ok("GET","/api/builds/"+b["id"]+"/zip")
        with zipfile.ZipFile(io.BytesIO(z)) as q:self.assertEqual(q.read("artifacts/artifact.txt"),b"original");self.assertIn("build.json",q.namelist())
        self.ok("PATCH","/api/builds/"+b["id"],{"pinned":True});self.assertEqual(self.req("DELETE","/api/builds/"+b["id"],{})[0],409)
    def test_atomic_bulk_move_delete(self):
        self.login();a=self.file("A",kind="folder");b=self.file("B",kind="folder");x=self.file("one.txt","one",a["id"]);y=self.file("two.txt","two",a["id"]);z=self.file("two.txt","collision",b["id"])
        self.assertEqual(self.req("POST","/api/files/bulk",{"operation":"move","ids":[x["id"],y["id"]],"parent":b["id"]})[0],409)
        s={f["id"]:f for f in self.ok("GET","/api/state")["files"]};self.assertEqual(s[x["id"]]["parent"],a["id"])
        self.ok("DELETE","/api/files/"+z["id"],{})
        self.assertEqual(self.ok("POST","/api/files/bulk",{"operation":"move","ids":[x["id"],y["id"]],"parent":b["id"]},201)["moved"],2)
        self.assertEqual(self.ok("POST","/api/files/bulk",{"operation":"delete","ids":[b["id"],x["id"]]},201)["deleted"],3)
    def test_quota_and_rollback(self):
        self.login();a=self.ok("POST","/api/uploads",{"name":"a","size":16*1024**2},201);b=self.ok("POST","/api/uploads",{"name":"b","size":16*1024**2},201)
        self.assertEqual(self.req("POST","/api/uploads",{"name":"c","size":1})[0],413)
        self.ok("DELETE","/api/uploads/"+a["id"],{})
        self.assertEqual(self.ok("GET","/api/state")["reserved"],16*1024**2)
        self.assertEqual(self.req("POST","/api/uploads",{"name":"bad","size":-1})[0],400)
        self.assertEqual(self.req("POST","/api/github/import",{"repo":"https://evil.com/x","path":"foo"})[0],400)
        p=self.ok("POST","/api/projects",{"name":"P","environment":"development"},201)
        self.assertEqual(self.req("POST","/api/builds",{"project":p["id"],"version":"v1","files":["f"*32]})[0],404)
        self.assertEqual(self.ok("GET","/api/state")["builds"],[])
if __name__=="__main__":unittest.main(verbosity=2)
