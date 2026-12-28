"""Real HTTP and signature tests for the 7.1.1 audit review changes."""
import json, os, pathlib, sqlite3, subprocess, sys, time, unittest
import test_api as base
import test_ultimate as prev
from proof import verify_checkpoint, verify_signed

class Ultimate71(unittest.TestCase):
    setUp=base.Integration.setUp
    tearDown=base.Integration.tearDown
    stop=base.Integration.stop
    req=base.Integration.req
    ok=base.Integration.ok
    login=base.Integration.login
    file=base.Integration.file
    member_login=prev.Ultimate.member_login
    def start(self):
        env={**os.environ,"DRIVE_DATA":self.tmp.name,"DRIVE_PASSWORD":"test-long-password-2026","PORT":str(self.port),"DRIVE_QUOTA":str(32*1024**2),"DRIVE_MAX_FILE":str(16*1024**2)}
        self.proc=subprocess.Popen([sys.executable,str(base.ROOT/"server.py")],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        for _ in range(100):
            try:
                if self.req("GET","/health")[0]==200:return
            except OSError:time.sleep(.05)
        self.fail("server unavailable")
    def test_version_is_current(self):
        self.assertEqual(self.ok("GET","/health")["version"],"7.1.1")
        self.login()
        self.assertEqual(self.ok("GET","/api/v5/capabilities")["version"],"7.1.1")
    def test_security_headers(self):
        st,_,h=self.req("GET","/")
        self.assertEqual(st,200)
        self.assertEqual(h["Cross-Origin-Opener-Policy"],"same-origin")
        self.assertEqual(h["Cross-Origin-Resource-Policy"],"same-origin")
        self.assertEqual(h["X-Permitted-Cross-Domain-Policies"],"none")
        self.assertEqual(h["X-Content-Type-Options"],"nosniff")
        self.assertEqual(h["X-Frame-Options"],"DENY")
    def test_login_throttle_locks_and_resets(self):
        for _ in range(7):self.assertEqual(self.req("POST","/api/login",{"password":"wrong-password-123"})[0],401)
        # A correct password still works after seven failures and clears the counter.
        self.login()
        self.assertEqual(self.req("POST","/api/logout",{})[0],200)
        for _ in range(8):self.assertEqual(self.req("POST","/api/login",{"password":"wrong-password-123"})[0],401)
        # Eighth failure reached the limit; every later attempt, right or wrong, is throttled.
        self.assertEqual(self.req("POST","/api/login",{"password":"test-long-password-2026"})[0],429)
        self.assertEqual(self.req("POST","/api/login",{"password":"wrong-password-123"})[0],429)
    def test_distributed_login_attempts_share_account_bucket(self):
        import http.client
        def attempt(ip,username,password):
            c=http.client.HTTPConnection("127.0.0.1",self.port,timeout=5,source_address=(ip,0))
            try:
                c.request("POST","/api/login",json.dumps({"username":username,"password":password}),{"Content-Type":"application/json"})
                r=c.getresponse();r.read();return r.status
            finally:c.close()
        for n in range(2,10):
            self.assertEqual(attempt("127.0.0."+str(n),"ADMIN" if n%2 else "admin","wrong"),401)
        self.assertEqual(attempt("127.0.0.10","Admin","test-long-password-2026"),429)
        # Other accounts are not locked merely because the admin bucket is full.
        self.assertEqual(attempt("127.0.0.11","other-account","wrong"),401)
    def test_login_throttle_rejects_bad_username_shape(self):
        self.assertEqual(self.req("POST","/api/login",{"username":"../admin","password":"x"*20})[0],400)
    def test_signed_audit_checkpoint(self):
        self.login();self.file("evidence.txt","checkpointed")
        fp=self.ok("GET","/api/v5/public-key")["fingerprint"]
        verified=self.ok("GET","/api/v5/admin/audit/verify")
        receipt=self.ok("GET","/api/v5/admin/audit/checkpoint")
        self.assertEqual(receipt["algorithm"],"Ed25519")
        self.assertEqual(receipt["key_fingerprint"],fp)
        payload=verify_checkpoint(receipt,fp)
        self.assertEqual(payload["schema"],"gitdrive-audit-checkpoint/v1")
        self.assertEqual(payload["count"],verified["count"])
        self.assertEqual(payload["head"],verified["head"])
        with self.assertRaises(ValueError):verify_checkpoint(receipt,"0"*64)
        tampered=json.loads(json.dumps(receipt));tampered["payload"]["count"]+=1
        with self.assertRaises(ValueError):verify_checkpoint(tampered,fp)
        tampered=json.loads(json.dumps(receipt));tampered["payload"]["head"]="0"*64
        with self.assertRaises(ValueError):verify_checkpoint(tampered,fp)
        with self.assertRaises(ValueError):verify_signed({"algorithm":"Ed25519"},"0"*64)
    def test_metrics_recorded_before_response(self):
        self.login()
        for i in range(25):
            self.ok("GET","/api/v7/status")
            routes={r["route"]:r for r in self.ok("GET","/api/v6/metrics")["routes"]}
            self.assertGreaterEqual(routes.get("GET v7/status",{}).get("requests",0),i+1)
    def test_audit_checkpoint_requires_admin_and_healthy_chain(self):
        self.login()
        self.ok("POST","/api/v5/admin/members",{"username":"reader","role":"viewer","password":"reader-long-password-123"},201)
        self.member_login("reader","reader-long-password-123")
        self.assertEqual(self.req("GET","/api/v5/admin/audit/checkpoint")[0],403)
        self.login()
        with sqlite3.connect(pathlib.Path(self.tmp.name)/"drive.sqlite3",timeout=5) as c:
            c.execute("UPDATE audit SET entry_hash='' WHERE id=(SELECT MIN(id) FROM audit)")
        self.assertEqual(self.req("GET","/api/v5/admin/audit/checkpoint")[0],409)

class MergeRegression(unittest.TestCase):
    def test_login_capacity_and_rolling_window(self):
        import server as S
        with S.LOCK:
            S.LOGIN_TRIES.clear()
            try:
                now=time.monotonic()
                S.LOGIN_TRIES.update({f"ip:fixture-{i}":[now] for i in range(S.LOGIN_CAPACITY-1)})
                S.LOGIN_TRIES["user:admin"]=[now]*S.LOGIN_LIMIT
                with self.assertRaises(S.Err) as err:S.login_buckets("fresh","admin",now)
                self.assertEqual(err.exception.status,429)
                with self.assertRaises(S.Err):S.login_buckets("fresh","fresh-account",now)
                self.assertEqual(len(S.LOGIN_TRIES),S.LOGIN_CAPACITY)
                self.assertEqual(S.login_buckets("fresh","admin",now+S.LOGIN_WINDOW),("ip:fresh","user:admin"))
                self.assertFalse(S.LOGIN_TRIES)
                S.LOGIN_TRIES["user:admin"]=[now-301,now-1]
                S.login_buckets("fresh","admin",now)
                self.assertEqual(S.LOGIN_TRIES["user:admin"],[now-1])
            finally:S.LOGIN_TRIES.clear()

    def test_valid_signatures_with_malformed_payloads(self):
        import tempfile
        from proof import keypair,sign_payload,digest,verify_receipt
        with tempfile.TemporaryDirectory() as d:
            private,public=keypair(d);fp=digest(public.read_bytes())
            for payload in ({"schema":"gitdrive-audit-checkpoint/v1","count":1,"time":1,"head":"a"},
                            {"schema":"gitdrive-audit-checkpoint/v1","count":0,"time":1,"head":"a"*64},
                            {"schema":"gitdrive-audit-checkpoint/v1","count":1,"time":-1,"head":"a"*64}):
                with self.assertRaises(ValueError):verify_checkpoint(sign_payload(payload,private,public,d),fp)
            for payload in ({},{"schema":"gitdrive-release-proof/v1","artifacts":[{}],"build_manifest_sha256":"a"*64,"merkle_root":"a"*64}):
                with self.assertRaises(ValueError):verify_receipt(sign_payload(payload,private,public,d),fp)
            with self.assertRaises(ValueError):verify_signed({},None)

if __name__=="__main__":unittest.main()
