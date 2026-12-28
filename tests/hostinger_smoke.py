"""Test the genuine managed-host launcher including binary upload/download."""
import os, sys, json, hashlib, pathlib, socket, subprocess, tempfile, time, http.client
ROOT=pathlib.Path(__file__).resolve().parents[1]
def main():
 stripped="--stripped-runtime" in sys.argv
 binary=ROOT/"vendor-python/python/bin/python3.12"
 if not stripped and len(sys.argv)!=1:raise SystemExit("Unknown argument")
 mode=None
 if stripped:
  if "PYTHON_BIN" in os.environ:raise SystemExit("Unset PYTHON_BIN for bundled runtime qualification")
  assert binary.is_file()
  mode=binary.stat().st_mode & 0o777
  binary.chmod(0o644)
 try:run_smoke(stripped,binary)
 finally:
  if mode is not None:binary.chmod(mode)

def run_smoke(stripped,binary):
 with tempfile.TemporaryDirectory() as data, tempfile.TemporaryFile(mode="w+b") as log:
  with socket.socket() as s:s.bind(("127.0.0.1",0));port=s.getsockname()[1]
  env={**os.environ,"DRIVE_DATA":data,"DRIVE_PASSWORD":"hostinger-launcher-test-password","DRIVE_SECURE_COOKIE":"0","PORT":str(port)}
  with subprocess.Popen(["node",str(ROOT/"hostinger-launch.mjs")],env=env,cwd=ROOT,stdout=log,stderr=subprocess.STDOUT) as proc:
   def req(m,p,b=None,h=None):
    c=http.client.HTTPConnection("127.0.0.1",port,timeout=10)
    c.request(m,p,b,h or {});r=c.getresponse();data=r.read();result=(r.status,data,dict(r.getheaders()));c.close();return result
   try:
    for _ in range(150):
     try:
      if req("GET","/health")[0]==200:break
     except OSError:pass
     time.sleep(.05)
    else:raise AssertionError("Real Python launcher failed to become ready")
    assert json.loads(req("GET","/health")[1])["version"]=="7.1.2"
    status,b,h=req("POST","/api/login",json.dumps({"password":env["DRIVE_PASSWORD"]}),{"Content-Type":"application/json"});assert status==200
    auth={"Cookie":h.get("set-cookie",h.get("Set-Cookie","")).split(";")[0],"X-CSRF-Token":json.loads(b)["csrf"],"Content-Type":"application/json"}
    st,b,_=req("POST","/api/files",json.dumps({"name":"expect.txt","kind":"file","content":"continue verified"}),{**auth,"Expect":"100-continue"});assert st==201
    st,_,_=req("GET","/health",b"unexpected",auth);assert st==400
    raw=b"GitDrive actual binary\x00\xff"*4096
    st,b,h=req("POST","/api/uploads",json.dumps({"size":len(raw),"name":"actual.bin"}),auth);assert st==201
    id=json.loads(b)["id"];st,_,_=req("PUT","/api/uploads/"+id+"/parts/0",raw,{**auth,"X-Chunk-SHA256":hashlib.sha256(raw).hexdigest()});assert st==200
    st,b,_=req("POST","/api/uploads/"+id+"/complete",b"{}",auth);assert st==201
    f=json.loads(b)["id"];st,result,_=req("GET","/api/files/"+f+"/download",h=auth);assert st==200 and result==raw
    st,b,_=req("GET","/api/files/"+f+"/verify",h=auth);assert st==200 and json.loads(b)["verified"] and json.loads(b)["actual"]==hashlib.sha256(raw).hexdigest()
    assert req("POST","/api/logout",b"{}",auth)[0]==200
    assert req("GET","/api/state",h=auth)[0]==401
    for i in range(8):
     assert req("POST","/api/login",json.dumps({"username":f"unknown-{i}","password":"incorrect"}),{"Content-Type":"application/json","X-GitDrive-Transport-Peer":f"192.0.2.{i+1}","X-Real-IP":f"198.51.100.{i+1}"})[0]==401
    assert req("POST","/api/login",json.dumps({"username":"fresh-account","password":"incorrect"}),{"Content-Type":"application/json","X-GitDrive-Transport-Peer":"192.0.2.99"})[0]==429
    if stripped:
     assert binary.stat().st_mode&0o777==0o744
     log.seek(0);lines=log.read().decode()
     assert "restored owner execute permission (644 -> 744)" in lines,lines
     assert "Real Python IPC backend is ready (Python 3.12.16)" in lines,lines
     print("PASS: exact 0644 published interpreter repaired to 0744, real CPython 3.12.16 ready.")
    print("PASS: managed Node listener, real persistent Python IPC, health, login, binary upload, SHA-256 download, logout.")
   finally:proc.terminate();proc.wait(timeout=10)
if __name__=="__main__":main()
