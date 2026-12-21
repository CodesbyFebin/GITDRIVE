"""Real subprocess and ZIP receiver boundary tests."""
import hashlib,io,json,os,pathlib,subprocess,sys,tempfile,unittest,zipfile
ROOT=pathlib.Path(__file__).resolve().parents[1]
class ToolHardening(unittest.TestCase):
    def test_mcp_invalid_requests_and_bounded_lines(self):
        requests=[b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":[]}}',b'{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":[]}}',b'{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"gitdrive_search","arguments":{"query":123}}}',b'{"id":1,"id":2}',b' '* (1024*1024+2),b'{"jsonrpc":"2.0","id":4,"method":"ping"}']
        out=subprocess.run([sys.executable,str(ROOT/"mcp_stdio.py")],input=b"\n".join(requests)+b"\n",capture_output=True,check=True,timeout=10)
        rows=[json.loads(x) for x in out.stdout.splitlines()]
        self.assertEqual(len(rows),6)
        self.assertEqual(rows[0]["result"]["serverInfo"]["version"],"7.0.1")
        self.assertEqual([r["error"]["code"] for r in rows[1:5]],[-32602,-32602,-32700,-32700])
        self.assertEqual(rows[-1]["result"],{})
    def test_receiver_rejects_unsafe_archive(self):
        with tempfile.TemporaryDirectory() as td:
            root=pathlib.Path(td);script=root/"activate.sh";script.write_text("#!/bin/sh\nexit 1\n");script.chmod(0o700)
            env={**os.environ,"GITDRIVE_RELEASE_ROOT":str(root/"releases"),"GITDRIVE_ACTIVATE_SCRIPT":str(script)}
            for unsafe in ("../evil","/evil","a//b","a/./b","SERVER.py","a\\\\b"):
                with self.subTest(unsafe=unsafe):
                    stream=io.BytesIO()
                    with zipfile.ZipFile(stream,"w") as z:z.writestr("server.py","test");z.writestr(unsafe,"x")
                    data=stream.getvalue();sha=hashlib.sha256(data).hexdigest()
                    run=subprocess.run([sys.executable,str(ROOT/"deploy/hostinger-receiver.py"),sha],input=data,env=env,capture_output=True,timeout=10)
                    self.assertNotEqual(run.returncode,0);self.assertIn(b"Unsafe ZIP entry",run.stderr)
                    self.assertFalse((root/"releases"/sha).exists())
if __name__=="__main__":unittest.main()
