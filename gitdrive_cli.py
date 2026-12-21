#!/usr/bin/env python3
"""Read-only authenticated REST client; token stays in environment."""
import argparse, os, json, urllib.request, urllib.error, urllib.parse, re
class Client:
    def __init__(self,base=None,token=None):
        self.base=(base or os.getenv("GITDRIVE_URL","http://localhost:8080")).rstrip("/")
        self.token=token or os.getenv("GITDRIVE_API_TOKEN","")
        u=urllib.parse.urlsplit(self.base)
        if not self.token:raise ValueError("Set GITDRIVE_API_TOKEN")
        if u.scheme not in ("http","https") or not u.hostname or u.username or u.password or u.query or u.fragment:raise ValueError("Invalid GITDRIVE_URL")
        if u.scheme=="http" and u.hostname not in ("localhost","127.0.0.1","::1"):raise ValueError("Use HTTPS for remote servers")
    def get(self,path):
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self,*a,**k):return None
        if not path.startswith("/api/"):raise ValueError("Only GitDrive API paths allowed")
        try:
            with urllib.request.build_opener(NoRedirect()).open(urllib.request.Request(self.base+path,headers={"Authorization":"Bearer "+self.token}),timeout=30) as r:
                b=r.read(16*1024**2+1)
                if len(b)>16*1024**2:raise ValueError("Response too large")
                return json.loads(b)
        except urllib.error.HTTPError as e:raise ValueError(f"GitDrive HTTP {e.code}") from None
    def search(self,q):return self.get("/api/v5/search?q="+urllib.parse.quote(q,safe=""))
    def files(self):return self.get("/api/state")["files"]
    def verify(self,i):
        if not re.fullmatch(r"[a-f0-9]{32}",i):raise ValueError("Invalid file identifier")
        return self.get("/api/files/"+i+"/verify")
    def proof(self,i):
        if not re.fullmatch(r"[a-f0-9]{32}",i):raise ValueError("Invalid build identifier")
        return self.get("/api/v5/builds/"+i+"/proof")
def main():
    p=argparse.ArgumentParser();s=p.add_subparsers(dest="cmd",required=True);s.add_parser("files");s.add_parser("capabilities")
    for n in ("search","verify","proof"):s.add_parser(n).add_argument("value")
    a=p.parse_args()
    try:
        c=Client();r=c.get("/api/v5/capabilities") if a.cmd=="capabilities" else c.files() if a.cmd=="files" else getattr(c,a.cmd)(a.value)
        print(json.dumps(r,indent=2,ensure_ascii=False))
    except Exception as e:p.exit(1,str(e)+"\n")
if __name__=="__main__":main()
