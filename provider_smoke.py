#!/usr/bin/env python3
"""Opt-in live provider smoke using actual administrator API. No external writes."""
import argparse,urllib.request,urllib.parse,urllib.error,http.cookiejar,json,getpass,os,sys
def main():
    p=argparse.ArgumentParser(description="Read-only GitHub smoke and optional consented AI question on a running GitDrive server.")
    p.add_argument("--url",default="http://127.0.0.1:8080");p.add_argument("--repo",required=True);p.add_argument("--ask-ai",action="store_true",help="Send one harmless question to configured provider")
    a=p.parse_args();base=a.url.rstrip("/");u=urllib.parse.urlsplit(base)
    if u.scheme!="https" and (u.scheme!="http" or u.hostname not in ("127.0.0.1","localhost","::1")):p.exit(1,"Use HTTPS for remote server\n")
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*args,**kwargs):return None
    cookie=http.cookiejar.CookieJar();opener=urllib.request.build_opener(NoRedirect(),urllib.request.HTTPCookieProcessor(cookie))
    password=getpass.getpass("GitDrive root password: ");headers={"Content-Type":"application/json"}
    def call(path,body=None):
        req=urllib.request.Request(base+path,data=None if body is None else json.dumps(body).encode(),headers=headers)
        with opener.open(req,timeout=100) as r:return json.loads(r.read())
    try:
        r=call("/api/login",{"username":"admin","password":password});headers["X-CSRF-Token"]=r["csrf"]
        cap=call("/api/v5/capabilities");g=call("/api/github/repository?repo="+urllib.parse.quote(a.repo,safe=""))
        branches=call("/api/v5/github/resources?"+urllib.parse.urlencode({"repo":a.repo,"kind":"branches"}))
        print(json.dumps({"repository":g.get("full_name"),"branch_count_on_first_page":len(branches["items"]),"actual_api_response":True},indent=2))
        if a.ask_ai:
            r=call("/api/v5/ai",{"question":"Respond with a short explanation of a SHA-256 checksum.","files":[],"confirm":True})
            print(json.dumps({"provider_model":r["model"],"answer":r["answer"]},indent=2))
        call("/api/logout",{})
    except urllib.error.HTTPError as e:p.exit(1,f"Live provider verification failed: HTTP {e.code}\n")
    except Exception as e:p.exit(1,"Live provider verification failed: "+type(e).__name__+"\n")
if __name__=="__main__":main()
