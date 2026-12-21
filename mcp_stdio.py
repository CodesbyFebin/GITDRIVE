#!/usr/bin/env python3
"""Minimal read-only MCP stdio server using real GitDrive REST requests."""
import json,sys,re
from jsonutil import strict_json
from gitdrive_cli import Client
TOOLS=[
 {"name":"gitdrive_list_files","description":"List workspace files and SHA-256 identifiers","inputSchema":{"type":"object","properties":{},"additionalProperties":False}},
 {"name":"gitdrive_search","description":"Search indexed file content, names and tags","inputSchema":{"type":"object","properties":{"query":{"type":"string","minLength":1,"maxLength":300}},"required":["query"],"additionalProperties":False}},
 {"name":"gitdrive_verify_file","description":"Hash stored bytes and report integrity","inputSchema":{"type":"object","properties":{"id":{"type":"string","pattern":"^[a-f0-9]{32}$"}},"required":["id"],"additionalProperties":False}},
 {"name":"gitdrive_release_proof","description":"Get signed release proof and Merkle root","inputSchema":{"type":"object","properties":{"id":{"type":"string","pattern":"^[a-f0-9]{32}$"}},"required":["id"],"additionalProperties":False}}
]
def rpc(req,client=None):
    if not isinstance(req,dict) or req.get("jsonrpc")!="2.0":return {"jsonrpc":"2.0","id":None,"error":{"code":-32600,"message":"Invalid Request"}}
    i=req.get("id");m=req.get("method");p=req.get("params",{})
    if "id" not in req:return None
    def res(v):return {"jsonrpc":"2.0","id":i,"result":v}
    def err(c,msg):return {"jsonrpc":"2.0","id":i,"error":{"code":c,"message":msg}}
    if not isinstance(p,dict):return err(-32602,"Invalid params")
    if m=="initialize":
        supported={"2024-11-05","2025-03-26"}
        requested=p.get("protocolVersion")
        return res({"protocolVersion":requested if isinstance(requested,str) and requested in supported else "2025-03-26","capabilities":{"tools":{"listChanged":False}},"serverInfo":{"name":"CodesbyFebin-GitDrive","version":"7.0.1"}})
    if m=="ping":return res({})
    if m=="tools/list":return res({"tools":TOOLS})
    if m=="tools/call":
        name=p.get("name");a=p.get("arguments",{})
        if not isinstance(name,str) or name not in {t["name"] for t in TOOLS}:return err(-32602,"Unknown tool")
        if not isinstance(a,dict):return err(-32602,"Invalid arguments")
        if name=="gitdrive_list_files" and a:return err(-32602,"Unexpected arguments")
        if name=="gitdrive_search" and (set(a)!={"query"} or not isinstance(a["query"],str) or not 1<=len(a["query"])<=300):return err(-32602,"Invalid query")
        if name in ("gitdrive_verify_file","gitdrive_release_proof") and (set(a)!={"id"} or not isinstance(a["id"],str) or not re.fullmatch(r"[a-f0-9]{32}",a["id"])):return err(-32602,"Invalid identifier")
        try:
            c=client or Client()
            if name=="gitdrive_list_files":value=c.files()[:1000]
            elif name=="gitdrive_search":value=c.search(a["query"])
            elif name=="gitdrive_verify_file":value=c.verify(a["id"])
            else:value=c.proof(a["id"])
            return res({"content":[{"type":"text","text":json.dumps(value,ensure_ascii=False)}],"isError":False})
        except Exception as e:return res({"content":[{"type":"text","text":str(e)}],"isError":True})
    return err(-32601,"Method not supported")
def main():
    limit=1024*1024
    while line:=sys.stdin.buffer.readline(limit+1):
        try:
            if len(line)>limit:
                while not line.endswith(b"\n"):
                    line=sys.stdin.buffer.readline(limit+1)
                    if not line:break
                raise ValueError("Request too large")
            request=strict_json(line);out=rpc(request)
        except (ValueError,TypeError,RecursionError):out={"jsonrpc":"2.0","id":None,"error":{"code":-32700,"message":"Parse error"}}
        if out is not None:print(json.dumps(out,separators=(",",":")),flush=True)
if __name__=="__main__":main()
