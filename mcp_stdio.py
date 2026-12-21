#!/usr/bin/env python3
"""Minimal read-only MCP stdio server using real GitDrive REST requests."""
import json,sys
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
        return res({"protocolVersion":requested if requested in supported else "2025-03-26","capabilities":{"tools":{"listChanged":False}},"serverInfo":{"name":"CodesbyFebin-GitDrive","version":"6.0.0"}})
    if m=="ping":return res({})
    if m=="tools/list":return res({"tools":TOOLS})
    if m=="tools/call":
        name=p.get("name");a=p.get("arguments",{})
        if name not in {t["name"] for t in TOOLS}:return err(-32602,"Unknown tool")
        if not isinstance(a,dict):return err(-32602,"Invalid arguments")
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
    for line in sys.stdin:
        try:
            if len(line)>1024*1024:raise ValueError("Request too large")
            request=json.loads(line);out=rpc(request)
        except (ValueError,TypeError):out={"jsonrpc":"2.0","id":None,"error":{"code":-32700,"message":"Parse error"}}
        if out is not None:print(json.dumps(out,separators=(",",":")),flush=True)
if __name__=="__main__":main()
