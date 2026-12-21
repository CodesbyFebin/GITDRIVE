"""Strict bounded JSON parser shared by HTTP and MCP."""
import json, math

def strict_json(raw):
    def pairs(items):
        obj={}
        for k,v in items:
            if k in obj: raise ValueError("Duplicate JSON field")
            obj[k]=v
        return obj
    def bad_constant(value): raise ValueError("Non-finite JSON number")
    value=json.loads(raw.decode("utf-8") if isinstance(raw,bytes) else raw,object_pairs_hook=pairs,parse_constant=bad_constant)
    stack=[(value,0)]
    while stack:
        v,depth=stack.pop()
        if depth>64:raise ValueError("JSON nesting exceeds limit")
        if isinstance(v,str):v.encode("utf-8")
        elif isinstance(v,float) and not math.isfinite(v):raise ValueError("Non-finite JSON number")
        elif isinstance(v,dict):
            stack.extend((k,depth+1) for k in v)
            stack.extend((x,depth+1) for x in v.values())
        elif isinstance(v,list):stack.extend((x,depth+1) for x in v)
    return value
