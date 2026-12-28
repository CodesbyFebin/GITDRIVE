"""Explicit transport-peer trust and bounded process-local public request limits."""
import ipaddress

def address(value):
    if not isinstance(value,str) or not 1<=len(value)<=64 or "%" in value or value.strip()!=value:
        raise ValueError("Invalid IP address")
    ip=ipaddress.ip_address(value)
    return ip.ipv4_mapped if isinstance(ip,ipaddress.IPv6Address) and ip.ipv4_mapped else ip

def trusted_networks(raw):
    values=[v.strip() for v in raw.split(",") if v.strip()]
    if len(values)>64:raise ValueError("Too many trusted proxy networks")
    nets=tuple(ipaddress.ip_network(v,strict=True) for v in values)
    if any(n.prefixlen==0 for n in nets):raise ValueError("Universal trusted proxies are forbidden")
    return nets

def client_address(peer, real_ip_headers, networks):
    """Ignore all client-supplied forwarding headers unless the immediate peer is trusted."""
    ip=address(peer)
    if not any(ip.version==n.version and ip in n for n in networks):return str(ip)
    if len(real_ip_headers)!=1:raise ValueError("Trusted proxy must set exactly one X-Real-IP")
    return str(address(real_ip_headers[0]))

class RequestWindow:
    """Caller serializes accesses. Never evict a live bucket or store attacker-controlled tokens."""
    def __init__(self,limit,seconds=60,capacity=4096):
        self.limit,self.seconds,self.capacity=limit,seconds,capacity
        self.buckets={}
        self.next_prune=0
    def hit(self,key,now):
        if now>=self.next_prune or len(self.buckets)>=self.capacity:
            for k,vals in list(self.buckets.items()):
                if not vals or now-vals[-1]>=self.seconds:self.buckets.pop(k,None)
            self.next_prune=now+min(self.seconds,10)
        values=[v for v in self.buckets.get(key,[]) if now-v<self.seconds]
        if len(values)>=self.limit:return False
        if key not in self.buckets and len(self.buckets)>=self.capacity:return False
        self.buckets[key]=values+[now]
        return True
