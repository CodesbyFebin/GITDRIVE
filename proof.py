"""Portable SHA-256/Merkle/Ed25519 release receipts. Requires OpenSSL 3.x."""
from hashutil import file_digest
import hashlib, json, subprocess, tempfile, zipfile, os, re
from pathlib import Path
def canonical(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode("utf-8")
def digest(b): return hashlib.sha256(b).hexdigest()
def merkle(artifacts):
    leaves=[hashlib.sha256(b"\x00"+canonical(a)).digest() for a in artifacts]
    if not leaves: return digest(b"")
    while len(leaves)>1:
        if len(leaves)%2: leaves.append(leaves[-1])
        leaves=[hashlib.sha256(b"\x01"+leaves[i]+leaves[i+1]).digest() for i in range(0,len(leaves),2)]
    return leaves[0].hex()
def openssl(args):
    return subprocess.run(["openssl",*map(str,args)],check=True,capture_output=True,timeout=20).stdout
def keypair(directory):
    directory=Path(directory);directory.mkdir(mode=0o700,parents=True,exist_ok=True)
    private=directory/"signing-private.pem";public=directory/"signing-public.pem"
    if not private.exists():
        with tempfile.TemporaryDirectory(dir=directory) as t:
            key=Path(t)/"key";openssl(["genpkey","-algorithm","ED25519","-out",key]);key.chmod(0o600);os.replace(key,private)
    pub=openssl(["pkey","-in",private,"-pubout"])
    with tempfile.NamedTemporaryFile(dir=directory,delete=False) as f: f.write(pub);tmp=f.name
    os.replace(tmp,public)
    return private, public
def sign_payload(payload,private,public,tmpdir):
    import base64
    with tempfile.TemporaryDirectory(dir=tmpdir) as t:
        f=Path(t)/"payload";f.write_bytes(canonical(payload))
        signature=openssl(["pkeyutl","-sign","-rawin","-inkey",private,"-in",f])
    return {"payload":payload,"signature":base64.b64encode(signature).decode(),"algorithm":"Ed25519","key_fingerprint":digest(public.read_bytes()),"public_key":public.read_text()}
def create_receipt(build,private,public,tmpdir):
    artifacts=sorted([{"name":a["name"],"size":a["size"],"sha256":a["sha256"]} for a in build["artifacts"]],key=lambda a:a["name"])
    payload={"schema":"gitdrive-release-proof/v1","build_id":build["id"],"project_id":build["project"],"project":build["project_name"],"version":build["version"],"environment":build["environment"],"branch":build["branch"],"commit_sha":build["commit_sha"],"created_at_ms":build["created"],"artifacts":artifacts,"merkle_root":merkle(artifacts),"build_manifest_sha256":digest(json.dumps({"schema":1,**build},indent=2).encode("utf-8"))}
    return sign_payload(payload,private,public,tmpdir)
def verify_signed(receipt, trusted_fingerprint):
    """Check the Ed25519 signature over a canonical payload against a trusted key fingerprint."""
    import base64
    if not isinstance(receipt,dict):raise ValueError("Invalid signed statement")
    if not isinstance(trusted_fingerprint,str) or not re.fullmatch(r"[a-f0-9]{64}",trusted_fingerprint):raise ValueError("Trusted SHA-256 public-key fingerprint required")
    if receipt.get("algorithm")!="Ed25519":raise ValueError("Unsupported signature")
    if not isinstance(receipt.get("public_key"),str) or not isinstance(receipt.get("signature"),str) or "payload" not in receipt:raise ValueError("Invalid signed statement")
    if len(receipt["public_key"])>4096 or len(receipt["signature"])>128 or not isinstance(receipt["payload"],dict):raise ValueError("Invalid signed statement")
    try:
        pub=receipt["public_key"].encode()
        raw=canonical(receipt["payload"])
        sig=base64.b64decode(receipt["signature"],validate=True)
    except (TypeError, ValueError, UnicodeError, RecursionError):
        raise ValueError("Invalid signed statement encoding") from None
    if len(raw)>1024*1024:raise ValueError("Oversized signed statement")
    if digest(pub)!=trusted_fingerprint or receipt.get("key_fingerprint")!=trusted_fingerprint:raise ValueError("Untrusted public key")
    payload=receipt["payload"]
    if len(sig)!=64:raise ValueError("Invalid signature length")
    with tempfile.TemporaryDirectory() as t:
        t=Path(t);(t/"pub").write_bytes(pub);(t/"payload").write_bytes(raw);(t/"sig").write_bytes(sig)
        try:
            der=openssl(["pkey","-pubin","-in",t/"pub","-outform","DER"])
            if len(der)!=44 or not der.startswith(bytes.fromhex("302a300506032b6570032100")):raise ValueError("Public key is not Ed25519")
            openssl(["pkeyutl","-verify","-rawin","-pubin","-inkey",t/"pub","-in",t/"payload","-sigfile",t/"sig"])
        except subprocess.CalledProcessError:raise ValueError("Signature verification failed") from None
    return payload
def hex_digest(value):
    return isinstance(value,str) and re.fullmatch(r"[a-f0-9]{64}",value) is not None
def verify_checkpoint(receipt, trusted_fingerprint):
    """Verify the signed count/head and signer identity, not an external timestamp."""
    payload=verify_signed(receipt,trusted_fingerprint)
    count=payload.get("count");when=payload.get("time");head=payload.get("head")
    if payload.get("schema")!="gitdrive-audit-checkpoint/v1" or type(count) is not int or count<0 or type(when) is not int or when<0 or not (head=="" if count==0 else hex_digest(head)):
        raise ValueError("Invalid audit checkpoint")
    return payload
def verify_receipt(receipt, trusted_fingerprint):
    payload=verify_signed(receipt,trusted_fingerprint);artifacts=payload.get("artifacts")
    if payload.get("schema")!="gitdrive-release-proof/v1" or not hex_digest(payload.get("build_manifest_sha256")) or not isinstance(artifacts,list) or not 1<=len(artifacts)<=100 or not hex_digest(payload.get("merkle_root")):
        raise ValueError("Invalid receipt")
    for name in ("build_id","project_id","project","version","environment","branch","commit_sha"):
        if not isinstance(payload.get(name),str):raise ValueError("Invalid receipt field: "+name)
    if type(payload.get("created_at_ms")) is not int or payload["created_at_ms"]<0:raise ValueError("Invalid receipt timestamp")
    names=[]
    for a in artifacts:
        if not isinstance(a,dict):raise ValueError("Invalid artifact")
        n=a.get("name")
        if not isinstance(n,str) or not n or n in (".","..") or "/" in n or "\\" in n or not hex_digest(a.get("sha256")) or type(a.get("size")) is not int or a["size"]<0:raise ValueError("Invalid artifact")
        names.append(n)
    if names!=sorted(names) or len(set(names))!=len(names) or payload["merkle_root"]!=merkle(artifacts):raise ValueError("Merkle root or artifact order mismatch")
    return payload
def verify_zip(path, trusted_fingerprint):
    with zipfile.ZipFile(path) as z:
        entries=z.infolist()
        if len(entries)>102 or len({x.filename for x in entries})!=len(entries):raise ValueError("Unexpected/duplicate entries")
        info=z.getinfo("proof.json")
        if info.file_size>1024*1024:raise ValueError("Oversized receipt")
        receipt=json.loads(z.read(info));payload=verify_receipt(receipt,trusted_fingerprint)
        allowed={"proof.json","build.json"}|{"artifacts/"+a["name"] for a in payload["artifacts"]}
        if set(z.namelist())!=allowed:raise ValueError("Archive entries differ from signed manifest")
        manifest_info=z.getinfo("build.json")
        if manifest_info.file_size>2*1024**2 or digest(z.read(manifest_info))!=payload["build_manifest_sha256"]:raise ValueError("Build manifest hash mismatch")
        for a in payload["artifacts"]:
            info=z.getinfo("artifacts/"+a["name"])
            if info.file_size!=a["size"]:raise ValueError("Artifact size mismatch: "+a["name"])
            with z.open(info) as f: actual=file_digest(f,"sha256").hexdigest()
            if actual!=a["sha256"]:raise ValueError("Artifact hash mismatch: "+a["name"])
        return {"verified":True,"build_id":payload["build_id"],"version":payload["version"],"artifact_count":len(payload["artifacts"]),"merkle_root":payload["merkle_root"],"key_fingerprint":trusted_fingerprint}
if __name__=="__main__":
    import argparse
    p=argparse.ArgumentParser(description="Independently verify a GitDrive release ZIP using a separately trusted public-key fingerprint.")
    p.add_argument("archive");p.add_argument("--fingerprint",required=True);a=p.parse_args()
    try:print(json.dumps(verify_zip(a.archive,a.fingerprint),indent=2))
    except Exception as e:p.exit(1,"Verification failed: "+str(e)+"\n")
