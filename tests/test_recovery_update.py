"""Filesystem and HTTP regression tests for backup recovery and registry limits."""
import hashlib, json, os, pathlib, sqlite3, struct, tempfile, unittest, zipfile
from unittest.mock import patch
import restore_backup as R
import test_hardening as H

def sha(b):return hashlib.sha256(b).hexdigest()

def archive(path, blob, duplicate=False, force_zip64=False):
    db=path.with_suffix(".sqlite3")
    with sqlite3.connect(db) as c:
        c.execute("CREATE TABLE blobs(id TEXT PRIMARY KEY,size INTEGER NOT NULL)")
        c.execute("INSERT INTO blobs VALUES(?,?)",(sha(blob),len(blob)))
    raw=db.read_bytes();key=b"historical public key fixture"
    m={"schema":"gitdrive-backup/v1","created_at_ms":1,"database_sha256":sha(raw),"blobs":[{"id":sha(blob),"size":len(blob)}],"public_key_fingerprint":sha(key)}
    manifest=json.dumps(m)
    if duplicate:manifest=manifest[:-1]+',"schema":"gitdrive-backup/v1"}'
    with zipfile.ZipFile(path,"w",allowZip64=True) as z:
        z.writestr("drive.sqlite3",raw);z.writestr("blobs/"+sha(blob),blob)
        z.writestr("manifest.json",manifest);z.writestr("signing-public.pem",key)
    if force_zip64:
        # Construct standard ZIP64 directory records for the small real ZIP,
        # without allocating a multi-gigabyte file.
        b=path.read_bytes();pos=b.rfind(b"PK\x05\x06")
        _,_,_,count,_,size,offset,_=struct.unpack_from("<4s4H2LH",b,pos)
        rec=struct.pack("<4sQ2H2L4Q",b"PK\x06\x06",44,45,45,0,0,count,count,size,offset)
        loc=struct.pack("<4sLQL",b"PK\x06\x07",0,pos,1)
        path.write_bytes(b[:pos]+rec+loc+struct.pack("<4s4H2LH",b"PK\x05\x06",0,0,65535,65535,0xffffffff,0xffffffff,0))
    return sha(path.read_bytes())

class Recovery(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=pathlib.Path(self.temp.name)
    def test_verified_bytes_survive_source_path_replacement(self):
        source=self.root/"original.zip";replacement=self.root/"replacement.zip"
        trusted=archive(source,b"original");archive(replacement,b"substituted")
        real=zipfile.ZipFile
        observed=[]
        def open_zip(*args,**kwargs):
            # Replace the source at the exact boundary after SHA-256 validation.
            # Actual files/ZIP/SQLite, not a simulated restore.
            if not observed:os.replace(replacement,source);observed.append(True)
            return real(*args,**kwargs)
        dst=self.root/"restored"
        with patch.object(R.zipfile,"ZipFile",side_effect=open_zip):R.restore(source,dst,trusted)
        self.assertEqual(observed,[True])
        self.assertEqual((dst/"blobs"/sha(b"original")).read_bytes(),b"original")
        self.assertFalse((dst/"blobs"/sha(b"substituted")).exists())
    def test_duplicate_manifest_refused(self):
        source=self.root/"duplicate.zip";digest=archive(source,b"data",duplicate=True);dst=self.root/"restored"
        with self.assertRaises(ValueError):R.restore(source,dst,digest)
        self.assertFalse(dst.exists())
    def test_dangling_destination_symlink_refused(self):
        source=self.root/"original.zip";digest=archive(source,b"data")
        target=self.root/"unexpected";dst=self.root/"destination";dst.symlink_to(target,target_is_directory=True)
        with self.assertRaises(ValueError):R.restore(source,dst,digest)
        self.assertTrue(dst.is_symlink());self.assertFalse(target.exists())
    def test_zip64_backup_compatible(self):
        source=self.root/"zip64.zip";digest=archive(source,b"data",force_zip64=True)
        self.assertTrue(R.restore(source,self.root/"restored",digest)["restored"])
    def test_inconsistent_directory_metadata_refused(self):
        source=self.root/"bad.zip";archive(source,b"data")
        b=bytearray(source.read_bytes());pos=b.rfind(b"PK\x05\x06");struct.pack_into("<2H",b,pos+8,1,1);source.write_bytes(b)
        with self.assertRaises(ValueError):R.restore(source,self.root/"restored",sha(b))
    def test_atomic_destination_no_replace(self):
        # An actual existing empty directory must not be overwritten.
        source=self.root/"source";destination=self.root/"destination";source.mkdir();destination.mkdir()
        with self.assertRaises((FileExistsError,ValueError)):R.publish_restore(source,destination)
        self.assertTrue(source.is_dir());self.assertTrue(destination.is_dir())

class RegistryMetadata(unittest.TestCase):
    setUp=H.Hardening.setUp
    tearDown=H.Hardening.tearDown
    stop=H.Hardening.stop
    req=H.Hardening.req
    ok=H.Hardening.ok
    oci=H.Hardening.oci
    def start(self):
        with patch.dict(os.environ,{"OCI_MAX_METADATA":"4"}):H.Hardening.start(self)
    def test_metadata_limit_and_idempotence(self):
        h=self.oci();blob=b"same";digest=sha(blob)
        path="/v2/team/a/blobs/uploads/?digest=sha256:"+digest
        for _ in range(3):self.assertEqual(self.req("POST",path,blob,h)[0],201)
        manifest=json.dumps({"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"digest":"sha256:"+digest,"size":len(blob)},"layers":[]}).encode()
        self.assertEqual(self.req("PUT","/v2/team/a/manifests/one",manifest,h)[0],201) # 3 rows total
        self.assertEqual(self.req("PUT","/v2/team/a/manifests/two",manifest,h)[0],201) # 4 rows
        self.assertEqual(self.req("PUT","/v2/team/a/manifests/one",manifest,h)[0],201) # no growth
        self.assertEqual(self.req("PUT","/v2/team/a/manifests/three",manifest,h)[0],429)
        self.assertEqual(self.req("POST","/v2/team/b/blobs/uploads/?digest=sha256:"+digest,blob,h)[0],429)
        status,_,hdr=self.req("POST","/v2/team/b/blobs/uploads/",b"",h)
        self.assertEqual(status,202)
        self.assertEqual(self.req("PUT",hdr["Location"]+"?digest=sha256:"+digest,blob,h)[0],429)
        self.assertEqual(self.req("GET","/v2/team/a/blobs/sha256:"+digest,extra=self.oci(False))[1],blob)
        self.assertEqual(self.ok("GET","/v2/team/a/tags/list",extra=self.oci(False))["tags"],["one","two"])
if __name__=="__main__":unittest.main()
