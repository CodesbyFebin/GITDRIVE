import base64, hashlib, io, json, sqlite3, time, unittest, zipfile
import test_api as base
import test_ultimate as prev
class Ultimate6(unittest.TestCase):
    setUp=base.Integration.setUp
    tearDown=base.Integration.tearDown
    stop=base.Integration.stop
    start=prev.Ultimate.start
    req=base.Integration.req
    ok=base.Integration.ok
    login=base.Integration.login
    file=base.Integration.file
    upload=base.Integration.upload
    member_login=prev.Ultimate.member_login
    wait_job=prev.Ultimate.wait_job
    def zip(self,name='package.zip',member='app/index.html'):
        raw=io.BytesIO()
        with zipfile.ZipFile(raw,'w',compression=zipfile.ZIP_DEFLATED) as z:z.writestr(member,'<h1>Actual source</h1>')
        data=raw.getvalue();return self.upload(name,data),hashlib.sha256(data).hexdigest()
    def intake(self,f,sha):
        return self.ok('POST','/api/v6/intakes',{'file':f['id'],'expected_sha256':sha},201)
    def project(self):
        return self.ok('POST','/api/projects',{'name':'Release registry','environment':'production'},201)
    def build(self,p,f,v):
        return self.ok('POST','/api/builds',{'project':p['id'],'version':v,'files':[f['id']]},201)
    def proposal(self,kind,payload):
        return self.ok('POST','/api/v6/approvals',{'kind':kind,'payload':payload},201)
    def review(self,a):
        return self.ok('POST','/api/v6/approvals/'+a['id']+'/review',{'decision':'approved','confirm':True,'payload_sha256':a['payload_sha256']})
    def execute(self,a):
        return self.ok('POST','/api/v6/approvals/'+a['id']+'/execute',{'confirm':True,'payload_sha256':a['payload_sha256']})
    def test_intake_checksum_zip_build_and_staging(self):
        self.login();f,sha=self.zip();checks=self.file('SHA256SUMS.txt',sha+'  package.zip\n')
        r=self.ok('POST','/api/v6/intakes',{'file':f['id'],'checksum_file':checks['id']},201)
        self.assertTrue(r['verified']);self.assertTrue(r['zip']['crc_verified']);self.assertEqual(r['zip']['entries'][0]['name'],'app/index.html')
        self.assertEqual(self.ok('GET','/api/v6/intakes/'+r['id']),r)
        self.assertEqual(self.req('PATCH','/api/v6/staging/browser',{'status':'verified','evidence':'claimed'})[0],400)
        self.assertEqual(self.ok('PATCH','/api/v6/staging/browser',{'status':'recorded','evidence':'Manual note'})['status'],'recorded')
        self.assertEqual(self.ok('PATCH','/api/v6/staging/package',{'intake_id':r['id']})['status'],'verified')
        p=self.project();b=self.ok('POST','/api/v6/intakes/'+r['id']+'/build',{'project':p['id'],'version':'v1.0','environment':'production'},201)
        self.assertEqual(self.ok('GET','/api/state')['builds'][0]['artifacts'][0]['sha256'],sha)
        self.assertFalse(self.intake(f,'0'*64)['verified'])
        self.ok('PATCH','/api/files/'+f['id'],{'content':'replacement','expected_sha256':sha})
        self.assertEqual(self.req('POST','/api/v6/intakes/'+r['id']+'/build',{'project':p['id'],'version':'v2'})[0],409)
    def test_unsafe_zip_and_nonzip_gate(self):
        self.login();f,sha=self.zip('unsafe.zip','../escape.txt');r=self.intake(f,sha)
        self.assertTrue(r['checksum_match']);self.assertFalse(r['verified']);self.assertTrue(r['zip']['issues'])
        f=self.file('notes.txt','plain bytes');r=self.intake(f,hashlib.sha256(b'plain bytes').hexdigest())
        self.assertTrue(r['verified']);self.assertEqual(self.req('PATCH','/api/v6/staging/package',{'intake_id':r['id']})[0],409)
    def test_approval_exact_payload_and_once(self):
        self.login();a=self.proposal('create_text',{'name':'approved.txt','content':'real approved draft'})
        path='/api/v6/approvals/'+a['id'];self.assertEqual(self.req('POST',path+'/execute',{'confirm':True,'payload_sha256':a['payload_sha256']})[0],409)
        self.assertEqual(self.req('POST',path+'/review',{'confirm':True,'decision':'approved','payload_sha256':'0'*64})[0],409)
        self.review(a);res=self.execute(a);self.assertEqual(res['status'],'executed')
        self.assertEqual(self.ok('GET','/api/files/'+res['result']['id']+'/download'),b'real approved draft')
        self.assertEqual(self.req('POST',path+'/execute',{'confirm':True,'payload_sha256':a['payload_sha256']})[0],409)
        self.stop();self.start();self.assertEqual(self.ok('GET',path)['status'],'executed')
    def test_editor_proposal_admin_review_viewer_denied(self):
        self.login();root=(self.cookie,self.csrf)
        for user,role in [('writer','editor'),('reader','viewer')]:self.ok('POST','/api/v5/admin/members',{'username':user,'role':role,'password':user+'-password-123'},201)
        self.member_login('writer','writer-password-123');a=self.proposal('create_text',{'name':'writer.txt','content':'actual'})
        path='/api/v6/approvals/'+a['id'];self.assertEqual(self.req('POST',path+'/review',{'decision':'approved','confirm':True,'payload_sha256':a['payload_sha256']})[0],403)
        self.member_login('reader','reader-password-123');self.assertEqual(self.req('GET',path)[0],403);self.assertEqual(self.req('POST','/api/v6/approvals',{'kind':'create_text','payload':{}})[0],403)
        self.cookie,self.csrf=root;self.review(a);self.assertEqual(self.execute(a)['status'],'executed')
    def test_promotion_release_diff_proof(self):
        self.login();p=self.project();f=self.file('release.txt','v1');b1=self.build(p,f,'v1')
        self.ok('PATCH','/api/files/'+f['id'],{'content':'v2 longer','expected_sha256':hashlib.sha256(b'v1').hexdigest()});b2=self.build(p,f,'v2')
        res=self.ok('GET','/api/v6/releases/compare?from='+b1['id']+'&to='+b2['id']);self.assertEqual(res['summary'],{'changed':1})
        d=self.ok('GET','/api/v6/releases/document?build='+b2['id']+'&previous='+b1['id']+'&kind=announcement');self.assertIn('release.txt',d['markdown']);self.assertFalse(d['external_publish_performed'])
        a=self.proposal('promote_build',{'build':b2['id']});self.review(a);self.assertEqual(self.execute(a)['status'],'executed')
        self.assertEqual(self.ok('GET','/api/v6/releases/latest/'+p['id'])['production']['id'],b2['id'])
        receipt=self.ok('GET','/api/v5/builds/'+b2['id']+'/proof');fp=receipt['key_fingerprint']
        self.assertTrue(self.ok('POST','/api/v6/proof/verify',{'receipt':receipt,'trusted_fingerprint':fp})['verified'])
        receipt['payload']['version']='tampered';self.assertEqual(self.req('POST','/api/v6/proof/verify',{'receipt':receipt,'trusted_fingerprint':fp})[0],400)
    def test_dav_read_only(self):
        self.login();folder=self.file('Folder',kind='folder');f=self.file('read me.txt','hello DAV',folder['id'])
        self.assertEqual(self.req('PROPFIND','/dav/',extra={'Depth':'1'})[0],401)
        token=self.ok('POST','/api/v5/admin/tokens',{'label':'DAV test','days':1},201)['token'];auth={'Authorization':'Basic '+base64.b64encode(('gitdrive:'+token).encode()).decode(),'Depth':'1','Cookie':''}
        xml=self.ok('PROPFIND','/dav/Folder/',code=207,extra=auth);self.assertIn(b'read%20me.txt',xml)
        self.assertEqual(self.ok('GET','/dav/Folder/read%20me.txt',extra=auth),b'hello DAV')
        self.assertEqual(self.req('PUT','/dav/Folder/read%20me.txt',b'overwrite',auth)[0],405)
        self.assertEqual(self.req('PROPFIND','/dav/',extra={**auth,'Depth':'infinity'})[0],403)
        self.assertEqual(self.req('GET','/dav/%2e%2e/secret',extra=auth)[0],400)
        self.assertEqual(self.req('GET','/dav/Folder/read%20me.txt/read%20me.txt',extra=auth)[0],404)
    def test_editor_seo_code_sbom_and_agents(self):
        self.login();f=self.file('app.js','const b=1;\n// TODO\nconsole.log(b);\n')
        sha=hashlib.sha256(b'const b=1;\n// TODO\nconsole.log(b);\n').hexdigest()
        r=self.ok('POST','/api/v6/editor/diff',{'file':f['id'],'expected_sha256':sha,'content':'const b=2;\n'});self.assertIn('+const b=2;',r['diff'])
        self.assertEqual(self.req('POST','/api/v6/editor/diff',{'file':f['id'],'expected_sha256':'invalid','content':'x'})[0],409)
        r=self.ok('POST','/api/v6/code-audit',{'file':f['id']});self.assertEqual({x['rule'] for x in r['findings']},{'todo_marker','debug_logging'})
        h=self.file('index.html','<html lang="en"><head><title>Actual</title></head><body><h1>Hi</h1><img src="a"></body></html>')
        seo=self.ok('POST','/api/v6/seo',{'file':h['id']});self.assertTrue(seo['checks']['single_h1']);self.assertEqual(seo['checks']['images_without_alt'],1);self.assertFalse(seo['checks']['meta_description'])
        self.file('package.json',json.dumps({'dependencies':{'example-lib':'^1.2.3'}}));sb=self.ok('GET','/api/v6/sbom')
        self.assertEqual(sb['components'][0]['name'],'example-lib');self.assertNotIn('version',sb['components'][0])
        p=self.project();r=self.ok('POST','/api/v6/agents/run',{'agent':'documentation','project':p['id']},201);self.assertIn('Release registry',r['result']['markdown'])
        self.assertEqual(self.ok('GET','/api/v6/agents/'+r['id'])['result'],r['result'])
        r=self.ok('POST','/api/v6/agents/run',{'agent':'qa'},201);self.assertEqual(self.wait_job(r['result']['id'])['status'],'succeeded')
    def test_metrics_and_configuration_fail_closed(self):
        self.login();self.file('first.txt','same');self.file('second.txt','same')
        s=self.ok('GET','/api/v6/storage');self.assertEqual(s['deduplicated_file_bytes'],4)
        m=self.ok('GET','/api/v6/metrics');self.assertEqual(m['database_schema'],6);self.assertEqual(m['database_quick_check'],'ok');self.assertTrue(m['audit']['verified']);self.assertGreater(m['requests'],0)
        a=self.proposal('github_issue',{'repo':'CodesbyFebin/example','title':'Test issue'});self.review(a);r=self.execute(a);self.assertEqual(r['status'],'failed');self.assertIn('GITHUB_TOKEN',r['result']['error'])
        self.assertEqual(self.req('GET','/legacy/upload-4/ultimate.tsx')[0],404)
        self.assertEqual(self.req('POST','/api/v6/approvals',{'kind':'github_merge','payload':{'repo':'x/y','number':1,'head_sha':'abc'}})[0],400)
    def test_v5_migration_and_interrupted_approval(self):
        self.login();f=self.file('old.txt','old');a=self.proposal('create_text',{'name':'new.txt','content':'new'})
        self.stop()
        with sqlite3.connect(self.tmp.name+'/drive.sqlite3') as c:
            c.execute("UPDATE approvals SET status='executing' WHERE id=?",(a['id'],));c.execute('PRAGMA user_version=5')
        self.start()
        self.assertEqual(self.ok('GET','/api/v6/approvals/'+a['id'])['status'],'uncertain')
        self.assertEqual(self.ok('GET','/api/files/'+f['id']+'/download'),b'old');self.assertEqual(self.ok('GET','/api/v6/metrics')['database_schema'],6)
if __name__=='__main__':unittest.main()
