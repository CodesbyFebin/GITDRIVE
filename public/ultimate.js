'use strict';
Object.assign(title,{'content-search':'Content search',trash:'Recycle bin','github-control':'GitHub command center',ai:'AI assistant',automation:'Jobs & backups',members:'Team & API tokens',shares:'Shared links'});
const ultimateViews=new Set(['content-search','trash','github-control','ai','automation','members','shares']);
const uData={};
function clearUltimateCache(){clearV6Cache();for(const k of Object.keys(uData))delete uData[k];}
const jobKinds=['integrity','security','dependencies','backup','cloud_backup'];
const jobLabels={integrity:'Integrity verification',security:'Secret indicators',dependencies:'Dependency inventory',backup:'Verified local backup',cloud_backup:'S3 backup'};
const isUltimateView=v=>ultimateViews.has(v)||v6Views.has(v);
function afterRender(){
 if(!state?.ultimate)return;
 const user=state.ultimate.user,r=state.ultimate.role;
 $('identity-badge').textContent=user.slice(0,2).toUpperCase();$('identity-badge').title=user+' · '+r;
 document.querySelectorAll('[data-admin]').forEach(el=>el.hidden=r!=='admin');
 const writes=new Set(['v6-open-editor','upload','resume','cancel-upload','new-folder','new-text','star','rename','move','move-selected','delete-file','delete-selected','edit-text','new-project','delete-project','new-build','archive-build','pin','notes','delete-build','promote','u-trash','u-restore','u-purge','u-share','u-tags','u-comments','u-version-restore']);
 document.querySelectorAll('[data-action]').forEach(el=>{if(r==='viewer'&&writes.has(el.dataset.action))el.hidden=true;if(r!=='admin'&&['promote','u-share','u-purge'].includes(el.dataset.action))el.hidden=true});
}
function gridTable(headers,rows){return '<div class="table-wrap"><table><thead><tr>'+headers.map(x=>'<th>'+esc(x)+'</th>').join('')+'</tr></thead><tbody>'+rows.map(a=>'<tr>'+a.map(x=>'<td>'+x+'</td>').join('')+'</tr>').join('')+'</tbody></table></div>'}
function panel(h,body){return '<section class="panel"><div class="panel-title"><h2>'+esc(h)+'</h2></div>'+body+'</section>'}
function dataError(v){return uData[v]?.error?'<p class="error" role="alert">'+esc(uData[v].error)+'</p>':''}
async function loadUltimate(v){
 if(v6Views.has(v))return loadV6(v);
 if(!isUltimateView(v))return;const epoch=authEpoch;let next;
 try{
  if(v==='trash')next=await api('/v5/trash');
  if(v==='shares')next=await api('/v5/shares');
  if(v==='members'){const [m,t]=await Promise.all([api('/v5/admin/members'),api('/v5/admin/tokens')]);next={...m,...t}}
  if(v==='automation'){const [j,s,b,w]=await Promise.all([api('/v5/jobs'),api('/v5/schedules'),api('/v5/backups'),api('/v5/webhooks')]);next={...j,...s,...b,...w}}
 }catch(e){next={error:e.message}}
 if(epoch!==authEpoch||!state)return;
 if(next)uData[v]=next;if(view===v)render();
}
function contentSearchView(){
 const result=uData['content-search']||{};
 return heading('Content search','Search actual indexed UTF-8 file contents, names and tags.')+panel('Full-text search','<form id="u-search"><label>Search terms<input name="q" maxlength="300" required placeholder="e.g. deployment configuration" value="'+esc(result.q||'')+'"></label><button class="primary">Search</button></form>'+dataError('content-search')+(result.results?'<div class="rule"></div><p class="muted">'+result.results.length+' matches · lexical FTS5 ranking</p>'+result.results.map(r=>'<article class="search-result">'+btn(r.name,'open-file',r.id)+'<p>'+esc(r.snippet)+'</p><small>'+esc(r.tags)+'</small></article>').join(''):'<p class="muted">'+state.counts.indexed+' indexed items. File body indexing is limited to UTF-8 documents up to 256 KiB.</p>'));
}
function trashView(){
 const items=uData.trash?.items||[];
 return heading('Recycle bin','Recover files and folder trees, including saved history, tags and comments.',btn('Refresh','u-load','trash'))+dataError('trash')+panel('Deleted items',items.length?gridTable(['Name','Items','Deleted','Actions'],items.map(x=>[esc(x.name),x.items,date(x.deleted),btn('Restore','u-restore',x.id)+btn('Purge permanently','u-purge',x.id,'danger')])):empty('Recycle bin is empty','Choose Move to recycle bin from a file menu.'));
}
function sharesView(){
 const items=uData.shares?.shares||[];
 return heading('Shared links','Time-limited, revocable links to immutable file snapshots.',btn('Refresh','u-load','shares'))+dataError('shares')+panel('Active links',items.length?gridTable(['File','Expires','Downloads','Actor','Actions'],items.map(x=>[esc(x.name),date(x.expires),x.downloads,esc(x.actor),btn('Revoke','u-revoke-share',x.id,'danger')])):empty('No active links','Create a share from a file’s menu. The token is shown only once.'));
}
function membersView(){
 const d=uData.members||{},m=d.members||[],t=d.tokens||[];
 return heading('Team & API tokens','Manage access to this shared workspace. Members are not isolated tenants.',btn('Add member','u-new-member','','primary')+btn('Create read token','u-new-token'))+dataError('members')+panel('Workspace members',gridTable(['Username','Role','Status','Actions'],m.map(x=>[esc(x.username),badge(x.role),esc(x.active?'Active':'Disabled'),x.root?'Environment-managed':btn('Edit','u-edit-member',x.username)])))+panel('Read-only API tokens',t.length?gridTable(['Label','Expires','Actions'],t.map(x=>[esc(x.label),date(x.expires),btn('Revoke','u-revoke-token',x.id,'danger')])):empty('No API tokens','Create a token for the CLI or MCP tools. Tokens expire and are displayed only once.'))+panel('Signing identity','<p class="muted">Trust this fingerprint through an independent channel before verifying an exported release.</p><code class="hash">'+esc(state.ultimate.signing_key_fingerprint)+'</code>'+btn('View public key','u-key')+btn('Verify audit chain','u-audit-verify'));
}
function githubControlView(){
 const data=uData['github-control']||{},res=data.result;
 return heading('GitHub command center','Live repository metadata, workflow runs and confirmed write actions.')+panel('Repository resources','<form id="u-github"><div class="field-row"><label>Repository<input name="repo" required placeholder="CodesbyFebin/repository" value="'+esc(data.repo||'')+'"></label><label>Resource<select name="kind">'+['branches','commits','issues','pulls','releases','workflows','runs'].map(x=>'<option '+(data.kind===x?'selected':'')+'>'+x+'</option>').join('')+'</select></label></div><label>Page<input type="number" name="page" min="1" max="1000" value="'+esc(data.page||1)+'"></label><button class="primary">Fetch live data</button></form>'+dataError('github-control')+(res?'<div class="rule"></div><p>'+esc(res.repo)+' · '+esc(res.kind)+' · page '+res.page+'</p>'+(res.items.length?gridTable(['Name / title','State / status','Number / ID','Link'],res.items.map(x=>[esc(x.title||x.name||x.tag_name||x.path||'—'),esc(x.state||x.status||x.conclusion||'—'),esc(x.number||x.id||'—'),typeof x.html_url==='string'&&x.html_url.startsWith('https://github.com/')?'<a target="_blank" rel="noopener noreferrer" href="'+esc(x.html_url)+'">Open GitHub</a>':typeof x.url==='string'&&x.url.startsWith('https://github.com/')?'<a target="_blank" rel="noopener noreferrer" href="'+esc(x.url)+'">Open GitHub</a>':'—'])):empty('No results','GitHub returned an empty page.')):''))+panel('External write operations','<p class="muted">'+(state.ultimate.github_configured?'A token is configured; GitHub checks its scopes. Writes require explicit confirmation.':'Configure GITHUB_TOKEN privately on the server to enable write operations.')+'</p><div class="actions">'+btn('Dispatch workflow','u-dispatch')+btn('Create issue','u-create-issue')+'</div><p class="muted">A dispatch acceptance does not prove a build completed. Fetch workflow runs to monitor real status.</p>');
}
function aiView(){
 const d=uData.ai||{};
 return heading('AI assistant','Read-only advice using a configured external or local OpenAI-compatible provider.')+panel('Ask with selected file context','<p class="notice">'+(state.ultimate.ai_configured?'Provider configuration detected. Selected file excerpts and your question will be sent only when you confirm.':'No provider configured. Set AI_BASE_URL and AI_MODEL; optional AI_API_KEY remains server-side.')+'</p><form id="u-ai"><label>Question<textarea name="question" maxlength="4000" required rows="5" placeholder="Review these files for maintainability risks…"></textarea></label><label>Select up to 8 text files (optional)</label><div class="check-list">'+state.files.filter(f=>f.kind==='file'&&f.size<=64*1024).map(f=>'<label><input type="checkbox" name="files" value="'+f.id+'">'+esc(filePath(f))+'</label>').join('')+'</div><label class="inline-check"><input type="checkbox" name="confirm" required> I authorize sending my question and selected context to the configured provider.</label><button class="primary" '+(!state.ultimate.ai_configured?'disabled':'')+'>Ask provider</button></form>'+dataError('ai')+(d.result?'<div class="rule"></div><h3>Provider response · '+esc(d.result.model)+'</h3><pre class="preview-text">'+esc(d.result.answer)+'</pre><p class="muted">'+d.result.context.length+' context files (hashes recorded in result).</p>':''));
}
function automationView(){
 const d=uData.automation||{},jobs=d.jobs||[],schedules=d.schedules||[],backups=d.backups||[],events=d.events||[];
 return heading('Jobs & backups','Run deterministic maintenance jobs; schedules persist across restarts.',btn('Refresh','u-load','automation')+btn('New schedule','u-schedule','','primary'))+dataError('automation')+
 '<div class="job-buttons">'+jobKinds.filter(k=>k!=='cloud_backup'||state.ultimate.cloud_backup_configured).map(k=>'<article class="stat"><strong>'+esc(jobLabels[k])+'</strong><p class="muted">'+esc({integrity:'Hash stored bytes and inspect database and audit chain.',security:'Find redacted secret-pattern indicators in text.',dependencies:'Inventory declared and locked dependencies.',backup:'Create verified SQLite and blob snapshot.',cloud_backup:'Create local backup and upload using S3 configuration.'}[k])+'</p>'+btn('Run job','u-job',k,'primary')+'</article>').join('')+'</div>'+
 panel('Job history',jobs.length?gridTable(['Job','Status','Created','Actions'],jobs.map(x=>[esc(jobLabels[x.kind]||x.kind),badge(x.status),date(x.created),btn('Result','u-job-result',x.id)])):empty('No jobs','Run an integrity or backup job to get started.'))+
 panel('Scheduled jobs',schedules.length?gridTable(['Job','Interval','Next run','Actions'],schedules.map(x=>[esc(jobLabels[x.kind]),x.interval_minutes+' min',date(x.next_run),btn('Remove','u-delete-schedule',x.id,'danger')])):empty('No schedules','Create a recurring maintenance job.'))+
 panel('Verified local backups',backups.length?gridTable(['Created','Size','SHA-256','Actions'],backups.map(x=>[date(x.created),bytes(x.size),'<code class="hash">'+esc(x.sha256)+'</code>','<a href="/api/v5/backups/'+x.id+'/download">Download backup</a>'])):empty('No backups','Backups contain sensitive data. Store downloaded copies privately.'))+
 panel('GitHub webhook deliveries',events.length?gridTable(['Event','Repository','Action','Time'],events.map(x=>[esc(x.event),esc(x.repo),esc(x.action),date(x.time)])):empty('No webhook deliveries',state.ultimate.webhook_configured?'Configured; awaiting signed deliveries.':'Configure GITHUB_WEBHOOK_SECRET to accept signed GitHub events.'));
}
function oneTime(t,fields,submit,run,output){
 modal(t,'<form id="u-once">'+fields+'<p class="error" id="u-once-error"></p><button class="primary" type="submit">'+esc(submit)+'</button></form>');
 $('u-once').addEventListener('submit',async e=>{e.preventDefault();const b=e.currentTarget.querySelector('button');b.disabled=true;try{const r=await run(new FormData(e.currentTarget));modal(t,output(r));if(isUltimateView(view))await loadUltimate(view);}catch(err){$('u-once-error').textContent=err.message;b.disabled=false}});
}
function reveal(label,value,note){return '<p class="notice">'+esc(note)+'</p><label>'+esc(label)+'<textarea readonly rows="3" id="reveal-secret">'+esc(value)+'</textarea></label>'+btn('Copy','u-copy')+' '+btn('Close','close-modal')}
async function ultimateAction(a,i){
 const f=file(i);
 switch(a){
 case'u-load':await refresh();break;
 case'u-pause':uploadAbort?.abort();break;
 case'u-proof':{const r=await api('/v5/builds/'+i+'/proof');modal('Signed release proof','<p class="notice">Ed25519 signature over canonical artifact metadata, with a Merkle root. The server rechecked stored bytes before signing.</p><div class="info-grid"><div><small>Merkle root</small><code class="hash">'+esc(r.payload.merkle_root)+'</code></div><div><small>Public-key fingerprint</small><code class="hash">'+esc(r.key_fingerprint)+'</code></div></div><pre class="preview-text">'+esc(JSON.stringify(r,null,2))+'</pre><p>Included in every release ZIP as proof.json. Verify offline using proof.py with a trusted fingerprint.</p>');break}
 case'u-key':{const r=await api('/v5/public-key');modal('Signing public key','<p class="hash">'+esc(r.fingerprint)+'</p><pre class="preview-text">'+esc(r.public_key)+'</pre>');break}
 case'u-audit-verify':{const r=await api('/v5/admin/audit/verify');modal('Audit chain verification','<p class="'+(r.verified?'notice':'error')+'">'+(r.verified?'Chain consistent':'CHAIN MISMATCH')+'</p><pre class="preview-text">'+esc(JSON.stringify(r,null,2))+'</pre><p class="muted">A database administrator could rewrite the chain; this is not an external tamper-proof ledger.</p>');break}
 case'u-history':{let r=await api('/v5/files/'+i+'/history');modal('File history · '+f.name,r.versions.length?gridTable(['Saved','Author','SHA-256','Actions'],r.versions.map(v=>[date(v.created),esc(v.actor),'<code class="hash">'+esc(v.sha256)+'</code>','<a href="/api/v5/files/'+i+'/history/'+v.id+'/download">Download</a> '+btn('Restore','u-version-restore',i+':'+v.id)])):empty('No prior versions','Text edits will preserve previous bytes.'));break}
 case'u-version-restore':{const [fid,vid]=i.split(':');confirmModal('Restore file version','This preserves the current content as a new historical version.',async()=>api('/v5/files/'+fid+'/history/'+vid,'POST',{expected_sha256:file(fid).sha256}));break}
 case'u-tags':{let r=await api('/v5/files/'+i+'/tags');formModal('Tags','<label>Comma-separated tags<input name="tags" value="'+esc(r.tags.join(', '))+'"></label>','Save',async fd=>api('/v5/files/'+i+'/tags','PATCH',{tags:fd.get('tags').split(',').map(x=>x.trim()).filter(Boolean)}));break}
 case'u-comments':{let r=await api('/v5/files/'+i+'/comments');const b=r.comments.map(x=>'<div class="list-line"><div><strong>'+esc(x.author)+'</strong><small>'+date(x.created)+'</small><p class="detail-text">'+esc(x.body)+'</p></div></div>').join('');formModal('Comments',b+'<label>New comment<textarea name="body" required maxlength="2000"></textarea></label>','Post comment',async fd=>api('/v5/files/'+i+'/comments','POST',{body:fd.get('body')}));break}
 case'u-trash':confirmModal('Move '+f.name+' to recycle bin','Files, versions, tags and comments remain recoverable.',async()=>{await api('/v5/trash','POST',{file:i});selected.delete(i);if(parent===i)parent=''});break;
 case'u-restore':formModal('Restore item','<label>Destination<select name="parent"><option value="original">Original parent</option>'+folderOptions('')+'</select></label><label>New name (optional)<input name="name"></label>','Restore',async fd=>{let d={};if(fd.get('parent')!=='original')d.parent=fd.get('parent');if(fd.get('name').trim())d.name=fd.get('name').trim();await api('/v5/trash/'+i,'POST',d)});break;
 case'u-purge':confirmModal('Purge permanently','This is irreversible. Build and share snapshots with independent references remain.',async()=>api('/v5/trash/'+i,'DELETE',{}));break;
 case'u-share':oneTime('Create expiring share','<p class="notice">Anyone possessing the link can download the immutable snapshot until revoked or expired.</p><label>Lifetime in minutes (1–10080)<input type="number" name="minutes" min="1" max="10080" value="60" required></label><label class="inline-check"><input name="confirm" type="checkbox" required> I authorize access via this link.</label>','Create link',async fd=>api('/v5/shares','POST',{file:i,minutes:Number(fd.get('minutes')),confirm:fd.get('confirm')==='on'}),r=>reveal('Share URL',location.origin+r.path,'Copy now. The secret link is shown only once.'));break;
 case'u-copy':{const v=$('reveal-secret');v.select();if(navigator.clipboard){await navigator.clipboard.writeText(v.value);notify('Copied')}else notify('Selected — copy manually');break}
 case'u-revoke-share':confirmModal('Revoke share','The secret link will no longer work.',async()=>api('/v5/shares/'+i,'DELETE',{}));break;
 case'u-new-member':formModal('Add member','<label>Username<input name="username" minlength="2" maxlength="40" required></label><label>Role<select name="role"><option>viewer</option><option>editor</option><option>admin</option></select></label><label>Temporary password<input name="password" type="password" minlength="12" required autocomplete="new-password"></label>','Create member',async fd=>api('/v5/admin/members','POST',getData(fd)));break;
 case'u-edit-member':{const x=uData.members.members.find(m=>m.username===i);formModal('Edit '+i,'<label>Role<select name="role">'+['viewer','editor','admin'].map(r=>'<option '+(r===x.role?'selected':'')+'>'+r+'</option>').join('')+'</select></label><label class="inline-check"><input type="checkbox" name="active" '+(x.active?'checked':'')+'> Active</label><label>Reset password (optional)<input name="password" type="password" minlength="12" autocomplete="new-password"></label><p class="muted">Saving revokes all sessions for this member.</p>','Save',async fd=>{let d={role:fd.get('role'),active:fd.get('active')==='on'};if(fd.get('password'))d.password=fd.get('password');await api('/v5/admin/members/'+encodeURIComponent(i),'PATCH',d)});break}
 case'u-new-token':oneTime('Create read-only token','<label>Label<input name="label" required maxlength="100"></label><label>Expiry in days (1–90)<input name="days" type="number" min="1" max="90" value="30" required></label>','Create',async fd=>api('/v5/admin/tokens','POST',{label:fd.get('label'),days:Number(fd.get('days'))}),r=>reveal('API token',r.token,'Save privately. Set GITDRIVE_API_TOKEN in CLI/MCP environment. This token can read workspace files but cannot write.'));break;
 case'u-revoke-token':confirmModal('Revoke API token','Clients using this token will lose access.',async()=>api('/v5/admin/tokens/'+i,'DELETE',{}));break;
 case'u-job':{const r=await api('/v5/jobs','POST',{kind:i});notify('Job queued · '+r.id.slice(0,8));await loadUltimate('automation');break}
 case'u-job-result':{const r=await api('/v5/jobs/'+i);modal(jobLabels[r.kind]||r.kind,'<p>Status: '+badge(r.status)+'</p><pre class="preview-text">'+esc(JSON.stringify(r.result,null,2))+'</pre>');break}
 case'u-schedule':formModal('Schedule recurring job','<label>Job<select name="kind">'+jobKinds.filter(k=>k!=='cloud_backup'||state.ultimate.cloud_backup_configured).map(k=>'<option value="'+k+'">'+esc(jobLabels[k])+'</option>').join('')+'</select></label><label>Interval (minutes, 1–43200)<input name="interval" type="number" min="1" max="43200" value="1440" required></label>','Schedule',async fd=>api('/v5/schedules','POST',{kind:fd.get('kind'),interval_minutes:Number(fd.get('interval'))}));break;
 case'u-delete-schedule':confirmModal('Remove schedule','Future jobs will not be queued by this schedule.',async()=>api('/v5/schedules/'+i,'DELETE',{}));break;
 case'u-dispatch':formModal('Dispatch GitHub Actions workflow','<label>Repository<input name="repo" required value="'+esc(uData['github-control']?.repo||'')+'"></label><label>Workflow ID or filename<input name="workflow" required placeholder="build.yml"></label><label>Branch or tag<input name="ref" required placeholder="main"></label><label class="inline-check"><input type="checkbox" name="confirm" required> I authorize this external workflow dispatch.</label>','Dispatch',async fd=>{let d=getData(fd);d.confirm=d.confirm==='on';await api('/v5/github/dispatch','POST',d)});break;
 case'u-create-issue':formModal('Create GitHub issue','<label>Repository<input name="repo" required value="'+esc(uData['github-control']?.repo||'')+'"></label><label>Title<input name="title" required maxlength="200"></label><label>Body<textarea name="body" rows="5"></textarea></label><label class="inline-check"><input type="checkbox" name="confirm" required> I authorize creating this issue on GitHub.</label>','Create issue',async fd=>{let d=getData(fd);d.confirm=d.confirm==='on';await api('/v5/github/issue','POST',d)});break;
 }
}
document.addEventListener('submit',async e=>{
 const f=e.target;if(!['u-search','u-github','u-ai'].includes(f.id))return;
 e.preventDefault();const b=f.querySelector('button'),fd=new FormData(f),epoch=authEpoch;b.disabled=true;
 try{
  if(f.id==='u-search'){const q=fd.get('q'),r=await api('/v5/search?q='+encodeURIComponent(q));if(epoch!==authEpoch)return;uData['content-search']={q,...r}}
  if(f.id==='u-github'){const d=getData(fd),r=await api('/v5/github/resources?'+new URLSearchParams(d));if(epoch!==authEpoch)return;uData['github-control']={...d,result:r}}
  if(f.id==='u-ai'){const r=await api('/v5/ai','POST',{question:fd.get('question'),files:fd.getAll('files'),confirm:fd.get('confirm')==='on'});if(epoch!==authEpoch)return;uData.ai={result:r}}
  render();
 }catch(err){notify(err.message,true)}finally{b.disabled=false}
});
if('serviceWorker' in navigator&&window.isSecureContext)navigator.serviceWorker.register('/sw.js').catch(()=>{});
