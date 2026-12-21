'use strict';
const $=id=>document.getElementById(id);
const esc=x=>String(x??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const bytes=n=>n>=1024**3?(n/1024**3).toFixed(2)+' GB':n>=1024**2?(n/1024**2).toFixed(1)+' MB':n>=1024?(n/1024).toFixed(1)+' KB':n+' B';
const date=n=>n?new Date(n).toLocaleString(undefined,{dateStyle:'medium',timeStyle:'short'}):'—';
const title={dashboard:'Overview',files:'All files',recent:'Recent',starred:'Starred',uploads:'Transfers',projects:'Projects',builds:'Builds',github:'GitHub import',audit:'Activity',build:'Build details'};
const envs=['development','staging','production','client-delivery','backup'];
let authEpoch=0;
let state=null,csrf='',view='dashboard',parent='',query='',layout='list',sort='name',selected=new Set(),activeBuild='',projectFilter='',resumeId='',uploading=false,toastTimer,modalBusy=false;
let transferProgress=new Map(),githubResult=null;
async function api(path,method='GET',body,raw=false){
 const epoch=authEpoch;const opts={method,headers:{},credentials:'same-origin'};
 if(method!=='GET'){opts.headers['X-CSRF-Token']=csrf;if(body!==undefined){opts.headers['Content-Type']='application/json';opts.body=JSON.stringify(body);}}
 const r=await fetch('/api'+path,opts);if(epoch!==authEpoch)throw Error('Session changed.');
 if(r.status===401&&path!=='/login'){showLogin();throw Error('Session expired. Sign in again.');}
 if(!r.ok){let j;try{j=await r.json()}catch{}throw Error(j?.error||'Request failed ('+r.status+')')}
 if(raw)return r;const value=await r.json();if(epoch!==authEpoch)throw Error('Session changed.');return value;
}
function notify(msg,error=false){const t=$('toast');t.textContent=msg;t.className=error?'error':'';t.hidden=false;clearTimeout(toastTimer);toastTimer=setTimeout(()=>t.hidden=true,5000)}
function showLogin(){authEpoch++;uploadAbort?.abort();state=null;csrf='';view='dashboard';parent='';query='';selected.clear();projectFilter='';activeBuild='';githubResult=null;transferProgress.clear();clearUltimateCache();$('search').value='';$('app').hidden=true;$('login').hidden=false;$('login-form').reset();closeModal();$('modal-content').replaceChildren();$('content').replaceChildren();$('toast').hidden=true}
function showApp(){$('login').hidden=true;$('app').hidden=false;}
async function refresh(){const epoch=authEpoch;const next=await api('/state');if(epoch!==authEpoch)return;state=next;showApp();render();if(isUltimateView(view))await loadUltimate(view);}
async function init(){try{csrf=(await api('/session')).csrf;await refresh()}catch(e){showLogin()}}
function switchView(v){view=v;query='';$('search').value='';selected.clear();if(v==='files')parent='';if(v!=='builds')projectFilter='';$('sidebar').classList.remove('open');render();if(isUltimateView(v)&&(!v6Views.has(v)||!v6Data[v]?.loaded))loadUltimate(v);}
function heading(h,desc,buttons=''){return '<div class="heading"><div><h1>'+esc(h)+'</h1><p>'+esc(desc)+'</p></div><div class="actions">'+buttons+'</div></div>'}
const btn=(label,action,id='',cls='')=>'<button class="'+esc(cls)+'" data-action="'+esc(action)+'"'+(id?' data-id="'+esc(id)+'"':'')+'>'+esc(label)+'</button>';
const empty=(h,d,button='')=>'<div class="empty"><span class="empty-icon">◇</span><strong>'+esc(h)+'</strong>'+esc(d)+(button?'<div>'+button+'</div>':'')+'</div>';
const badge=x=>'<span class="badge '+esc(x)+'">'+esc(x)+'</span>';
const file=x=>state.files.find(f=>f.id===x);
const build=x=>state.builds.find(f=>f.id===x);
const project=x=>state.projects.find(f=>f.id===x);
const matches=x=>!query||String(x).toLowerCase().includes(query.toLowerCase());
function glyph(f){let e=f.name.split('.').pop().toLowerCase(),type=f.kind==='folder'?'folder':e==='zip'?'zip':/^(mp4|webm|png|jpg|jpeg|gif|mp3|wav|webp)$/.test(e)?'media':/^(js|ts|py|rs|go|json|html|css|tsx|md)$/.test(e)?'code':'';return '<span class="glyph '+type+'">'+esc(f.kind==='folder'?'DIR':e===f.name.toLowerCase()?'FILE':e.slice(0,4).toUpperCase())+'</span>'}
function fileName(f){return '<button class="file-name" data-action="open-file" data-id="'+f.id+'">'+glyph(f)+'<span>'+esc(f.name)+'</span></button>'}
function filePath(f){let parts=[f.name],p=f.parent;const seen=new Set();while(p&&file(p)&&!seen.has(p)){seen.add(p);parts.unshift(file(p).name);p=file(p).parent}return parts.join('/')}
function fileActions(f){return '<div class="row-actions">'+btn(f.starred?'★':'☆','star',f.id,f.starred?'starred':'')+(f.kind==='file'?btn('↓','download',f.id):btn('↓ ZIP','folder-zip',f.id))+btn('⋯','file-menu',f.id)+'</div>'}
function render(){
 if(!state)return;
 $('header-title').textContent=title[view]||'Workspace';
 document.querySelectorAll('[data-view]').forEach(b=>{const a=b.dataset.view===view||(view==='build'&&b.dataset.view==='builds');b.classList.toggle('active',a);if(a)b.setAttribute('aria-current','page');else b.removeAttribute('aria-current')});
 let usage=state.usage+state.reserved,pct=Math.min(100,100*usage/state.quota);$('storage-progress').value=pct;$('storage-percent').textContent=pct.toFixed(1)+'%';$('storage-label').textContent=bytes(state.usage)+' stored · '+bytes(state.quota)+' quota';
 const pages={dashboard,files:fileView,recent:fileView,starred:fileView,uploads:transfers,projects:projectsView,builds:buildsView,build:buildDetail,github:githubView,audit:auditView,'content-search':contentSearchView,trash:trashView,'github-control':githubControlView,ai:aiView,automation:automationView,members:membersView,shares:sharesView,...v6Pages};
 $('content').innerHTML=(v6NeedsData.has(view)&&!v6Data[view]?.loaded?heading(title[view],'Loading current workspace data…'):pages[view]());afterRender();
}
function dashboard(){
 const fs=state.files.filter(f=>f.kind==='file'),stats=[['▱','Stored files',fs.length, state.files.length-fs.length+' folders'],['⬡','Build versions',state.builds.length,state.builds.filter(b=>b.status==='production').length+' current production'],['◇','Projects',state.projects.length,'Release workspaces'],['◉','Storage',bytes(state.usage),bytes(state.reserved)+' reserved']];
 let recent=[...fs].sort((a,b)=>b.updated-a.updated).slice(0,5),bs=state.builds.slice(0,5);
 return heading('Your workspace','Manage files, build versions and verified release artifacts.',btn('＋ New project','new-project')+btn('⇧ Upload','upload','','primary'))+'<div class="stat-grid">'+stats.map(([i,l,v,s])=>'<div class="stat"><span class="stat-icon">'+i+'</span><div class="muted">'+l+'</div><span class="metric">'+esc(v)+'</span><small>'+esc(s)+'</small></div>').join('')+'</div><div class="two-col"><section class="panel"><div class="panel-title"><h2>Recent files</h2>'+btn('All files','go','files')+'</div>'+(recent.length?recent.map(f=>'<div class="list-line">'+glyph(f)+'<div><button class="file-name" data-action="open-file" data-id="'+f.id+'">'+esc(f.name)+'</button><small>'+bytes(f.size)+' · '+date(f.updated)+'</small></div>'+btn('↓','download',f.id)+'</div>').join(''):empty('No files yet','Upload your files to populate this vault.',btn('Upload files','upload','','primary')))+'</section><section class="panel"><div class="panel-title"><h2>Latest builds</h2>'+btn('All builds','go','builds')+'</div>'+(bs.length?bs.map(b=>'<div class="list-line"><span class="glyph">BLD</span><div><button class="file-name" data-action="open-build" data-id="'+b.id+'">'+esc(b.project_name+' '+b.version)+'</button><small>'+bytes(b.size)+' · '+b.artifacts.length+' artifacts</small></div>'+badge(b.status)+'</div>').join(''):empty('No builds yet','Create a project and attach uploaded files to a build.',btn('Create project','new-project')))+'</section></div><section class="panel"><div class="panel-title"><h2>Storage integrity</h2><span class="badge production">SHA-256</span></div><p class="muted">Stored files use content-derived SHA-256 identifiers. Build artifacts retain immutable snapshots even if the source file is edited or deleted. Verify any file or artifact from its details.</p></section><section class="panel"><div class="panel-title"><h2>Ultimate workspace</h2><span class="badge production">7.0.1</span></div><div class="info-grid"><div><small>Indexed items</small>'+state.counts.indexed+'</div><div><small>Saved versions</small>'+state.counts.versions+'</div><div><small>Recoverable trees</small>'+state.counts.trash+'</div><div><small>Access role</small>'+esc(state.ultimate.role)+'</div></div><div class="actions">'+btn('Content search','go','content-search')+btn('Recycle bin','go','trash')+(state.ultimate.role==='admin'?btn('Jobs & backups','go','automation'):'')+'</div></section>';
}
function fileView(){
 let fs=state.files.filter(f=>query?matches(filePath(f)):view==='starred'?f.starred:view==='recent'?f.opened>0:f.parent===parent);
 if(view==='recent'&&!query)fs.sort((a,b)=>b.opened-a.opened);else fs.sort((a,b)=>a.kind===b.kind?(sort==='size'?b.size-a.size:sort==='date'?b.updated-a.updated:a.name.localeCompare(b.name)):a.kind==='folder'?-1:1);
 let trail='',p=parent;while(p&&file(p)){const f=file(p);trail=' / '+btn(f.name,'folder',f.id)+trail;p=f.parent;}
 let hd=heading(query?'Search results':title[view],query?fs.length+' matching items':view==='files'?'Organize and manage your stored files.':view==='starred'?'Your favorite items.':'Recently opened files.',view==='files'?btn('New folder','new-folder')+btn('New text','new-text')+btn('Upload','upload','','primary'):'');
 return hd+(view==='files'&&!query?'<div class="path">'+btn('Root','folder','root')+trail+'</div>':'')+'<div class="toolbar"><span class="muted">'+fs.length+' items · '+selected.size+' selected</span>'+(selected.size?btn('Export ZIP','export')+btn('Move selected','move-selected')+btn('Delete selected','delete-selected','','danger'):'')+'<span class="spacer"></span><label><select id="sort" aria-label="Sort files"><option value="name" '+(sort==='name'?'selected':'')+'>Name</option><option value="size" '+(sort==='size'?'selected':'')+'>Size</option><option value="date" '+(sort==='date'?'selected':'')+'>Updated</option></select></label>'+btn(layout==='list'?'Grid view':'List view','layout')+'</div>'+
 (!fs.length?'<div class="panel">'+empty('Nothing here yet',query?'Try another search.':'Files will appear here after you upload or create them.',view==='files'&&!query?btn('Upload files','upload','','primary'):'')+'</div>':layout==='grid'?'<div class="file-grid">'+fs.map(f=>'<article class="file-card"><div class="card-top"><input type="checkbox" aria-label="Select '+esc(f.name)+'" data-select="'+f.id+'" '+(selected.has(f.id)?'checked':'')+'><small>'+esc(f.kind)+'</small></div>'+fileName(f)+'<small>'+bytes(f.size)+' · '+date(f.updated)+'</small>'+fileActions(f)+'</article>').join('')+'</div>':'<div class="table-wrap"><table><thead><tr><th>Select</th><th>Name</th><th>Size</th><th>Updated</th><th>Actions</th></tr></thead><tbody>'+fs.map(f=>'<tr><td><input type="checkbox" aria-label="Select '+esc(f.name)+'" data-select="'+f.id+'" '+(selected.has(f.id)?'checked':'')+'></td><td>'+fileName(f)+(query?'<small>'+esc(filePath(f))+'</small>':'')+'</td><td>'+bytes(f.size)+'</td><td>'+date(f.updated)+'</td><td>'+fileActions(f)+'</td></tr>').join('')+'</tbody></table></div>');
}
function projectsView(){return heading('Projects','Group your release versions and repository references.',btn('＋ New project','new-project','','primary'))+(state.projects.filter(p=>matches(p.name+' '+p.repo)).length?'<div class="project-grid">'+state.projects.filter(p=>matches(p.name+' '+p.repo)).map(p=>'<article class="project-card"><span class="glyph folder">PRJ</span><h2>'+esc(p.name)+'</h2><p class="muted">'+esc(p.description||'No description')+'</p>'+badge(p.environment)+' <span class="subtle">'+state.builds.filter(b=>b.project===p.id).length+' builds</span><p class="subtle">'+esc(p.repo||'No repository linked')+'</p><div class="actions">'+btn('View builds','project-builds',p.id)+btn('New build','new-build',p.id,'primary')+btn('Delete','delete-project',p.id,'danger')+'</div></article>').join('')+'</div>':'<div class="panel">'+empty('Create your first project','Projects contain immutable build versions.',btn('New project','new-project','','primary'))+'</div>')}
function buildsView(){
 let xs=state.builds.filter(b=>(!projectFilter||b.project===projectFilter)&&matches(b.project_name+' '+b.version+' '+b.environment+' '+b.status));
 return heading(projectFilter?(project(projectFilter)?.name||'Project')+' builds':'Builds','Create versioned releases from real stored binaries.',btn('＋ New build','new-build',projectFilter,'primary'))+'<div class="toolbar"><select id="project-filter" aria-label="Filter project"><option value="">All projects</option>'+state.projects.map(p=>'<option value="'+p.id+'" '+(projectFilter===p.id?'selected':'')+'>'+esc(p.name)+'</option>').join('')+'</select><span class="muted">'+xs.length+' versions</span></div>'+(xs.length?'<div class="table-wrap"><table><thead><tr><th>Version / project</th><th>Environment</th><th>Status</th><th>Artifacts</th><th>Created</th><th>Actions</th></tr></thead><tbody>'+xs.map(b=>'<tr><td><button class="file-name" data-action="open-build" data-id="'+b.id+'">'+esc(b.version)+'</button><small>'+esc(b.project_name)+'</small></td><td>'+badge(b.environment)+'</td><td>'+badge(b.status)+(b.pinned?' <span class="badge">pinned</span>':'')+'</td><td>'+b.artifacts.length+' · '+bytes(b.size)+'</td><td>'+date(b.created)+'</td><td>'+btn('View','open-build',b.id)+'</td></tr>').join('')+'</tbody></table></div>':'<div class="panel">'+empty('No build versions','Upload artifacts and create a new build.',btn('New build','new-build',projectFilter,'primary'))+'</div>');
}
function buildDetail(){
 const b=build(activeBuild);if(!b)return empty('Build not found','Return to builds.',btn('Back','go','builds'));
 return heading(b.version,b.project_name+' · '+b.environment,btn('Back','go','builds')+btn('Download ZIP','build-zip',b.id,'primary'))+'<div class="panel"><div class="panel-title"><h2>Release status</h2><div>'+badge(b.status)+(b.pinned?' <span class="badge">pinned</span>':'')+'</div></div><div class="info-grid"><div><small>Created</small>'+date(b.created)+'</div><div><small>Size</small>'+bytes(b.size)+'</div><div><small>Branch</small>'+esc(b.branch||'—')+'</div><div><small>Commit SHA</small><span class="hash">'+esc(b.commit_sha||'—')+'</span></div></div><p class="detail-text">'+esc(b.notes||'No release notes.')+'</p><div class="actions">'+(b.environment==='production'&&b.status!=='production'?btn('Promote to production','promote',b.id,'primary'):'')+btn(b.status==='archived'?'Restore':'Archive','archive-build',b.id)+btn(b.pinned?'Unpin':'Pin','pin',b.id)+btn('Edit notes','notes',b.id)+btn('Manifest JSON','manifest',b.id)+btn('Signed proof','u-proof',b.id)+btn('Delete','delete-build',b.id,'danger')+'</div></div><section class="panel"><div class="panel-title"><h2>Immutable artifacts</h2><span class="muted">'+b.artifacts.length+' files</span></div><div class="table-wrap"><table><thead><tr><th>File</th><th>Size</th><th>SHA-256</th><th>Actions</th></tr></thead><tbody>'+b.artifacts.map(a=>'<tr><td>'+esc(a.name)+'</td><td>'+bytes(a.size)+'</td><td><span class="hash">'+a.sha256+'</span></td><td class="row-actions">'+btn('Verify','verify-artifact',a.id)+btn('Preview','preview-artifact',a.id)+btn('Download','artifact-download',a.id)+'</td></tr>').join('')+'</tbody></table></div></section>';
}
function transfers(){return heading('Transfers','Resume interrupted uploads or cancel pending transfers.',btn('Upload files','upload','','primary'))+'<p class="notice">Files are uploaded in '+bytes(state.chunk_size)+' chunks and checked on the server. Maximum per file: '+bytes(state.max_file)+'. To resume, select the original file; completed chunks are rechecked against it.</p>'+ (state.uploads.length?state.uploads.map(u=>{let saved=u.parts.reduce((s,p)=>s+p.size,0),done=transferProgress.get(u.id)??saved;return '<article class="transfer"><div class="panel-title"><h3>'+esc(u.name)+'</h3><span class="badge">'+(uploading&&activeUploadId===u.id?'Uploading':'Pending')+'</span></div><progress value="'+done+'" max="'+Math.max(1,u.size)+'"></progress><small>'+bytes(done)+' of '+bytes(u.size)+'</small><div class="actions">'+(uploading&&activeUploadId===u.id?btn('Pause','u-pause',u.id):uploading?'<small>Another transfer is active</small>':btn('Resume','resume',u.id)+btn('Cancel transfer','cancel-upload',u.id,'danger'))+'</div></article>'}).join(''):'<div class="panel">'+empty('No pending transfers','All completed uploads appear in All files.')+'</div>')}
function githubView(){return heading('GitHub import','Inspect repositories and copy selected repository files into your private vault.')+'<div class="two-col"><section class="panel"><h2>Repository lookup</h2><p class="muted">'+(state.github_token_configured?'A server-side token is configured.':'No server-side token is configured. Public repositories can be queried; private repositories require GITHUB_TOKEN.')+'</p><form id="github-lookup"><label>Repository<input name="repo" placeholder="owner/repository" required value="'+esc(githubResult?.full_name||'')+'"></label><button class="primary">Inspect repository</button></form><div id="github-result">'+(githubResult?'<div class="rule"></div><strong>'+esc(githubResult.full_name)+'</strong><p>'+esc(githubResult.description||'No description')+'</p><small>Default branch: '+esc(githubResult.default_branch)+' · '+(githubResult.private?'Private':'Public')+'</small>':'')+'</div></section><section class="panel"><h2>Import a file</h2><p class="muted">One repository file up to 1 MiB. Git blob SHA-1 and stored SHA-256 are validated. This is a copy, not two-way synchronization.</p><form id="github-import"><label>Repository<input name="repo" required placeholder="owner/repository" value="'+esc(githubResult?.full_name||'')+'"></label><label>File path<input name="path" required placeholder="README.md"></label><label>Branch, tag or commit (optional)<input name="ref" placeholder="main"></label><label>Destination<select name="parent">'+folderOptions(parent)+'</select></label><button class="primary">Import file</button></form></section></div>'}
function auditView(){return heading('Activity','Latest 100 recorded workspace mutations.')+(state.audit.length?'<div class="table-wrap"><table><thead><tr><th>Action</th><th>Details</th><th>Time</th></tr></thead><tbody>'+state.audit.filter(a=>matches(a.action+' '+a.detail)).map(a=>'<tr><td>'+badge(a.action)+'</td><td>'+esc(a.detail)+'</td><td>'+date(a.time)+'</td></tr>').join('')+'</tbody></table></div>':'<div class="panel">'+empty('No activity yet','New files, projects and builds will appear here.')+'</div>')}
function folderOptions(sel=''){return '<option value="">Root</option>'+state.files.filter(f=>f.kind==='folder').map(f=>'<option value="'+f.id+'" '+(sel===f.id?'selected':'')+'>'+esc(filePath(f))+'</option>').join('')}
function envOptions(sel='development'){return envs.map(e=>'<option '+(e===sel?'selected':'')+'>'+e+'</option>').join('')}
function modal(t,html){$('modal-title').textContent=t;$('modal-content').innerHTML=html;if(!$('modal').open)$('modal').showModal();if(state)afterRender();}
function closeModal(){if($('modal').open)$('modal').close();$('modal-content').replaceChildren();}
function formModal(t,fields,submit,callback){modal(t,'<form id="modal-form">'+fields+'<p id="modal-error" class="error" role="alert"></p><div class="dialog-actions">'+btn('Cancel','close-modal')+'<button type="submit" class="primary">'+esc(submit)+'</button></div></form>');const f=$('modal-form');f.addEventListener('submit',async e=>{e.preventDefault();if(modalBusy)return;modalBusy=true;const b=f.querySelector('[type=submit]');b.disabled=true;try{await callback(new FormData(f));closeModal();await refresh();notify('Saved successfully')}catch(err){const el=$('modal-error');if(el)el.textContent=err.message;else notify(err.message,true)}finally{modalBusy=false;b.disabled=false}});f.querySelectorAll('button:not([type])').forEach(b=>b.type='button');}
function confirmModal(t,desc,callback){formModal(t,'<p>'+esc(desc)+'</p>','Confirm',callback)}
function getData(fd){return Object.fromEntries(fd.entries())}
function openFile(f){
 if(!f)return;
 if(f.kind==='folder'){view='files';parent=f.id;query='';$('search').value='';selected.clear();render();return}
 preview('files',f);
}
async function preview(table,f){
 const base='/api/'+table+'/'+f.id, u=base+'/download?inline=1', ext=f.name.split('.').pop().toLowerCase(), safeImage=/^(png|jpg|jpeg|gif|webp)$/.test(ext),video=/^(mp4|webm)$/.test(ext),audio=/^(mp3|ogg|wav)$/.test(ext);
 modal(f.name,'<div class="muted">'+bytes(f.size)+' · SHA-256</div><p class="hash">'+esc(f.sha256)+'</p><div id="preview-body"><p class="muted">Loading preview…</p></div><div class="dialog-actions">'+btn('Verify SHA-256',table==='files'?'verify':'verify-artifact',f.id)+(table==='files'?btn('Edit text','edit-text',f.id):'')+'<a class="button-link" href="'+base+'/download">Download file</a></div>');
 try{
 const b=$('preview-body');
 if(safeImage){b.innerHTML='<img class="preview-media" src="'+u+'" alt="'+esc(f.name)+'">';return;}
 if(video||audio){b.innerHTML='<'+(video?'video':'audio')+' class="preview-media" controls preload="metadata" src="'+u+'"></'+(video?'video':'audio')+'>';return;}
 if(ext==='zip'){let z=await api('/'+table+'/'+f.id+'/zip');if(!b.isConnected)return;b.innerHTML='<div class="table-wrap"><table><thead><tr><th>Entry</th><th>Size</th><th></th></tr></thead><tbody>'+z.entries.map(x=>'<tr><td>'+esc(x.name)+'</td><td>'+bytes(x.size)+'</td><td>'+(!x.directory&&x.size<=16*1024**2?'<a href="'+base+'/entry?index='+x.index+'">Extract</a>':'')+'</td></tr>').join('')+'</tbody></table></div>';return;}
 let j=await api('/'+table+'/'+f.id+'/preview');if(b.isConnected)b.innerHTML='<pre class="preview-text">'+esc(j.content)+'</pre>';
 }catch(e){const b=$('preview-body');if(b)b.textContent=e.message+' — download the original file.'}
}
async function patchFile(id,d){await api('/files/'+id,'PATCH',d)}
function createProject(){formModal('Create project','<label>Project name<input name="name" required maxlength="100"></label><label>Description<textarea name="description" rows="3" maxlength="1000"></textarea></label><label>GitHub repository (optional)<input name="repo" placeholder="owner/repository"></label><label>Default environment<select name="environment">'+envOptions()+'</select></label>','Create project',async fd=>{await api('/projects','POST',getData(fd));view='projects'})}
function createBuild(pid){
 if(!state.projects.length){createProject();return}
 const fs=state.files.filter(f=>f.kind==='file');if(!fs.length){notify('Upload files before creating a build.',true);return}
 formModal('Create build','<label>Project<select name="project" required>'+state.projects.map(p=>'<option value="'+p.id+'" '+(pid===p.id?'selected':'')+'>'+esc(p.name)+'</option>').join('')+'</select></label><div class="field-row"><label>Version<input name="version" required placeholder="v1.0.0"></label><label>Environment<select name="environment">'+envOptions(project(pid)?.environment||state.projects[0].environment)+'</select></label></div><div class="field-row"><label>Branch<input name="branch" placeholder="main"></label><label>Commit SHA<input name="commit_sha" placeholder="Optional"></label></div><label>Release notes<textarea name="notes" rows="3"></textarea></label><label>Choose immutable artifacts</label><div class="check-list">'+fs.map(f=>'<label><input type="checkbox" name="files" value="'+f.id+'">'+esc(filePath(f))+' · '+bytes(f.size)+'</label>').join('')+'</div>','Create build',async fd=>{const d=getData(fd);d.files=fd.getAll('files');let b=await api('/builds','POST',d);view='build';activeBuild=b.id});
}
function chooser(resume=''){if(uploading){notify('An upload is already running.',true);return}resumeId=resume;const inp=$('file-picker');inp.multiple=!resume;inp.value='';inp.click()}
let uploadAbort=null,activeUploadId='';
async function uploadFiles(files,resume){
 if(!files.length||uploading)return;if(!crypto.subtle){notify('Secure context required: open GitDrive over HTTPS or localhost.',true);return}
 const destination=view==='files'?parent:'';uploading=true;uploadAbort=new AbortController();const signal=uploadAbort.signal;
 try{
  for(const f of files){
   if(signal.aborted)throw Error('Transfer paused');
   let u=resume?state.uploads.find(x=>x.id===resume):null;
   if(u&&(f.name!==u.name||f.size!==u.size))throw Error('Select the original file with matching name and size.');
   if(!u)u=await api('/uploads','POST',{name:f.name,size:f.size,parent:destination});
   if(!state.uploads.some(x=>x.id===u.id))state.uploads.unshift(u);
   activeUploadId=u.id;view='uploads';render();const completed=new Map(u.parts.map(x=>[x.idx,x]));let done=0,next=0;const count=Math.ceil(f.size/u.chunk_size);
   async function worker(){
    while(!signal.aborted){
     const i=next++;if(i>=count)return;
     const buffer=await f.slice(i*u.chunk_size,Math.min(f.size,(i+1)*u.chunk_size)).arrayBuffer();
     const h=await crypto.subtle.digest('SHA-256',buffer),digest=Array.from(new Uint8Array(h),n=>n.toString(16).padStart(2,'0')).join('');
     if(completed.has(i)){if(completed.get(i).sha256!==digest)throw Error('Resume failed: selected file differs from stored chunks.')}
     else{
      let last;
      for(let attempt=0;attempt<3;attempt++){
       if(signal.aborted)throw Error('Transfer paused');
       try{
        const r=await fetch('/api/uploads/'+u.id+'/parts/'+i,{method:'PUT',credentials:'same-origin',signal,headers:{'X-CSRF-Token':csrf,'X-Chunk-SHA256':digest,'Content-Type':'application/octet-stream'},body:buffer});
        if(r.ok){last=null;break}const j=await r.json().catch(()=>({}));last=Error(j.error||'Chunk upload failed');
        if(r.status<500)throw Object.assign(last,{permanent:true});
       }catch(e){last=e;if(e.permanent||signal.aborted)throw e;}
       if(attempt<2)await new Promise(r=>setTimeout(r,300*(attempt+1)));
      }if(last)throw last;
     }
     done+=buffer.byteLength;transferProgress.set(u.id,done);if(view==='uploads')render();
    }
   }
   const workers=Array.from({length:Math.min(3,count)},()=>worker().catch(e=>{uploadAbort.abort();throw e}));
   const results=await Promise.allSettled(workers);const failure=results.find(r=>r.status==='rejected');if(failure)throw failure.reason;
   if(signal.aborted)throw Error('Transfer paused');
   const result=await api('/uploads/'+u.id+'/complete','POST',{});transferProgress.delete(u.id);notify('Uploaded '+f.name+' · SHA-256 '+result.sha256.slice(0,12));await refresh();resume='';
  }
 }catch(e){notify(signal.aborted&&e.name==='AbortError'?'Transfer paused; resume with the original file.':e.message,true);try{await refresh()}catch{}}
 finally{uploading=false;uploadAbort=null;activeUploadId='';transferProgress.clear();render()}
}
async function exportZip(ids){
 const r=await api('/files/zip','POST',{ids},true);const blob=await r.blob(), url=URL.createObjectURL(blob),a=document.createElement('a');a.href=url;a.download='drive-export.zip';document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),4000);
}
function download(url){const a=document.createElement('a');a.href=url;document.body.append(a);a.click();a.remove();}
async function verify(table,i){const r=await api('/'+table+'/'+i+'/verify');notify(r.verified?'SHA-256 verified · '+r.actual.slice(0,16):'INTEGRITY CHECK FAILED',!r.verified)}
async function action(a,i){
 if(a.startsWith('v7-'))return v7Action(a,i);
 if(a.startsWith('v6-'))return v6Action(a,i);
 if(a.startsWith('u-'))return ultimateAction(a,i);
 const f=file(i),b=build(i);
 switch(a){
 case'go':switchView(i);break;
 case'refresh':await refresh();notify('Workspace refreshed');break;
 case'mobile':$('sidebar').classList.toggle('open');break;
 case'close-modal':closeModal();break;
 case'logout':await api('/logout','POST',{});showLogin();break;
 case'folder':parent=i==='root'?'':i;view='files';query='';$('search').value='';selected.clear();render();break;
 case'open-file':openFile(f);break;
 case'layout':layout=layout==='list'?'grid':'list';render();break;
 case'upload':chooser();break;
 case'resume':chooser(i);break;
 case'cancel-upload':if(uploading)throw Error('Wait for the current upload to stop.');confirmModal('Cancel transfer','Delete these partial upload chunks?',async()=>api('/uploads/'+i,'DELETE',{}));break;
 case'new-folder':case'new-text':{let kind=a==='new-folder'?'folder':'file';formModal(kind==='folder'?'New folder':'New text file','<label>Name<input name="name" required maxlength="180"></label>'+(kind==='file'?'<label>Content<textarea name="content" rows="10"></textarea></label>':''),'Create',async fd=>{await api('/files','POST',{...getData(fd),kind,parent:view==='files'?parent:''});view='files'});break}
 case'star':await patchFile(i,{starred:!f.starred});await refresh();break;
 case'download':download('/api/files/'+i+'/download');break;
 case'folder-zip':await exportZip([i]);break;
 case'export':await exportZip([...selected]);break;
 case'file-menu':modal(f.name,'<div class="dialog-actions">'+btn('Rename','rename',i)+btn('Move','move',i)+(f.kind==='file'?btn('Verify SHA-256','verify',i)+btn('Developer editor','v6-open-editor',i)+btn('Edit text','edit-text',i):'')+btn('Move to recycle bin','u-trash',i)+btn('Tags','u-tags',i)+btn('Comments','u-comments',i)+(f.kind==='file'?btn('File history','u-history',i)+(state.ultimate.role==='admin'?btn('Share','u-share',i):''):'')+btn('Delete permanently','delete-file',i,'danger')+'</div>');break;
 case'rename':formModal('Rename file','<label>Name<input name="name" required value="'+esc(f.name)+'"></label>','Rename',async fd=>patchFile(i,getData(fd)));break;
 case'move':formModal('Move '+f.name,'<label>Destination<select name="parent">'+folderOptions(f.parent)+'</select></label>','Move',async fd=>patchFile(i,getData(fd)));break;
 case'move-selected':formModal('Move selected items','<p class="muted">All selected roots move atomically.</p><label>Destination<select name="parent">'+folderOptions(parent)+'</select></label>','Move',async fd=>{await api('/files/bulk','POST',{operation:'move',ids:[...selected],parent:fd.get('parent')});selected.clear()});break;
 case'delete-selected':confirmModal('Delete selected items','All selected items and their descendants will be permanently deleted. Build snapshots remain intact.',async()=>{await api('/files/bulk','POST',{operation:'delete',ids:[...selected]});selected.clear()});break;
 case'delete-file':confirmModal('Delete '+f.name,'This permanently deletes the selected item'+(f.kind==='folder'?' and its descendants':'')+'. Artifacts already captured in builds are retained.',async()=>{await api('/files/'+i,'DELETE',{});selected.delete(i)});break;
 case'edit-text':{const v=await api('/files/'+i+'/preview');formModal('Edit '+f.name,'<label>Content<textarea name="content" rows="15">'+esc(v.content)+'</textarea></label>','Save',async fd=>patchFile(i,{content:fd.get('content'),expected_sha256:f.sha256}));break}
 case'verify':await verify('files',i);break;
 case'new-project':createProject();break;
 case'delete-project':confirmModal('Delete project','The project must have no builds.',async()=>api('/projects/'+i,'DELETE',{}));break;
 case'project-builds':view='builds';projectFilter=i;query='';$('search').value='';render();break;
 case'new-build':createBuild(i);break;
 case'open-build':activeBuild=i;view='build';render();break;
 case'build-zip':download('/api/builds/'+i+'/zip');break;
 case'manifest':download('/api/builds/'+i+'/manifest');break;
 case'pin':await api('/builds/'+i,'PATCH',{pinned:!b.pinned});await refresh();break;
 case'promote':confirmModal('Promote to production','This atomically demotes the previous production build for this project.',async()=>api('/builds/'+i,'PATCH',{status:'production'}));break;
 case'archive-build':confirmModal(b.status==='archived'?'Restore build':'Archive build','Change the release status?',async()=>api('/builds/'+i,'PATCH',{status:b.status==='archived'?'stable':'archived'}));break;
 case'notes':formModal('Release notes','<label>Notes<textarea rows="8" name="notes">'+esc(b.notes)+'</textarea></label>','Save',async fd=>api('/builds/'+i,'PATCH',getData(fd)));break;
 case'delete-build':confirmModal('Delete build','Pinned or production builds must be unpinned and demoted first.',async()=>{await api('/builds/'+i,'DELETE',{});view='builds'});break;
 case'artifact-download':download('/api/artifacts/'+i+'/download');break;
 case'verify-artifact':await verify('artifacts',i);break;
 case'preview-artifact':{let a=state.builds.flatMap(b=>b.artifacts).find(a=>a.id===i);await preview('artifacts',a);break}
 }
}
$('login-form').addEventListener('submit',async e=>{e.preventDefault();const f=e.currentTarget,b=f.querySelector('button');b.disabled=true;$('login-error').textContent='';try{authEpoch++;clearUltimateCache();csrf=(await api('/login','POST',{username:new FormData(f).get('username'),password:new FormData(f).get('password')})).csrf;await refresh();f.reset()}catch(err){$('login-error').textContent=err.message}finally{b.disabled=false}});
$('search').addEventListener('input',e=>{query=e.target.value;selected.clear();if(['dashboard','uploads','github','build'].includes(view)||isUltimateView(view))view='files';render()});
$('modal-close').addEventListener('click',closeModal);
$('modal').addEventListener('close',()=>{if(!$('modal').open)$('modal-content').replaceChildren()});
$('modal').addEventListener('cancel',e=>{if(modalBusy)e.preventDefault()});
$('file-picker').addEventListener('change',e=>{uploadFiles([...e.target.files],resumeId);resumeId=''});
document.addEventListener('click',async e=>{const b=e.target.closest('[data-action],[data-view]');if(!b)return;if(b.dataset.view){switchView(b.dataset.view);return}e.preventDefault();try{await action(b.dataset.action,b.dataset.id||'')}catch(err){notify(err.message,true)}});
document.addEventListener('change',e=>{let t=e.target;if(t.dataset.select){t.checked?selected.add(t.dataset.select):selected.delete(t.dataset.select);render()}else if(t.id==='sort'){sort=t.value;render()}else if(t.id==='project-filter'){projectFilter=t.value;render()}});
document.addEventListener('submit',async e=>{const f=e.target;if(!['github-lookup','github-import'].includes(f.id))return;e.preventDefault();const d=getData(new FormData(f)),b=f.querySelector('button');b.disabled=true;try{if(f.id==='github-lookup'){githubResult=await api('/github/repository?repo='+encodeURIComponent(d.repo));render();notify('Repository verified')}else{await api('/github/import','POST',d);view='files';parent=d.parent;await refresh();notify('File imported and verified')}}catch(err){notify(err.message,true)}finally{b.disabled=false}});
// ultimate.js initializes after the extension views load.
