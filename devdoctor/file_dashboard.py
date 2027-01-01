"""Private file inspector dashboard. No browser-provided paths or arbitrary commands."""
from __future__ import annotations
import base64
import hashlib
import threading
import webbrowser
from pathlib import Path
from . import __version__
from .dashboard import CSS,make_server
from .files import root_directory,scan_files,copy_review,validate_destination
from .history import DEFAULT_LOG_DIR,save_log,utc_now

FILE_LOG_DIR=DEFAULT_LOG_DIR/"file-inspector"
SCRIPT=r"""
'use strict';
const $=id=>document.getElementById(id), token=location.pathname.split('/')[2];
let data={state:'idle',stage:'Ready',metrics:{},report:null,log_status:'pending',copy_result:null},busy=false,ended=false;
function el(tag,text,css){const e=document.createElement(tag);if(text!==undefined)e.textContent=text;if(css)e.className=css;return e;}
function request(name,method='GET'){return fetch(location.pathname+name,{method,cache:'no-store',credentials:'omit',headers:{'X-DevDoctor-Session':token}});}
function bytes(n){n=n||0;return n<1024?n+' B':n<1048576?(n/1024).toFixed(1)+' KiB':n<1073741824?(n/1048576).toFixed(1)+' MiB':(n/1073741824).toFixed(2)+' GiB';}
function draw(){
 const {state,stage,metrics,report,log_status,log_file,copy_result,copy_log,copy_enabled}=data, active=['running','copying'].includes(state);
 $('phase').textContent=stage;$('state').textContent=state.toUpperCase();$('indicator').classList.toggle('running',active);$('progress').classList.toggle('running',active);
 $('start').disabled=active||ended;$('stop').disabled=active||ended;$('start').textContent=report?'Scan again':'Start file inspection';
 $('copy').disabled=active||ended||!copy_enabled||!report||report.status!=='complete'||!report.metrics.extra_copies||!!copy_result;
 $('export').disabled=!report||active;
 $('files').textContent=metrics.files||0;$('folders').textContent=metrics.folders||0;$('groups').textContent=metrics.duplicate_groups||0;$('space').textContent=bytes(metrics.duplicate_logical_bytes);
 $('details').textContent=(metrics.hashed_files||0)+' files hashed · '+bytes(metrics.logical_bytes)+' logical bytes inspected · '+(metrics.links_skipped||0)+' links skipped · '+(metrics.hard_links_skipped||0)+' hard links skipped';
 $('log').textContent=log_status==='saved'?'Private report saved: '+log_file:log_status==='failed'?'Report log could not be saved. Export it manually.':'No saved report yet.';
 $('copy-result').textContent=copy_result?'Review batch '+copy_result.batch_name+': '+copy_result.copied+' of '+copy_result.total_requested+' copies verified. '+(copy_log?'Copy log: '+copy_log:'Copy log not saved.'):'Originals remain untouched. Copy is optional and disabled until a complete scan.';
 $('notice').textContent=report?(report.status==='partial'?'Partial scan: '+report.limits.join(' ')+' '+report.metrics.unreadable_or_changed+' inaccessible or changed items. Copy is disabled.':'Completed selected-folder scan; estimates are logical sizes, not actual disk allocation.'):'No file contents are sent to a server or stored in reports.';
 $('rows').replaceChildren();
 if(!report){$('rows').append(el('div','Scan to identify exact-content duplicate groups.','empty'));return;}
 const q=$('search').value.trim().toLowerCase(),matches=report.groups.filter(g=>[g.keep,...g.duplicates].some(x=>x.toLowerCase().includes(q)));
 for(const g of matches.slice(0,200)){
  const card=el('article',undefined,'finding'),head=el('div',undefined,'finding-head');
  head.append(el('h3',g.duplicates.length+' extra copy/copies · '+bytes(g.size_bytes)),el('span','SHA-256 MATCH','pill compatible'));
  card.append(head,el('p','Suggested keep: '+g.keep));
  const ul=el('ul');for(const name of g.duplicates.slice(0,100))ul.append(el('li',name));card.append(ul);
  if(g.duplicates.length>100)card.append(el('p','Additional paths are in the full JSON report.'));
  $('rows').append(card);
 }
 if(matches.length===0)$('rows').append(el('div','No matching duplicate groups.','empty'));
 if(matches.length>200)$('rows').append(el('p','Showing 200 groups; export JSON for the full report.'));
}
async function refresh(){if(busy||ended)return;busy=true;try{const r=await request('state');if(!r.ok)throw Error();data=await r.json();draw();}catch(e){$('phase').textContent='Local connection unavailable.';}finally{busy=false;}}
async function action(name){try{const r=await request(name,'POST');if(!r.ok)throw Error();await refresh();}catch(e){$('phase').textContent='Action could not be started.';}}
$('start').addEventListener('click',()=>{$('start').disabled=true;action('scan')});
$('copy').addEventListener('click',()=>{if(confirm('Create verified copies of all extra duplicate files in a new review batch? Originals will remain unchanged and additional disk space will be used.')){$('copy').disabled=true;action('copy')}});
$('stop').addEventListener('click',async()=>{const r=await request('stop','POST');if(r.ok){ended=true;$('phase').textContent='Session ended. Close this tab.';$('stop').disabled=true;$('start').disabled=true;$('copy').disabled=true;}});
$('search').addEventListener('input',draw);
$('export').addEventListener('click',()=>{if(!data.report)return;const b=new Blob([JSON.stringify(data.report,null,2)],{type:'application/json'}),url=URL.createObjectURL(b),a=el('a');a.href=url;a.download='devdoctor-file-inspector.json';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);});
draw();refresh();setInterval(refresh,500);
"""
def render_file_dashboard(copy_enabled):
    digest=base64.b64encode(hashlib.sha256(SCRIPT.encode()).digest()).decode()
    mode="Review-copy destination configured" if copy_enabled else "Report-only mode"
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{digest}'; connect-src 'self'; base-uri 'none'; form-action 'none'"><title>DevDoctor File Inspector</title><style>{CSS}li{{overflow-wrap:anywhere}}</style></head><body><main>
<header><div class="identity"><div class="logo" aria-hidden="true"><svg xmlns="http://www.w3.org/2000/svg" width="44" height="44" viewBox="0 0 256 256" role="img" aria-label="DevDoctor diagnostic mark"><defs>
<linearGradient id="metal" x1="0" y1="1" x2="1" y2="0"><stop offset="0" stop-color="#955244"/><stop offset=".56" stop-color="#D47D8D"/><stop offset="1" stop-color="#F89EAC"/></linearGradient>
<linearGradient id="pulse" x1="0" x2="1" y1="0" y2="1"><stop stop-color="#F7DECF"/><stop offset=".45" stop-color="#D6ABD4"/><stop offset="1" stop-color="#B575DE"/></linearGradient>
<linearGradient id="surface" x1="0" y1="0" x2="1" y2="1"><stop stop-color="#1A0716"/><stop offset="1" stop-color="#20182E"/></linearGradient>
</defs><g fill="none"><path fill="url(#metal)" d="M45 42H133L211 103V153L133 214H45V170H82V178H121L175 136V120L121 78H82V104H45Z"/>
<path d="M43 135H80L96 111L115 158L132 135H153" stroke="url(#pulse)" stroke-width="12" stroke-linejoin="miter" stroke-linecap="square"/>
</g></svg></div><div><div class="brand">KRYPTRIXLABS / DEVDOCTOR</div><h1>File Inspector</h1></div></div><div class="tag">PRIVATE LOCAL WORKSPACE · v{__version__}</div></header>
<section class="hero"><div><div class="brand">CONTENT INTELLIGENCE</div><h2>Find duplicate files.</h2><p>{mode} · actual SHA-256 contents, not names</p></div><div class="actions"><button id="start" class="primary">Start file inspection</button><button id="copy" disabled>Copy extra duplicates</button><button id="stop">End session</button></div></section>
<section class="live" aria-live="polite"><div id="indicator" class="indicator"></div><div class="stage"><div id="state" class="brand">READY</div><div id="phase" class="phase">Ready</div><div id="progress" class="progress"></div></div></section>
<div class="grid"><div class="metric"><strong id="files">0</strong><span>Files inspected</span></div><div class="metric"><strong id="folders">0</strong><span>Folders inspected</span></div><div class="metric issue"><strong id="groups">0</strong><span>Duplicate groups</span></div><div class="metric unknown"><strong id="space">0 B</strong><span>Extra logical bytes</span></div></div>
<div class="review"><p id="details"></p><p id="notice"></p><p id="log"></p><p id="copy-result"></p></div><div class="toolbar"><h2>Exact duplicate groups</h2><div class="controls"><input id="search" placeholder="Search relative paths" aria-label="Search paths"><button id="export">Export JSON</button></div></div><section id="rows"></section><footer>Private relative filenames and content fingerprints appear in local reports. No upload, deletion, moving originals, or automatic cleanup. Keep the local session link private.</footer></main><script type="text/javascript">{SCRIPT}</script></body></html>""".encode()

class FileSession:
    def __init__(self,root,log_dir,copy_to=None):
        self.root=root_directory(root);self.log_dir=Path(log_dir).absolute();self.copy_to=validate_destination(self.root,copy_to) if copy_to else None
        self.lock=threading.Lock();self.state="idle";self.stage="Ready to inspect selected folder";self.metrics={};self.report=None;self.internal={}
        self.log_file=None;self.log_status="pending";self.copy_result=None;self.copy_log=None
    def snapshot(self):
        with self.lock:return dict(state=self.state,stage=self.stage,metrics=dict(self.metrics),report=self.report,
            log_status=self.log_status,log_file=self.log_file,copy_enabled=self.copy_to is not None,copy_result=self.copy_result,copy_log=self.copy_log)
    def progress(self,stage,metrics):
        with self.lock:self.stage=stage;self.metrics=metrics
    def start(self):
        with self.lock:
            if self.state in ("running","copying"):return False
            self.state="running";self.stage="Starting inspection";self.metrics={};self.report=None;self.internal={};self.log_status="pending";self.log_file=None;self.copy_result=None;self.copy_log=None
        threading.Thread(target=self._scan,daemon=True).start();return True
    def _scan(self):
        started=utc_now()
        try:
            report,internal=scan_files(self.root,exclude=(self.log_dir,),progress=self.progress)
            self.progress("Saving private report",report["metrics"])
            try:filename=save_log(self.log_dir,report,[{"at_utc":utc_now(),"stage":"File inspection complete"}],[],started_at=started);status="saved"
            except OSError:filename=None;status="failed"
            with self.lock:self.report=report;self.internal=internal;self.log_status=status;self.log_file=filename;self.state="complete";self.stage="File inspection complete"
        except (OSError,ValueError):
            with self.lock:self.state="error";self.stage="Cannot inspect selected folder."
    def start_copy(self):
        with self.lock:
            if self.state!="complete" or not self.copy_to or not self.report or self.report["status"]!="complete" or not self.internal or self.copy_result:return False
            self.state="copying";self.stage="Creating verified review copies"
        threading.Thread(target=self._copy,daemon=True).start();return True
    def _copy(self):
        started=utc_now()
        def progress(done,total):
            with self.lock:self.stage=f"Verified copy process: {done} of {total} attempted"
        try:
            result=copy_review(self.root,self.copy_to,self.report,self.internal,progress)
            try:log=save_log(self.log_dir,result,[{"at_utc":utc_now(),"stage":"Review copy operation complete"}],[],started_at=started)
            except OSError:log=None
            with self.lock:self.copy_result=result;self.copy_log=log;self.state="complete";self.stage="Review copy operation complete"
        except (OSError,ValueError):
            with self.lock:self.state="complete";self.stage="Review batch could not be created; originals unchanged."

def launch_file_dashboard(root,log_dir=FILE_LOG_DIR,copy_to=None):
    session=FileSession(root,log_dir,copy_to)
    server,url=make_server(session,page=render_file_dashboard(copy_to is not None))
    print("DevDoctor File Inspector:",url,flush=True)
    print("Private reports:",Path(log_dir).resolve(),flush=True)
    if session.copy_to:print("Review-copy destination:",session.copy_to,flush=True)
    try:
        webbrowser.open(url,new=1)
        server.serve_forever(poll_interval=.15)
    except KeyboardInterrupt:pass
    finally:server.server_close()
    return 0
