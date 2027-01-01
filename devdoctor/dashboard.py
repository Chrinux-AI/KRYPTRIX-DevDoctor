"""A loopback-only, single-user, live diagnostic dashboard."""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from . import __version__
from .core import scan
from .project import add_project
from .history import DEFAULT_LOG_DIR, save_log, utc_now

# Static script: every dynamic string is assigned through textContent, never HTML.
SCRIPT = r"""
'use strict';
const $=id=>document.getElementById(id);
const start=$('start'), stop=$('stop'), filter=$('filter'), query=$('search');
let current={state:'idle',stage:'Ready to scan',findings:[],verified:[],events:[],log_status:'pending',log_file:null}, pollBusy=false, ended=false;
const token=location.pathname.split('/')[2];
const endpoint=(name)=>location.pathname+name;
const get=(name,method='GET')=>fetch(endpoint(name),{method,cache:'no-store',credentials:'omit',headers:{'X-DevDoctor-Session':token}});
function el(tag,text,cls){const n=document.createElement(tag);if(text!==undefined)n.textContent=text;if(cls)n.className=cls;return n;}
const blocking=new Set(['missing','incompatible','warning']);
function draw(){
  const {state,stage,findings,verified,events,log_status,log_file}=current;
  $('phase').textContent=stage;
  $('state').textContent=state==='running'?'LIVE SCAN':state==='complete'?'SCAN COMPLETE':state==='error'?'SCAN FAILED':'READY';
  $('indicator').classList.toggle('running',state==='running');
  $('progress').classList.toggle('running',state==='running');
  start.disabled=state==='running'||ended;$('export').disabled=state!=='complete';start.textContent=state==='complete'?'Verify fixes / re-scan':'Start diagnostic';
  const counts={present:0,issues:0,unknown:0};
  for(const f of findings){if(blocking.has(f.status))counts.issues++;else if(['present','compatible','listening'].includes(f.status))counts.present++;else counts.unknown++;}
  $('total').textContent=findings.length;$('passed').textContent=counts.present;$('issues').textContent=counts.issues;$('unknown').textContent=counts.unknown;
  $('verified').textContent=verified.length?verified.length+' previous issue(s) now report a positive result: '+verified.join(', ')+'. Review the evidence below.':'No previous resolved issues verified in this session.';
  $('log-status').textContent=log_status==='saved'?'Saved: '+log_file:log_status==='failed'?'Log could not be saved. Check the selected log folder and permissions.':state==='running'?'Log will be saved after the scan completes.':'No completed scan log yet.';
  $('timeline').replaceChildren();
  for(const event of events){$('timeline').append(el('li',event));}
  $('rows').replaceChildren();
  for(const f of findings){
    if(filter.value==='issues'&&!blocking.has(f.status))continue;
    if(filter.value==='unknown'&&!['unknown','not_listening'].includes(f.status))continue;
    if(filter.value==='positive'&&!['present','compatible','listening'].includes(f.status))continue;
    if(![f.name,f.detail,f.next_step,f.kind].join(' ').toLowerCase().includes(query.value.trim().toLowerCase()))continue;
    const row=el('article',undefined,'finding');
    const heading=el('div',undefined,'finding-head');heading.append(el('h3',f.name),el('span',f.status.replaceAll('_',' '),'pill '+f.status));row.append(heading,el('p',f.detail));
    if(f.next_step){const advice=el('div',undefined,'advice');advice.append(el('b','NEXT STEP'),el('p',f.next_step));row.append(advice);}
    $('rows').append(row);
  }
  if(!$('rows').children.length)$('rows').append(el('div',state==='idle'?'Start a scan to populate actual results.':state==='running'?'Waiting for the next actual finding…':'No findings match this filter.','empty'));
}
async function refresh(){
 if(pollBusy||ended)return;pollBusy=true;
 try {const r=await get('state');if(!r.ok)throw Error();current=await r.json();draw();}
 catch(e){$('phase').textContent='Local dashboard connection unavailable.';}
 finally{pollBusy=false;}
}
start.addEventListener('click',async()=>{start.disabled=true;try{const r=await get('scan','POST');if(!r.ok)throw Error();await refresh();}catch(e){$('phase').textContent='Could not start a scan.';start.disabled=false;}});
stop.addEventListener('click',async()=>{if(!confirm('End this local diagnostic session?'))return;ended=true;start.disabled=true;stop.disabled=true;try{await get('stop','POST');}catch(e){}$('phase').textContent='Session ended. You can close this tab.';$('indicator').classList.remove('running');$('progress').classList.remove('running');});
filter.addEventListener('change',draw);query.addEventListener('input',draw);
$('export').addEventListener('click',()=>{if(current.state!=='complete'){return;}const blob=new Blob([JSON.stringify(current.report,null,2)],{type:'application/json'});const url=URL.createObjectURL(blob);const a=el('a');a.href=url;a.download='devdoctor-report.json';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);});
draw();refresh();setInterval(refresh,250);
"""
CSS = """
:root{color-scheme:dark;--bg:#100d17;--panel:#211924;--line:#3c2a3c;--pink:#f89eac;--copper:#b9826c;--violet:#b391ce;--ink:#f8e9e7;--muted:#c5b2c2}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(ellipse at 80% -20%,#402137 0%,transparent 56%),var(--bg);color:var(--ink);font:15px/1.5 system-ui,sans-serif;min-height:100vh}main{max-width:1190px;margin:auto;padding:36px 24px 64px}header{display:flex;align-items:center;gap:15px;justify-content:space-between;border-bottom:1px solid var(--line);padding-bottom:22px}h1{font-size:clamp(27px,4vw,45px);letter-spacing:-1.7px;margin:0;line-height:1.1}.brand{color:var(--pink);font-size:10px;font-weight:700;letter-spacing:2.1px}.identity{display:flex;align-items:center;gap:15px}.logo{width:56px;height:56px;display:grid;place-items:center;font-weight:800;font-size:25px;border:1px solid #b782a1;background:linear-gradient(145deg,#59332f,#362349);border-radius:14px}.tag{padding:8px 12px;border:1px solid var(--line);font-size:11px;letter-spacing:1px;border-radius:20px;color:#dbc0da}.hero{display:flex;justify-content:space-between;align-items:center;gap:20px;padding:30px 0}.hero h2{font-size:clamp(23px,4vw,34px);margin:4px 0;color:var(--ink);letter-spacing:-.7px}.hero p,footer{color:var(--muted)}.actions{display:flex;gap:9px;flex-wrap:wrap}button,select,input{font:inherit;color:var(--ink);border:1px solid var(--line);background:#241b2a;border-radius:9px;padding:10px 15px}button{cursor:pointer;font-weight:650}button:disabled{cursor:not-allowed;opacity:.5}.primary{background:linear-gradient(110deg,#e0a28b,#f6abbb);color:#251323;border:0}button:focus-visible,input:focus-visible,select:focus-visible{outline:2px solid var(--pink)}.live{padding:20px;border:1px solid var(--line);border-radius:16px;background:linear-gradient(120deg,#211724,#221e31);display:flex;align-items:center;gap:18px}.indicator{width:45px;height:45px;flex:0 0 45px;border-radius:50%;display:grid;place-items:center;border:2px solid var(--copper)}.indicator::after{content:'';width:11px;height:11px;border-radius:50%;background:var(--pink)}.indicator.running{border-color:var(--line);border-top-color:var(--pink);animation:spin 1s linear infinite}.stage{flex:1}.phase{font-size:18px;margin-top:3px}.progress{height:3px;overflow:hidden;background:var(--line);margin-top:8px;border-radius:4px}.progress.running::after{content:'';display:block;width:32%;height:100%;background:linear-gradient(90deg,var(--violet),var(--pink));animation:scan 1.8s ease infinite}.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:20px 0}.metric{padding:18px;border:1px solid var(--line);border-radius:13px;background:var(--panel)}.metric strong{display:block;font-size:36px;letter-spacing:-1px}.metric span{font-size:12px;color:var(--muted)}.metric.issue strong{color:var(--pink)}.metric.good strong{color:#a6d7c2}.metric.unknown strong{color:#d4b3ec}.review{border-left:2px solid var(--copper);padding:12px 17px;background:#241b25;color:var(--muted);margin:22px 0}.toolbar{display:flex;align-items:center;gap:10px;justify-content:space-between;margin:20px 0 13px}.toolbar h2{margin:0;font-size:21px}.controls{display:flex;flex-wrap:wrap;gap:8px}.finding{padding:18px 20px;background:#1e1724;border:1px solid var(--line);border-radius:12px;margin:9px 0}.finding-head{display:flex;align-items:center;justify-content:space-between;gap:10px}.finding h3{font-size:16px;margin:0}.finding p{margin:7px 0;color:var(--muted);overflow-wrap:anywhere}.pill{border-radius:16px;padding:4px 11px;font-size:11px;font-weight:700;letter-spacing:.5px;background:#3c3049;color:#d8c4ef;white-space:nowrap}.pill.present,.pill.compatible,.pill.listening{background:#203b36;color:#b0e5cf}.pill.missing,.pill.incompatible,.pill.warning{background:#4d2938;color:#ffb8c5}.advice{margin-top:12px;border-top:1px solid var(--line);padding-top:10px}.advice b{font-size:10px;letter-spacing:1px;color:var(--copper)}.advice p{margin:3px 0}.empty{padding:30px;text-align:center;border:1px dashed var(--line);border-radius:12px;color:var(--muted)}footer{font-size:12px;border-top:1px solid var(--line);margin-top:30px;padding-top:15px}@keyframes spin{to{transform:rotate(360deg)}}@keyframes scan{from{transform:translateX(-100%)}to{transform:translateX(410%)}}@media(prefers-reduced-motion:reduce){*{animation:none!important}}@media(max-width:700px){header,.hero,.toolbar{align-items:flex-start;flex-direction:column}.grid{grid-template-columns:1fr 1fr}main{padding:22px 14px}.tag{display:none}.logo{width:44px;height:44px}.controls input{max-width:180px}}
"""
def render_dashboard(version_probes:bool, ports:bool, project:bool) -> bytes:
    digest=base64.b64encode(hashlib.sha256(SCRIPT.encode()).digest()).decode()
    options = ("Trusted version probes: "+("enabled" if version_probes else "off")+
               " · Local ports: "+("enabled" if ports else "off")+
               " · Project analysis: "+("enabled" if project else "off"))
    document = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer"><title>KRYPTRIX DevDoctor</title><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{digest}'; connect-src 'self'; base-uri 'none'; form-action 'none'"><style>{CSS}</style></head><body><main>
<header><div class="identity"><div class="logo" aria-hidden="true"><svg xmlns="http://www.w3.org/2000/svg" width="44" height="44" viewBox="0 0 256 256" role="img" aria-label="DevDoctor diagnostic mark"><defs>
<linearGradient id="metal" x1="0" y1="1" x2="1" y2="0"><stop offset="0" stop-color="#955244"/><stop offset=".56" stop-color="#D47D8D"/><stop offset="1" stop-color="#F89EAC"/></linearGradient>
<linearGradient id="pulse" x1="0" x2="1" y1="0" y2="1"><stop stop-color="#F7DECF"/><stop offset=".45" stop-color="#D6ABD4"/><stop offset="1" stop-color="#B575DE"/></linearGradient>
<linearGradient id="surface" x1="0" y1="0" x2="1" y2="1"><stop stop-color="#1A0716"/><stop offset="1" stop-color="#20182E"/></linearGradient>
</defs><g fill="none"><path fill="url(#metal)" d="M45 42H133L211 103V153L133 214H45V170H82V178H121L175 136V120L121 78H82V104H45Z"/>
<path d="M43 135H80L96 111L115 158L132 135H153" stroke="url(#pulse)" stroke-width="12" stroke-linejoin="miter" stroke-linecap="square"/>
</g></svg></div><div><div class="brand">KRYPTRIXLABS / ENGINEERING</div><h1>DevDoctor</h1></div></div><div class="tag">LOCAL WORKSPACE · v{__version__}</div></header>
<section class="hero"><div><div class="brand">DEVELOPER ENVIRONMENT INTELLIGENCE</div><h2>Diagnose. Review. Verify.</h2><p>{options}</p></div><div class="actions"><button id="start" class="primary">Start diagnostic</button><button id="stop">End session</button></div></section>
<section class="live" aria-live="polite"><div id="indicator" class="indicator" aria-hidden="true"></div><div class="stage"><div id="state" class="brand">READY</div><div id="phase" class="phase">Ready to scan</div><div id="progress" class="progress"></div></div></section>
<div class="grid"><div class="metric"><strong id="total">0</strong><span>Checks reported</span></div><div class="metric good"><strong id="passed">0</strong><span>Present / compatible</span></div><div class="metric issue"><strong id="issues">0</strong><span>Issues / warnings</span></div><div class="metric unknown"><strong id="unknown">0</strong><span>Unknown / not listening</span></div></div>
<details class="review"><summary>Actual scan activity</summary><ol id="timeline"></ol></details><div class="review"><strong>Diagnostic log</strong><p id="log-status" role="status">No completed scan log yet.</p>Each completed scan saves a new dated JSON log in the configured local folder.</div><div class="review"><strong>Fix verification</strong><p id="verified">No previous resolved issues verified in this session.</p>Apply the recommended steps yourself, then verify with a fresh scan. DevDoctor does not install or alter your system.</div>
<div class="toolbar"><h2>Diagnostic findings</h2><div class="controls"><input id="search" placeholder="Search checks" aria-label="Search checks"><select id="filter" aria-label="Filter findings"><option value="all">All findings</option><option value="issues">Issues only</option><option value="positive">Present / compatible</option><option value="unknown">Unknown</option></select><button id="export">Export JSON</button></div></div><section id="rows" aria-label="Diagnostic findings"></section>
<footer>Local-only session. No remote scans, telemetry, raw command output or silent repairs. Status describes observed checks, not a security certification. Close with End session or Ctrl+C in the launch terminal.</footer></main><script type="text/javascript">{SCRIPT}</script></body></html>"""
    return document.encode("utf-8")

class Session:
    def __init__(self, profiles, versions, ports, project, log_dir=None):
        self.profiles=profiles
        self.versions=versions
        self.ports=ports
        self.project=project
        self.log_dir=log_dir
        self.log_status='pending'
        self.log_file=None
        self.started_at=None
        self.timed_events=[]
        self.lock=threading.Lock()
        self.state="idle"
        self.stage="Ready to scan"
        self.findings=[]
        self.events=[]
        self.verified=[]
        self.report=None
        self.previous={}
    def snapshot(self):
        with self.lock:
            return dict(state=self.state,stage=self.stage,findings=list(self.findings),verified=list(self.verified),events=list(self.events),report=self.report,log_status=self.log_status,log_file=self.log_file)
    def progress(self,stage,row):
        with self.lock:
            if stage is not None:
                self.stage=stage
                self.events.append(stage)
                self.timed_events.append({'at_utc':utc_now(),'stage':stage})
            if row is not None:
                self.findings.append(row)
                self.timed_events.append({'at_utc':utc_now(),'check':row['name'],'status':row['status']})
    def start(self):
        with self.lock:
            if self.state=="running":return False
            self.previous={(f["kind"],f["name"]):f["status"] for f in self.findings} if self.state=="complete" else {}
            self.state="running";self.stage="Preparing diagnostic";self.findings=[];self.verified=[];self.report=None;self.events=[];self.timed_events=[];self.log_status='pending';self.log_file=None;self.started_at=utc_now()
        threading.Thread(target=self._work,daemon=True).start()
        return True
    def _work(self):
        try:
            report=scan(self.profiles,probe_versions=self.versions,check_ports=self.ports,progress=self.progress)
            if self.project is not None:add_project(report,self.project,self.progress)
            with self.lock:
                self.report=report
                self.verified=[f["name"] for f in report["findings"] if self.previous.get((f["kind"],f["name"])) in ("missing","warning","incompatible") and f["status"] in ("present","compatible","listening")]
                self.events.append("Diagnostic checks complete")
                self.timed_events.append({"at_utc":utc_now(),"stage":"Diagnostic checks complete"})
                if self.log_dir is not None:
                    self.stage="Saving diagnostic log"
                    self.events.append(self.stage)
            log_status,log_file="pending",None
            if self.log_dir is not None:
                try:
                    log_file=save_log(self.log_dir,report,self.timed_events,self.verified,started_at=self.started_at)
                    log_status="saved"
                except OSError:
                    log_status="failed"
            with self.lock:
                self.log_status,self.log_file=log_status,log_file
                self.state="complete";self.stage="Diagnostic complete";self.events.append(self.stage)
        except Exception:
            with self.lock:
                self.state="error";self.stage="Diagnostic could not complete. Review the project selection or environment."

class LocalServer(ThreadingHTTPServer):
    daemon_threads=True
    allow_reuse_address=False

def make_server(session:Session,page=None):
    token=secrets.token_urlsafe(32)
    if page is None:page=render_dashboard(session.versions,session.ports,session.project is not None)
    prefix=f"/session/{token}/"
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):
            pass
        def reply(self,code,body=b"",mime="text/plain; charset=utf-8"):
            self.send_response(code)
            self.send_header("Content-Type",mime)
            self.send_header("Cache-Control","no-store")
            self.send_header("Referrer-Policy","no-referrer")
            self.send_header("X-Content-Type-Options","nosniff")
            self.send_header("X-Frame-Options","DENY")
            self.send_header("Content-Length",str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def valid_host(self):
            return self.headers.get("Host")==f"127.0.0.1:{self.server.server_port}"
        def authorized(self):
            return self.valid_host() and secrets.compare_digest(self.headers.get("X-DevDoctor-Session",""),token)
        def do_GET(self):
            if not self.valid_host():return self.reply(403)
            if self.path==prefix:return self.reply(200,page,"text/html; charset=utf-8")
            if self.path==prefix+"state" and self.authorized():
                return self.reply(200,json.dumps(session.snapshot()).encode(),"application/json; charset=utf-8")
            self.reply(404)
        def do_POST(self):
            if not self.authorized():return self.reply(403)
            origin=self.headers.get("Origin")
            if origin!=f"http://127.0.0.1:{self.server.server_port}":return self.reply(403)
            if self.headers.get("Content-Length","0")!="0":return self.reply(400)
            if self.path==prefix+"scan":
                return self.reply(202 if session.start() else 409)
            if self.path==prefix+"copy" and hasattr(session,"start_copy"):
                return self.reply(202 if session.start_copy() else 409)
            if self.path==prefix+"stop":
                if hasattr(session,"start_copy") and session.snapshot()["state"] in ("running","copying"):
                    return self.reply(409)
                self.reply(200)
                threading.Thread(target=self.server.shutdown,daemon=True).start()
                return
            self.reply(404)
    server=LocalServer(("127.0.0.1",0),Handler)
    return server,f"http://127.0.0.1:{server.server_port}{prefix}"

def launch(profiles,versions=False,ports=False,project:Path|None=None,log_dir:Path=DEFAULT_LOG_DIR):
    with_server,url=make_server(Session(profiles,versions,ports,project,log_dir))
    print("DevDoctor local dashboard:",url,flush=True)
    print("Select Start diagnostic in your browser. End session or press Ctrl+C to stop.",flush=True)
    print("Completed-scan logs:",log_dir.resolve(),flush=True)
    try:
        webbrowser.open(url,new=1)
        with_server.serve_forever(poll_interval=.15)
    except KeyboardInterrupt:
        pass
    finally:
        with_server.server_close()
    return 0
