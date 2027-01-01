import contextlib
import io
import json
import sys
import tempfile
import threading
import time
from pathlib import Path
from urllib.request import Request, ProxyHandler, build_opener
from urllib.error import HTTPError
from urllib.parse import urlsplit
import unittest
from unittest.mock import patch

from devdoctor.core import scan, inspect_tool, Tool
from devdoctor.project import compatibility, inspect_project, project_profiles, add_project
from devdoctor.dashboard import Session, make_server, render_dashboard
from devdoctor.cli import main

class ProjectTests(unittest.TestCase):
    def report(self,php="8.3.4",node="18.20.1"):
        return {"findings":[{"name":"PHP","kind":"tool","status":"present","detail":f"Version {php}."},
                            {"name":"Node.js","kind":"tool","status":"present","detail":f"Version {node}."}]}
    def test_numeric_constraints(self):
        cases=[("8.4.1",">=8.4.1 <9","composer",True),("8.3.4",">=8.4.1 <9","composer",False),
               ("8.4.1","^8.3","composer",True),("9.0.0","^8.3","composer",False),
               ("18.20.1",">=18 <20","npm",True),("20.1.0",">=18 <20","npm",False),
               ("24.0.1","^20.1.0 || ^24.0.0","npm",True),
               ("0.2.9","^0.2.3","npm",True),("0.3.0","^0.2.3","npm",False),
               ("3.12.0",">=3.10, <3.13","python",True),("3.12.0","~=3.11.0","python",False),
               ("3.12.0","~=3.11","python",True),("3.12.0","!=3.12, >=3.10","python",False)]
        for actual,req,scheme,expected in cases:
            with self.subTest(req=req,actual=actual):self.assertIs(compatibility(actual,req,scheme),expected)
    def test_unknown_is_not_pass(self):
        for req in ("*","18.x",">=18.0.0-beta","~>18","<script>","1.2.3 - 2.3.4","^0.2"):
            self.assertIsNone(compatibility("18.1.0",req,"npm"))
    def test_profiles_and_composer_lock(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            (root/"composer.json").write_text(json.dumps({"require":{"php":"^8.3","ext-mbstring":"*"},"config":{"platform":{"php":"8.4.1"}}}),encoding="utf-8")
            (root/"composer.lock").write_text(json.dumps({"packages":[{"require":{"php":">=8.4.1 <9"}}],"packages-dev":[{"require":{"php":"^8.3"}}]}),encoding="utf-8")
            (root/"package.json").write_text(json.dumps({"engines":{"node":">=20.0.0"},"packageManager":"pnpm@9.1.0"}),encoding="utf-8")
            (root/"package-lock.json").write_text("{}",encoding="utf-8")
            self.assertEqual(project_profiles(root),["web","php"])
            rows={r.name:r for r in inspect_project(root,self.report())}
            self.assertEqual(rows["PHP project constraint"].status,"compatible")
            self.assertEqual(rows["Composer locked PHP requirements"].status,"incompatible")
            self.assertEqual(rows["Node.js engine"].status,"incompatible")
            self.assertEqual(rows["package.json lockfile"].status,"warning")
            self.assertEqual(rows["Composer platform override"].status,"warning")
            self.assertEqual(rows["PHP extensions"].status,"unknown")
    def test_unsupported_and_redaction(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            (root/"package.json").write_text(json.dumps({"engines":{"node":"PRIVATE_SECRET"},"scripts":{"postinstall":"do-not-run"}}),encoding="utf-8")
            rows=inspect_project(root,self.report())
            self.assertNotIn("PRIVATE_SECRET",repr(rows))
            self.assertNotIn("do-not-run",repr(rows))
            self.assertTrue(any(r.status=="unknown" for r in rows))
    def test_malformed_duplicate_and_oversize(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp); p=root/"package.json"
            for data in ('{"engines":{},"engines":{}}',"{","x"*1048577):
                p.write_text(data,encoding="utf-8")
                self.assertEqual(inspect_project(root,self.report())[0].status,"warning")
    def test_python_requirement(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            (root/"pyproject.toml").write_text('[project]\nrequires-python = ">=99.0"\n',encoding="utf-8")
            rows=inspect_project(root,self.report())
            if sys.version_info >= (3,11):
                self.assertEqual(rows[1].status,"incompatible")
            else:
                self.assertEqual(rows[0].status,"unknown")
    def test_manifest_does_not_execute_scripts(self):
        with tempfile.TemporaryDirectory() as temp, patch("devdoctor.core.subprocess.run") as run:
            root=Path(temp)
            (root/"package.json").write_text('{"scripts":{"postinstall":"do not run"},"engines":{"node":">=20"}}',encoding="utf-8")
            report=scan(["base","web"])
            add_project(report,root)
            run.assert_not_called()
            self.assertTrue(report["project_analyzed"])
    def test_progress_real_findings(self):
        events=[]
        report=scan(["base"],progress=lambda stage,row:events.append((stage,row)))
        self.assertEqual([row for stage,row in events if row],report["findings"])
        self.assertEqual([stage for stage,row in events if stage],["Checking PATH hygiene","Checking Git","Checking Python"])
    def test_cli_project_inference_and_strict(self):
        with tempfile.TemporaryDirectory() as temp, contextlib.redirect_stdout(io.StringIO()) as buf:
            root=Path(temp);(root/"package.json").write_text('{"engines":{"node":">=20.0.0"}}',encoding="utf-8")
            self.assertEqual(main(["--project",temp,"--format","json"]),0)
            r=json.loads(buf.getvalue())
            self.assertIn("web",r["profiles"])
            self.assertTrue(r["project_analyzed"])
    def test_unverified_version_is_unknown(self):
        with tempfile.TemporaryDirectory() as temp:
            p=Path(temp)/"package.json";p.write_text('{"engines":{"node":">=20.0.0"}}',encoding="utf-8")
            report={"findings":[{"kind":"tool","name":"Node.js","status":"present","detail":"Executable found; versions not executed."}]}
            self.assertTrue(any(r.name=="Node.js engine" and r.status=="unknown" for r in inspect_project(Path(temp),report)))
    def test_prerelease_probe_is_not_stable(self):
        import subprocess
        with patch("devdoctor.core.candidates",return_value=[sys.executable]),patch("devdoctor.core.subprocess.run",return_value=subprocess.CompletedProcess([],0,b"PHP 8.4.1-dev")):
            self.assertEqual(inspect_tool(Tool("PHP",("php",)),[],True).status,"warning")

class LocalDashboardTests(unittest.TestCase):
    def setUp(self):
        self.session=Session(["base"],False,False,None)
        self.server,self.url=make_server(self.session)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True)
        self.thread.start()
        self.opener=build_opener(ProxyHandler({}))
        self.origin=f"http://{urlsplit(self.url).netloc}"
        self.token=urlsplit(self.url).path.split("/")[2]
        self.headers={"X-DevDoctor-Session":self.token,"Origin":self.origin}
    def tearDown(self):
        self.server.shutdown();self.server.server_close();self.thread.join(timeout=2)
    def request(self,suffix="",method="GET",headers=None):
        return self.opener.open(Request(self.url+suffix,method=method,headers=headers or {}),timeout=3)
    def test_loopback_token_and_origin(self):
        self.assertEqual(self.server.server_address[0],"127.0.0.1")
        with self.request() as r:
            body=r.read().decode()
            self.assertIn("Diagnose. Review. Verify.",body)
            self.assertIn("script-src 'sha256-",body)
            self.assertEqual(r.headers["Cache-Control"],"no-store")
        for suffix,method,headers in [("state","GET",{}),("scan","POST",{}),("scan","POST",{"X-DevDoctor-Session":self.token,"Origin":"https://wrong.example"}),("","GET",{"Host":"wrong.example"})]:
            with self.subTest(suffix=suffix,method=method):
                with self.assertRaises(HTTPError):self.request(suffix,method,headers)
        self.assertEqual(self.session.snapshot()["state"],"idle")
    def test_actual_scan_and_rescan(self):
        for _ in range(2):
            with self.request("scan","POST",self.headers) as r:self.assertEqual(r.status,202)
            for i in range(100):
                with self.request("state","GET",self.headers) as r:state=json.load(r)
                if state["state"]=="complete":break
                time.sleep(.02)
            self.assertEqual(state["state"],"complete")
            self.assertEqual(len(state["findings"]),3)
            self.assertEqual(state["report"]["findings"],state["findings"])
    def test_previous_issue_verification(self):
        def f(status):return {"kind":"tool","name":"PHP","status":status,"detail":"","next_step":""}
        self.session.state="complete";self.session.findings=[f("missing")]
        def fake(profiles,**kwargs):
            row=f("present");kwargs["progress"]("Checking PHP",None);kwargs["progress"](None,row)
            return {"findings":[row]}
        with patch("devdoctor.dashboard.scan",side_effect=fake):
            self.assertTrue(self.session.start())
            for i in range(100):
                if self.session.snapshot()["state"]=="complete":break
                time.sleep(.01)
        self.assertEqual(self.session.snapshot()["verified"],["PHP"])

if __name__=="__main__":unittest.main()
