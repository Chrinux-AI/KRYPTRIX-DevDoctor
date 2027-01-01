import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch
from devdoctor.cli import main
from devdoctor.core import scan
from devdoctor.dashboard import Session
from devdoctor.history import save_log,utc_now

class HistoryTests(unittest.TestCase):
    def wait(self,session):
        for i in range(200):
            state=session.snapshot()
            if state["state"] in ("complete","error"):return state
            time.sleep(.015)
        self.fail("scan did not finish")
    def test_distinct_logs_per_completed_scan(self):
        with tempfile.TemporaryDirectory() as work:
            root=Path(work)/"logs";s=Session(["base"],False,False,None,root)
            for _ in range(2):
                self.assertTrue(s.start())
                state=self.wait(s)
                self.assertEqual(state["state"],"complete")
                self.assertEqual(state["log_status"],"saved")
                payload=json.loads((root/state["log_file"]).read_text(encoding="utf-8"))
                self.assertEqual(payload["scan_status"],"complete")
                self.assertEqual(payload["report"],state["report"])
                self.assertTrue(payload["started_at_utc"].endswith("Z"))
                self.assertTrue(payload["finished_at_utc"].endswith("Z"))
                self.assertTrue(any(e.get("check")=="Git" for e in payload["activity"]))
                self.assertNotIn(str(root),json.dumps(payload))
            self.assertEqual(len(list(root.glob("devdoctor-*.json"))),2)
    def test_log_write_error_does_not_erase_results(self):
        with tempfile.TemporaryDirectory() as work:
            occupied=Path(work)/"not-directory";occupied.write_text("untouched")
            s=Session(["base"],False,False,None,occupied);s.start()
            state=self.wait(s)
            self.assertEqual(state["state"],"complete")
            self.assertEqual(state["log_status"],"failed")
            self.assertIsNone(state["log_file"])
            self.assertEqual(occupied.read_text(),"untouched")
            self.assertEqual(len(state["findings"]),3)
    def test_exclusive_create_never_overwrites(self):
        with tempfile.TemporaryDirectory() as temp,patch("devdoctor.history.secrets.token_hex",return_value="fixed"),patch("devdoctor.history.datetime") as dt:
            dt.now.return_value.strftime.return_value="fixed"
            dt.now.return_value.isoformat.return_value="2027-01-01T00:00:00Z"
            root=Path(temp);report=scan(["base"])
            name=save_log(root,report,[],[],started_at=utc_now());before=(root/name).read_bytes()
            with self.assertRaises(FileExistsError):save_log(root,{},[],[],started_at=utc_now())
            self.assertEqual((root/name).read_bytes(),before)
    def test_cli_logs_json_without_pollution(self):
        with tempfile.TemporaryDirectory() as work,contextlib.redirect_stdout(io.StringIO()) as out,contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(main(["--log-dir",work,"--format","json"]),0)
            self.assertEqual(json.loads(out.getvalue())["profiles"],["base"])
            self.assertIn("Diagnostic log saved:",err.getvalue())
            payload=json.loads(next(Path(work).glob("*.json")).read_text(encoding="utf-8"))
            self.assertEqual(payload["report"],json.loads(out.getvalue()))
            self.assertTrue(payload["activity"])
    def test_verified_fix_is_saved(self):
        with tempfile.TemporaryDirectory() as work:
            s=Session(["base"],False,False,None,Path(work))
            s.state="complete"
            s.findings=[{"name":"Git","kind":"tool","status":"missing","detail":"","next_step":""}]
            row={"name":"Git","kind":"tool","status":"present","detail":"","next_step":""}
            def fake(*args,**kw):
                kw["progress"]("Checking Git",None);kw["progress"](None,row)
                return {"findings":[row]}
            with patch("devdoctor.dashboard.scan",side_effect=fake):
                s.start();state=self.wait(s)
            log=json.loads((Path(work)/state["log_file"]).read_text(encoding="utf-8"))
            self.assertEqual(log["verified_positive_results"],["Git"])

if __name__=="__main__":unittest.main()
