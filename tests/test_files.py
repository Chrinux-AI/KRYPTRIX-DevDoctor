import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
from urllib.request import Request,ProxyHandler,build_opener
from urllib.error import HTTPError
from urllib.parse import urlsplit
import unittest
from unittest.mock import patch
from devdoctor.files import scan_files,copy_review,validate_destination
from devdoctor.file_dashboard import FileSession,render_file_dashboard
from devdoctor.dashboard import make_server
from devdoctor.core import inspect_tool,Tool
class FileTests(unittest.TestCase):
    def fixture(self,root):
        root.mkdir()
        (root/'sub').mkdir()
        (root/'a.txt').write_bytes(b'hello')
        (root/'sub'/'different-name.bin').write_bytes(b'hello')
        (root/'same-size.txt').write_bytes(b'world')
        (root/'unique').write_bytes(b'1234567')
        (root/'sub'/'another.txt').write_bytes(b'hello')
    def test_exact_contents_not_name_or_size(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'source';self.fixture(root)
            report,items=scan_files(root)
            self.assertEqual(report['status'],'complete')
            self.assertEqual(report['metrics']['files'],5)
            self.assertEqual(report['metrics']['duplicate_logical_bytes'],10)
            self.assertEqual(report['metrics']['duplicate_groups'],1)
            self.assertEqual(report['groups'][0]['sha256'],hashlib.sha256(b'hello').hexdigest())
            self.assertEqual(report['groups'][0]['keep'],'a.txt')
            self.assertEqual(set(items),{'sub/another.txt','sub/different-name.bin'})
            self.assertNotIn(str(root),json.dumps(report))
    def test_review_copy_verified_no_changes(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'source';self.fixture(root)
            report,items=scan_files(root);backup=Path(d)/'review'
            result=copy_review(root,backup,report,items)
            self.assertEqual(result['copied'],2)
            for path in items:
                self.assertEqual((backup/result['batch_name']/path).read_bytes(),(root/path).read_bytes())
            self.assertEqual((root/'a.txt').read_bytes(),b'hello')
            self.assertEqual(len(list(root.rglob('*'))),6)
            result2=copy_review(root,backup,report,items)
            self.assertNotEqual(result['batch_name'],result2['batch_name'])
    def test_changed_source_not_copied(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'source';self.fixture(root);report,items=scan_files(root)
            (root/'sub'/'another.txt').write_bytes(b'other')
            result=copy_review(root,Path(d)/'review',report,items)
            self.assertEqual(result['copied'],1)
            self.assertFalse((Path(d)/'review'/result['batch_name']/'sub'/'another.txt').exists())
            self.assertEqual((root/'sub'/'another.txt').read_bytes(),b'other')
    def test_destination_inside_source_blocked(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'source';self.fixture(root)
            with self.assertRaises(ValueError):validate_destination(root,root/'review')
    def test_budget_partial_copy_disabled(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'source';self.fixture(root)
            for kw in ({'max_files':2},{'max_hash_bytes':1}):
                report,items=scan_files(root,**kw)
                self.assertEqual(report['status'],'partial')
                self.assertTrue(report['limits'])
                with self.assertRaises(ValueError):copy_review(root,Path(d)/'review',report,items)
    def test_hardlink_not_extra_copy(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'source';root.mkdir();(root/'a').write_bytes(b'hi')
            try:os.link(root/'a',root/'b')
            except OSError:self.skipTest('hard links unsupported')
            report,_=scan_files(root)
            self.assertEqual(report['metrics']['hard_links_skipped'],1)
            self.assertEqual(report['metrics']['extra_copies'],0)
    def test_symlink_skipped(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'source';root.mkdir();outside=Path(d)/'outside';outside.mkdir();(outside/'a').write_bytes(b'hi')
            try:(root/'link').symlink_to(outside,target_is_directory=True)
            except OSError:self.skipTest('symlinks unavailable')
            report,_=scan_files(root)
            self.assertEqual(report['metrics']['links_skipped'],1)
            self.assertEqual(report['metrics']['files'],0)
    def test_own_logs_excluded(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'source';self.fixture(root);logs=root/'logs';logs.mkdir();(logs/'a').write_bytes(b'hello')
            report,_=scan_files(root,exclude=(logs,))
            self.assertEqual(report['metrics']['files'],5)
            self.assertEqual(report['metrics']['excluded_folders'],1)
    def test_windows_git_version_parsing(self):
        with patch("devdoctor.core.candidates",return_value=[sys.executable]),patch("devdoctor.core.subprocess.run",return_value=subprocess.CompletedProcess([],0,b"git version 2.52.0.windows.1\r\n")):
            finding=inspect_tool(Tool("Git",("git",)),[],True)
            self.assertEqual(finding.status,"present")
            self.assertIn("2.52.0",finding.detail)
    def test_file_dashboard_actual_http_scan_and_copy(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'source';self.fixture(root);logs=Path(d)/'logs';dest=Path(d)/'review'
            session=FileSession(root,logs,dest);server,url=make_server(session,page=render_file_dashboard(True))
            thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
            opener=build_opener(ProxyHandler({}));parsed=urlsplit(url)
            headers={"X-DevDoctor-Session":parsed.path.split('/')[2],"Origin":f"http://{parsed.netloc}"}
            def req(suffix,method="GET",h=headers):
                return opener.open(Request(url+suffix,method=method,headers=h),timeout=3)
            def wait():
                for _ in range(100):
                    with req("state") as r:state=json.load(r)
                    if state['state'] in ('complete','error'):return state
                    time.sleep(.02)
                self.fail("scan did not finish")
            try:
                with req("") as r:self.assertIn("File Inspector",r.read().decode())
                with self.assertRaises(HTTPError):req("copy","POST")
                with req("scan","POST") as r:self.assertEqual(r.status,202)
                state=wait()
                self.assertEqual(state['log_status'],'saved')
                self.assertEqual(state['report']['metrics']['extra_copies'],2)
                self.assertFalse(dest.exists())
                with self.assertRaises(HTTPError):req("copy","POST",{})
                with req("copy","POST") as r:self.assertEqual(r.status,202)
                state=wait()
                self.assertEqual(state['copy_result']['copied'],2)
                self.assertTrue(state['copy_log'])
                self.assertEqual(len(list(logs.glob('*.json'))),2)
                with self.assertRaises(HTTPError):req("copy","POST")
            finally:server.shutdown();server.server_close();thread.join(timeout=2)
if __name__=="__main__":unittest.main()
