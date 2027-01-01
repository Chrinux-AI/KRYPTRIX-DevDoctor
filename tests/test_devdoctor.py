import contextlib
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from devdoctor.core import Finding, Tool, candidates, inspect_port, inspect_tool, path_directories, scan
from devdoctor.cli import main, render_html, render_text

class DevDoctorTests(unittest.TestCase):
    def test_path_hygiene(self):
        with tempfile.TemporaryDirectory() as tmp:
            valid = str(Path(tmp).resolve())
            dirs, rejected, duplicates = path_directories(os.pathsep.join([valid, valid, ".", "", os.getcwd()]))
            self.assertEqual(dirs, [valid])
            self.assertEqual((rejected, duplicates), (3, 1))

    def test_missing_directory_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(path_directories(os.path.join(tmp, "not-created")), ([], 1, 0))

    def test_candidate_precedence(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = [Path(tmp) / a for a in ("first", "second")]
            for p in paths:
                p.mkdir()
                test = p / ("sample.exe" if os.name == "nt" else "sample")
                test.write_bytes(b"test")
                test.chmod(0o755)
            result = candidates(Tool("Sample", ("sample",)), [str(p) for p in paths])
            self.assertEqual(len(result), 2)
            self.assertEqual(Path(result[0]).parent, paths[0])

    def test_default_never_executes_tools(self):
        with patch("devdoctor.core.candidates", return_value=[sys.executable]), patch("devdoctor.core.subprocess.run") as run:
            result = inspect_tool(Tool("Python", ("python",)), [], False)
        self.assertEqual(result.status, "present")
        run.assert_not_called()

    def test_missing_tool(self):
        self.assertEqual(inspect_tool(Tool("Test", ("impossible",)), []).status, "missing")

    def test_explicit_version_uses_fixed_args_and_redacts_raw(self):
        output = b"Program v12.34.5\nSECRET_PATH=/very/personal/file\n"
        with patch("devdoctor.core.candidates", return_value=[sys.executable]), patch("devdoctor.core.subprocess.run", return_value=subprocess.CompletedProcess([], 0, output)) as run:
            result = inspect_tool(Tool("Python", ("python",)), [], True)
        self.assertIn("12.34.5", result.detail)
        self.assertNotIn("SECRET_PATH", result.detail)
        self.assertEqual(run.call_args.args[0], [sys.executable, "--version"])
        self.assertFalse(run.call_args.kwargs["shell"])
        self.assertEqual(run.call_args.kwargs["timeout"], 3)

    def test_windows_git_version_format(self):
        with patch("devdoctor.core.candidates", return_value=[sys.executable]), patch("devdoctor.core.subprocess.run", return_value=subprocess.CompletedProcess([], 0, b"git version 2.52.0.windows.1\r\n")):
            result = inspect_tool(Tool("Git", ("git",)), [], True)
            self.assertEqual(result.status, "present")
            self.assertIn("2.52.0", result.detail)

    def test_failed_version_redacted(self):
        with patch("devdoctor.core.candidates", return_value=[sys.executable]), patch("devdoctor.core.subprocess.run", return_value=subprocess.CompletedProcess([], 1, b"password=secret")):
            result = inspect_tool(Tool("Python", ("python",)), [], True)
        self.assertEqual(result.status, "warning")
        self.assertNotIn("secret", result.detail)

    def test_version_timeout(self):
        with patch("devdoctor.core.candidates", return_value=[sys.executable]), patch("devdoctor.core.subprocess.run", side_effect=subprocess.TimeoutExpired("test", 3)):
            result = inspect_tool(Tool("Python", ("python",)), [], True)
        self.assertEqual(result.status, "warning")

    def test_port_never_uses_remote_host(self):
        with patch("devdoctor.core.socket.socket") as sock:
            instance = sock.return_value.__enter__.return_value
            instance.connect_ex.return_value = 0
            finding = inspect_port(3306)
        instance.connect_ex.assert_called_once_with(("127.0.0.1", 3306))
        self.assertEqual(finding.status, "listening")
        self.assertIn("identity is not verified", finding.next_step)

    def test_closed_port_not_asserted_healthy(self):
        with patch("devdoctor.core.socket.socket") as sock:
            sock.return_value.__enter__.return_value.connect_ex.return_value = 111
            self.assertEqual(inspect_port(3306).status, "not_listening")

    def test_no_network_or_execution_by_default(self):
        with patch("devdoctor.core.socket.socket") as sock, patch("devdoctor.core.subprocess.run") as run:
            report = scan(["base", "web", "base"])
        sock.assert_not_called()
        run.assert_not_called()
        self.assertEqual(report["profiles"], ["base", "web"])
        self.assertEqual(sum(f["name"] == "Git" for f in report["findings"]), 1)

    def test_invalid_profile(self):
        for profiles in ([], ["unknown"]):
            with self.assertRaises(ValueError):
                scan(profiles)

    def test_profile_specific_ports(self):
        with patch("devdoctor.core.inspect_port", side_effect=lambda p: Finding("port", str(p), "not_listening", "")) as call:
            scan(["php"], check_ports=True)
        self.assertEqual([c.args[0] for c in call.call_args_list], [80, 3306, 8000])

    def test_report_escape(self):
        report = scan(["base"])
        report["findings"][0]["detail"] = '<script>alert("x")</script>'
        rendered = render_html(report)
        self.assertNotIn("<script>", rendered)
        self.assertIn("&lt;script&gt;", rendered)
        self.assertIn("Content-Security-Policy", rendered)

    def test_text_header(self):
        self.assertIn("KRYPTRIX DevDoctor", render_text(scan(["base"])))

    def test_cli_json(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(main(["--profile", "all", "--format", "json"]), 0)
        self.assertEqual(json.loads(buf.getvalue())["schema_version"], 1)

    def test_cli_strict(self):
        report = scan(["base"])
        report["findings"] = [{"name": "Tool", "kind": "tool", "status": "missing", "detail": "", "next_step": ""}]
        with patch("devdoctor.cli.scan", return_value=report), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["--strict"]), 1)
            self.assertEqual(main([]), 0)

    def test_report_output_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            path = Path(tmp) / "report.json"
            options = ["--format", "json", "--output", str(path)]
            self.assertEqual(main(options), 0)
            data = path.read_bytes()
            self.assertEqual(main(options), 2)
            self.assertEqual(path.read_bytes(), data)

    def test_actual_cli_module(self):
        result = subprocess.run([sys.executable, "-m", "devdoctor", "--profile", "base", "--format", "json"], capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(result.stdout)["profiles"], ["base"])

if __name__ == "__main__":
    unittest.main()
