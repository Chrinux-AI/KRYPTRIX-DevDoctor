from __future__ import annotations

import argparse
import html
import json
import sys
from pathlib import Path
from . import __version__
from .core import PROFILE_TOOLS, scan
from .project import add_project, project_profiles
from .history import DEFAULT_LOG_DIR,save_log,utc_now

def render_text(report: dict) -> str:
    lines = [f"KRYPTRIX DevDoctor v{__version__}", f"{report['platform']} / {report['architecture']}",
             f"Profiles: {', '.join(report['profiles'])}", ""]
    for item in report["findings"]:
        lines.append(f"[{item['status'].upper()}] {item['name']}: {item['detail']}")
        if item["next_step"]:
            lines.append("    " + item["next_step"])
    lines += ["", "Local diagnostics only. No changes, credentials or external network requests."]
    return "\n".join(lines) + "\n"

def render_html(report: dict) -> str:
    def safe(value: object) -> str:
        return html.escape(str(value), quote=True)
    rows = "".join("<tr><td>" + safe(f["name"]) + "</td><td><span class=\"status " +
                   safe(f["status"]) + "\">" + safe(f["status"].replace("_", " ")) +
                   "</span></td><td>" + safe(f["detail"]) + "<br><small>" +
                   safe(f["next_step"]) + "</small></td></tr>" for f in report["findings"])
    return """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>DevDoctor report</title>
<style>
:root{color-scheme:dark;--pink:#f89eac;--bg:#1a0716;--ink:#f7decf}*{box-sizing:border-box}body{margin:0;background:linear-gradient(135deg,#1a0716,#20182e);color:var(--ink);font:16px/1.6 system-ui,sans-serif;min-height:100vh}main{max-width:950px;margin:auto;padding:48px 24px}header{border-bottom:1px solid #5a3b54;padding-bottom:24px;margin-bottom:24px}h1{font-size:clamp(30px,6vw,50px);line-height:1;margin:16px 0;color:var(--pink)}.brand{font-size:12px;letter-spacing:3px;color:#bfa0cb}.panel{overflow-x:auto;background:#ffffff08;border:1px solid #ffffff20;border-radius:18px}table{width:100%;border-collapse:collapse;min-width:520px}th,td{text-align:left;padding:16px 18px;border-bottom:1px solid #ffffff13;vertical-align:top}th{color:#f89eac;font-size:12px;letter-spacing:1px;text-transform:uppercase}small{color:#c8aabf}.status{display:inline-block;white-space:nowrap;border-radius:30px;padding:3px 11px;background:#573754;font-size:12px}.present,.listening{background:#21443b;color:#b6f1d2}.missing,.warning{background:#603242;color:#ffd2d9}footer{margin-top:24px;color:#ac92aa;font-size:13px}
</style></head><body><main><header><div class="brand">KRYPTRIXLABS / DEVELOPMENT TOOLS</div><h1>DevDoctor</h1><p>""" + safe(report["platform"]) + " · " + safe(report["architecture"]) + " · " + safe(", ".join(report["profiles"])) + "</p></header><section class=\"panel\"><table><thead><tr><th>Check</th><th>Status</th><th>Finding / next step</th></tr></thead><tbody>" + rows + """</tbody></table></section><footer>Local-only report. No credentials, full paths, or raw command output. No changes performed.</footer></main></body></html>"""

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="devdoctor", description="Read-only developer environment diagnostics.")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--profile", action="append", choices=["all", *PROFILE_TOOLS], help="Repeat to combine profiles. Default: base.")
    parser.add_argument("--versions", action="store_true", help="Execute detected tools' fixed version commands (only trusted installations).")
    parser.add_argument("--check-ports", action="store_true", help="Check known profile-specific IPv4 loopback ports; no external network.")
    parser.add_argument("--format", choices=("text", "json", "html"), default="text")
    parser.add_argument("--output", type=Path, help="Create a new local report file; will not overwrite existing files.")
    parser.add_argument("--files",type=Path,help="Inspect one selected folder for exact duplicate contents.")
    parser.add_argument("--copy-to",type=Path,help="Optional separate review-copy destination for File Inspector; dashboard asks before copying.")
    parser.add_argument("--project", type=Path, help="Inspect selected project manifest runtime requirements (read-only).")
    parser.add_argument("--log-dir",type=Path,help="Save completed scan logs in the selected directory. Dashboard defaults to devdoctor-logs.")
    parser.add_argument("--dashboard", action="store_true", help="Open an interactive local diagnostic dashboard.")
    parser.add_argument("--strict", action="store_true", help="Exit 1 when a tool is missing or a warning occurs.")
    args = parser.parse_args(argv)
    if args.copy_to and not args.files:
        parser.error("--copy-to requires --files.")
    if args.files is not None:
        if args.project or args.profile or args.versions or args.check_ports or args.strict or args.output or args.format!="text":
            parser.error("--files is a separate workspace; use --dashboard, optional --copy-to and --log-dir.")
        from .file_dashboard import launch_file_dashboard,FILE_LOG_DIR
        try:
            return launch_file_dashboard(args.files,args.log_dir or FILE_LOG_DIR,args.copy_to)
        except (OSError,ValueError):
            parser.error("Choose an accessible real source folder and a review destination outside it.")
    profiles = list(PROFILE_TOOLS) if "all" in (args.profile or []) else (args.profile or ["base"])
    if args.project is not None:
        try:
            profiles = list(dict.fromkeys(profiles + project_profiles(args.project)))
        except (ValueError,OSError):
            parser.error("Choose an existing project directory.")
    if args.dashboard:
        if args.output or args.strict or args.format != "text":
            parser.error("--dashboard cannot be combined with --output, --strict or non-text --format.")
        from .dashboard import launch
        return launch(profiles,args.versions,args.check_ports,args.project,args.log_dir or DEFAULT_LOG_DIR)
    started_at=utc_now()
    events=[]
    def progress(stage,row):
        if stage is not None:events.append({"at_utc":utc_now(),"stage":stage})
        if row is not None:events.append({"at_utc":utc_now(),"check":row["name"],"status":row["status"]})
    report = scan(profiles, probe_versions=args.versions, check_ports=args.check_ports, progress=progress if args.log_dir else None)
    if args.project is not None:
        add_project(report,args.project,progress if args.log_dir else None)
    if args.log_dir:
        try:
            name=save_log(args.log_dir,report,events,[],started_at=started_at)
            print("Diagnostic log saved: "+name,file=sys.stderr)
        except OSError:
            print("Error: diagnostic log could not be saved.",file=sys.stderr)
            return 2
    out = {"text": render_text, "json": lambda r: json.dumps(r, indent=2) + "\n", "html": render_html}[args.format](report)
    try:
        if args.output:
            with args.output.open("x", encoding="utf-8", newline="\n") as stream:
                stream.write(out)
            print("Report created.")
        else:
            print(out, end="")
    except OSError:
        print("Error: could not create report (existing or inaccessible file).", file=sys.stderr)
        return 2
    return int(args.strict and any(f["status"] in {"missing", "warning", "incompatible"} for f in report["findings"]))

if __name__ == "__main__":
    raise SystemExit(main())
