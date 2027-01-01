"""Private, per-scan redacted diagnostic logs."""
from __future__ import annotations
from datetime import datetime, timezone
from pathlib import Path
import json
import os
import secrets

DEFAULT_LOG_DIR = Path("devdoctor-logs")

def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00","Z")

def save_log(directory: Path, report: dict, events: list[dict], verified: list[str], *, started_at: str) -> str:
    """Save exactly one new completed-scan record; return only its base name."""
    directory = Path(directory)
    if directory.is_symlink():
        raise OSError("Linked log directory refused.")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if directory.is_symlink() or not directory.is_dir():
        raise OSError("Log destination must be a real directory.")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    name = f"devdoctor-{stamp}-{secrets.token_hex(4)}.json"
    target = directory / name
    payload = {"log_schema": 1, "started_at_utc": started_at, "finished_at_utc": utc_now(),
               "scan_status": "partial" if report.get("status")=="partial" else "complete", "activity": events,
               "verified_positive_results": verified, "report": report}
    raw = (json.dumps(payload, ensure_ascii=True, indent=2) + "\n").encode("utf-8")
    # Exclusive create prevents overwriting an earlier report or following an existing link.
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    except OSError:
        # Remove only our incomplete new file; never remove pre-existing logs.
        try:
            target.unlink()
        except OSError:
            pass
        raise
    return name
