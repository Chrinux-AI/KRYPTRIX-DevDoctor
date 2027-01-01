"""Local-only probes. Reports contain no environment variables, paths, or raw output."""
from __future__ import annotations

from dataclasses import asdict, dataclass
import os
import platform
import re
import socket
import subprocess
from typing import Iterable

VERSION = re.compile(r"(?<![\w.])v?(\d{1,5}\.\d{1,5}(?:\.\d{1,5}){0,2})(?![\w.])", re.I)

@dataclass(frozen=True)
class Tool:
    name: str
    aliases: tuple[str, ...]
    args: tuple[str, ...] = ("--version",)
    guidance: str = "Install from the official distribution and reopen your terminal."

@dataclass(frozen=True)
class Finding:
    kind: str
    name: str
    status: str
    detail: str
    next_step: str = ""

TOOLS = {
    "git": Tool("Git", ("git",)),
    "python": Tool("Python", ("python3", "python", "py")),
    "node": Tool("Node.js", ("node",)),
    "npm": Tool("npm", ("npm",)),
    "php": Tool("PHP", ("php",)),
    "composer": Tool("Composer", ("composer",)),
    "db": Tool("MariaDB/MySQL client", ("mariadb", "mysql"), guidance="Review existing MariaDB/MySQL or XAMPP installations; add the intended client bin directory to PATH only if needed."),
    "java": Tool("Java", ("java",), ("-version",)),
    "adb": Tool("Android Platform Tools (ADB)", ("adb",), ("version",)),
    "docker": Tool("Docker CLI", ("docker",)),
}
PROFILE_TOOLS = {
    "base": ("git", "python"),
    "web": ("git", "node", "npm"),
    "php": ("git", "php", "composer", "db"),
    "android": ("git", "java", "adb"),
    "containers": ("git", "docker"),
}
PROFILE_PORTS = {"base": (), "web": (3000, 5173, 8080), "php": (80, 3306, 8000),
                 "android": (), "containers": ()}
PORT_NAMES = {80: "HTTP", 3306: "MariaDB/MySQL", 3000: "Development server",
              5173: "Vite", 8000: "Development server", 8080: "HTTP development server"}

def path_directories(value: str | None = None) -> tuple[list[str], int, int]:
    """Return existing absolute PATH directories; ignore relative/current directories."""
    value = os.environ.get("PATH", "") if value is None else value
    directories, seen = [], set()
    rejected = duplicates = 0
    cwd = os.path.normcase(os.path.realpath(os.getcwd()))
    for raw in value.split(os.pathsep):
        item = raw.strip().strip('"')
        if not item or not os.path.isabs(item):
            rejected += 1
            continue
        try:
            resolved = os.path.normcase(os.path.realpath(item))
            if resolved == cwd or not os.path.isdir(resolved):
                rejected += 1
                continue
        except OSError:
            rejected += 1
            continue
        if resolved in seen:
            duplicates += 1
        else:
            seen.add(resolved)
            directories.append(item)
    return directories, rejected, duplicates

def candidates(tool: Tool, directories: Iterable[str]) -> list[str]:
    """Search explicit absolute directories, not implicit current-directory lookup."""
    hits = []
    for directory in directories:
        for name in tool.aliases:
            candidate_names = (name + ".exe", name + ".com", name + ".cmd", name + ".bat") if os.name == "nt" else (name,)
            for filename in candidate_names:
                path = os.path.join(directory, filename)
                if not os.path.isfile(path):
                    continue
                if os.name != "nt" and not os.access(path, os.X_OK):
                    continue
                # Windows Store app-execution aliases can open the store on a version probe.
                if os.name == "nt" and "\\windowsapps\\" in path.lower():
                    continue
                normalized = os.path.normcase(os.path.realpath(path))
                if all(normalized != os.path.normcase(os.path.realpath(p)) for p in hits):
                    hits.append(path)
    return hits

def inspect_tool(tool: Tool, directories: Iterable[str], probe_versions: bool = False) -> Finding:
    matches = candidates(tool, directories)
    if not matches:
        return Finding("tool", tool.name, "missing", "Not found in an eligible PATH directory.", tool.guidance)
    path = matches[0]
    plural = f" {len(matches)} distinct executable candidates found." if len(matches) > 1 else ""
    advice = "Review PATH precedence if the selected installation is unexpected." if len(matches) > 1 else ""
    if not probe_versions:
        return Finding("tool", tool.name, "present", "Executable found; versions not executed." + plural, advice)
    if os.name == "nt" and not path.lower().endswith(".exe"):
        return Finding("tool", tool.name, "present", "Wrapper found; version execution skipped." + plural, advice)
    try:
        result = subprocess.run([path, *tool.args], shell=False, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=3,
                                check=False)
    except (OSError, subprocess.TimeoutExpired):
        return Finding("tool", tool.name, "warning", "Version command failed or timed out." + plural,
                       "Verify the installation using its official instructions.")
    version_text = result.stdout[:8192].decode("utf-8", errors="replace")
    match = VERSION.search(version_text)
    if tool.name == "Git" and not match:
        # Git for Windows reports e.g. 2.52.0.windows.1.
        match = re.search(r"\bgit version (\d+\.\d+\.\d+)\.windows\.\d+(?=\s|$)", version_text, re.I)
    if result.returncode or not match or re.match(r"[-+]|(?:rc|dev|alpha|beta|a|b)\d", result.stdout[:8192].decode("utf-8", errors="replace")[match.end():], re.I):
        return Finding("tool", tool.name, "warning", "Version could not be verified." + plural,
                       "Check the executable manually.")
    return Finding("tool", tool.name, "present", f"Version {match.group(1)}." + plural, advice)

def inspect_port(port: int) -> Finding:
    """TCP connect to a fixed IPv4 loopback address only; no protocol or authentication."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.4)
            result = sock.connect_ex(("127.0.0.1", port))
    except OSError:
        return Finding("port", str(port), "warning", "Loopback check unavailable.")
    if result == 0:
        return Finding("port", str(port), "listening", f"{PORT_NAMES[port]}: a listener accepted TCP.",
                       "Confirm this is the expected local service; its identity is not verified.")
    return Finding("port", str(port), "not_listening", f"{PORT_NAMES[port]}: no TCP connection established.",
                   "Start the service only if your project needs it.")

def scan(profiles: Iterable[str], *, probe_versions: bool = False, check_ports: bool = False, progress=None) -> dict:
    chosen = tuple(dict.fromkeys(profiles))
    if not chosen or any(p not in PROFILE_TOOLS for p in chosen):
        raise ValueError("Choose at least one known profile.")
    if progress:
        progress("Checking PATH hygiene", None)
    dirs, rejected, duplicates = path_directories()
    flags = []
    if rejected:
        flags.append(f"{rejected} missing, relative or current-directory entries ignored.")
    if duplicates:
        flags.append(f"{duplicates} duplicate directory entries ignored.")
    findings = [Finding("path", "PATH hygiene", "warning" if flags else "present",
                        " ".join(flags) if flags else "No ignored or duplicate entries.",
                        "Review PATH configuration; no edits made." if flags else "")]
    keys = tuple(dict.fromkeys(k for p in chosen for k in PROFILE_TOOLS[p]))
    if progress:
        progress(None, asdict(findings[0]))
    for key in keys:
        if progress:
            progress("Checking " + TOOLS[key].name, None)
        finding = inspect_tool(TOOLS[key], dirs, probe_versions)
        findings.append(finding)
        if progress:
            progress(None, asdict(finding))
    if check_ports:
        ports = sorted({port for p in chosen for port in PROFILE_PORTS[p]})
        for port in ports:
            if progress:
                progress(f"Checking local port {port}", None)
            finding = inspect_port(port)
            findings.append(finding)
            if progress:
                progress(None, asdict(finding))
    return {"schema_version": 1, "profiles": list(chosen),
            "platform": platform.system(), "architecture": platform.machine(),
            "version_probes": probe_versions, "loopback_checks": check_ports,
            "findings": [asdict(finding) for finding in findings]}
