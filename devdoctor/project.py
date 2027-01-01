"""Bounded, read-only project inspection; no project scripts or dependencies run."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from dataclasses import asdict
from .core import Finding, TOOLS

MAX_MANIFEST = 1024 * 1024
MANIFESTS = {"package.json": "web", "composer.json": "php", "pyproject.toml": "base"}
NUM = r"(?:0|[1-9][0-9]{0,4})"
TOKEN = re.compile(rf"(>=|<=|==|!=|>|<|=|\^|~=?|)?({NUM}(?:\.{NUM}){{0,2}})")
VERSION = re.compile(rf"{NUM}(?:\.{NUM}){{1,2}}")
LOCKS = {"npm": "package-lock.json", "pnpm": "pnpm-lock.yaml", "yarn": "yarn.lock", "bun": "bun.lock"}

def version_tuple(raw: str) -> tuple[int,int,int]:
    parts = tuple(int(p) for p in raw.split("."))
    return (parts + (0, 0, 0))[:3]

def _constraint(token: str, version: tuple[int,int,int], scheme: str) -> bool | None:
    match = TOKEN.fullmatch(token)
    if not match:
        return None
    op, raw = match.groups()
    n = len(raw.split("."))
    target = version_tuple(raw)
    if op in ("^", "~", "~="):
        if scheme == "python" and op != "~=" or scheme != "python" and op == "~=":
            return None
        if op == "^":
            major, minor, patch = target
            # Restrict caret to >=major, minor and patch all explicitly supplied.
            if (n != 3 and target[0] == 0) or scheme not in ("npm", "composer"):
                return None
            upper = (major+1,0,0) if major else ((0,minor+1,0) if minor else (0,0,patch+1))
        elif op == "~=":
            if n < 2:
                return None
            upper = (target[0]+1,0,0) if n == 2 else (target[0],target[1]+1,0)
        else:
            if n < 2:
                return None
            upper = (target[0],target[1]+1,0) if scheme == "npm" or n == 3 else (target[0]+1,0,0)
        return target <= version < upper
    if scheme == "python" and op in ("=", None):
        return None
    if scheme != "python" and op == "!=":
        return None
    # Do not approximate semver partial exact/upper bounds, wildcards, or complex forms.
    if scheme != "python" and n < 3 and op not in (">=", "<"):
        return None
    return {"==":version==target,"=":version==target,None:version==target,
            "!=":version!=target,">=":version>=target,"<=":version<=target,
            ">":version>target,"<":version<target}.get(op)

def compatibility(actual: str, requirement: str, scheme: str) -> bool | None:
    """Conservative numeric subset of PEP 440, npm and Composer constraints.
    Unknown forms are never silently marked compatible.
    """
    if scheme not in ("python","npm","composer") or not VERSION.fullmatch(actual):
        return None
    if not isinstance(requirement,str) or len(requirement)>160 or not requirement.strip():
        return None
    clauses = requirement.split("||") if scheme != "python" else [requirement]
    if len(clauses)>8:
        return None
    verdicts = []
    for clause in clauses:
        clause = re.sub(r"(>=|<=|==|!=|>|<|=|\^|~=?)[ \t]+", r"\1", clause.strip())
        if scheme == "python":
            tokens = [part.strip() for part in clause.split(",")]
        else:
            if scheme == "npm" and "," in clause:
                return None
            tokens = re.split(r"[ \t]+|[ \t]*,[ \t]*",clause)
        if not tokens or len(tokens)>12:
            return None
        results = [_constraint(token,version_tuple(actual),scheme) for token in tokens]
        if any(result is None for result in results):
            return None
        verdicts.append(all(results))
    return any(verdicts)

def _declared(root: Path, name: str) -> bool:
    p = root / name
    return p.is_symlink() or p.exists()

def _read(root: Path, name: str) -> str:
    p = root / name
    if p.is_symlink() or not p.is_file():
        raise ValueError("unsupported file")
    with p.open("rb") as f:
        raw = f.read(MAX_MANIFEST + 1)
    if len(raw)>MAX_MANIFEST:
        raise ValueError("manifest too large")
    return raw.decode("utf-8-sig")

def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate manifest field")
        result[key] = value
    return result

def _json(raw):
    obj = json.loads(raw, object_pairs_hook=_unique_object)
    if not isinstance(obj,dict):
        raise ValueError("expected object")
    return obj

def _object(value):
    if not isinstance(value, dict):
        raise ValueError("expected object")
    return value

def project_profiles(root: Path) -> list[str]:
    if not root.is_dir():
        raise ValueError("Project directory does not exist.")
    return list(dict.fromkeys(profile for name,profile in MANIFESTS.items() if _declared(root,name)))

def _runtime(report: dict, tool: str) -> tuple[str,str|None]:
    if tool == "python":
        return "present", ".".join(map(str,sys.version_info[:3])) if sys.version_info.releaselevel=="final" else None
    name = TOOLS[tool].name
    for row in report["findings"]:
        if row["kind"]=="tool" and row["name"]==name:
            if row["status"]=="missing":
                return "missing",None
            # Only numeric version from successful, explicit version probe.
            match=re.match(r"Version (\d+\.\d+(?:\.\d+){0,2})\.",row["detail"])
            return row["status"],match.group(1) if match and row["status"]=="present" else None
    return "unknown",None

def _requirement(report:dict, tool:str, requirement:object, scheme:str, label:str) -> Finding:
    status,actual = _runtime(report,tool)
    if not isinstance(requirement,str) or len(requirement)>160:
        return Finding("requirement",label,"warning","Declared requirement is unsupported or invalid.","Review the manifest.")
    if status=="missing":
        return Finding("requirement",label,"missing","Required runtime was not found on eligible PATH.","Install a matching official runtime; then rescan.")
    # Only expose narrow numeric requirement syntax. Do not echo arbitrary manifest text.
    allowed = re.fullmatch(r"[0-9. ^~<>=!,|\t]+",requirement)
    if not allowed or compatibility("99.0.0",requirement,scheme) is None:
        return Finding("requirement",label,"unknown","Requirement needs manual interpretation.","Inspect the manifest's runtime version constraint.")
    if not actual:
        return Finding("requirement",label,"unknown",f"Declared requirement: {requirement.strip()}. Installed version not verified.","Use --versions with trusted installations; or verify the selected runtime manually.")
    verdict=compatibility(actual,requirement,scheme)
    if verdict is None:
        return Finding("requirement",label,"unknown","Version comparison unavailable.","Verify the runtime manually.")
    detail=f"Detected {actual}; requires {requirement.strip()}."
    return Finding("requirement",label,"compatible" if verdict else "incompatible",detail,
        "Runtime satisfies this declaration; dependency compatibility is not proven." if verdict else
        "Select or install a compatible runtime using its official instructions; then rescan.")

def _lock_check(root:Path, manifest:str, names:dict[str,str], declared:str|None=None) -> Finding:
    present=[manager for manager,name in names.items() if _declared(root,name)]
    unsafe=[name for name in names.values() if _declared(root,name) and ((root/name).is_symlink() or not (root/name).is_file())]
    if unsafe:
        return Finding("project",manifest+" lockfile","warning","Lockfile is linked or not a regular file.","Review the lockfile manually.")
    if len(present)>1:
        return Finding("project",manifest+" lockfile","warning","Multiple package-manager lockfiles exist.","Use the intended package manager; review stale lockfiles before removing any.")
    if declared and present and declared!=present[0]:
        return Finding("project",manifest+" lockfile","warning","Declared package manager differs from detected lockfile.","Confirm the intended manager before changing lockfiles.")
    if not present:
        return Finding("project",manifest+" lockfile","unknown","No recognized lockfile detected.","Check your project's reproducibility policy; libraries may intentionally omit one.")
    return Finding("project",manifest+" lockfile","present",f"{names[present[0]]} found.","Presence only; contents and dependency integrity were not verified.")

def _composer_lock_requirements(root:Path,report:dict) -> Finding:
    label="Composer locked PHP requirements"
    try:
        lock=_json(_read(root,"composer.lock"))
        packages=lock.get("packages",[])
        dev=lock.get("packages-dev",[])
        if not isinstance(packages,list) or not isinstance(dev,list):
            raise ValueError("invalid lockfile structure")
        constraints=[]
        for package in packages+dev:
            requirements=_object(_object(package).get("require",{}))
            if "php" in requirements:
                constraints.append(requirements["php"])
        status,actual=_runtime(report,"php")
        if not constraints:
            return Finding("requirement",label,"unknown","No locked package PHP declarations found.","Inspect the lockfile manually.")
        if status=="missing":
            return Finding("requirement",label,"missing",f"{len(constraints)} package PHP declarations detected; PHP not found.","Install a compatible PHP runtime and rescan.")
        if not actual:
            return Finding("requirement",label,"unknown",f"{len(constraints)} locked package PHP declarations detected; runtime version not verified.","Enable trusted --versions or use Composer's check-platform-reqs.")
        results=[compatibility(actual,c,"composer") if isinstance(c,str) else None for c in constraints]
        incompatible=results.count(False)
        unknown=results.count(None)
        summary=f"PHP {actual}: {len(results)} package declarations; {incompatible} incompatible, {unknown} not interpreted."
        advice="Run composer check-platform-reqs in a trusted installation; confirm dependency requirements before changing PHP or the lockfile."
        return Finding("requirement",label,"incompatible" if incompatible else "unknown" if unknown else "compatible",summary,advice)
    except (OSError,ValueError,UnicodeError,RecursionError,TypeError):
        return Finding("requirement",label,"unknown","Lockfile could not be safely parsed.","Review lockfile syntax, size and permissions manually.")

def inspect_project(root:Path, report:dict) -> list[Finding]:
    if not root.is_dir():
        raise ValueError("Project directory does not exist.")
    findings=[]
    for name in MANIFESTS:
        if not _declared(root,name):
            continue
        try:
            if name=="pyproject.toml":
                try:
                    import tomllib
                except ImportError:
                    findings.append(Finding("project",name,"unknown","TOML analysis needs Python 3.11 or newer.","Run DevDoctor with Python 3.11+ to inspect this manifest."))
                    continue
                obj=tomllib.loads(_read(root,name))
            else:
                obj=_json(_read(root,name))
            items=[]
            if name=="package.json":
                engines=_object(obj.get("engines",{}))
                for tool in ("node","npm"):
                    if tool in engines:
                        items.append(_requirement(report,tool,engines[tool],"npm",TOOLS[tool].name+" engine"))
                pkg=obj.get("packageManager","")
                match=re.fullmatch(r"(npm|pnpm|yarn|bun)@\d+\.\d+\.\d+",pkg) if isinstance(pkg,str) else None
                items.append(_lock_check(root,name,LOCKS,match.group(1) if match else None))
            elif name=="composer.json":
                requirements=_object(obj.get("require",{}))
                if "php" in requirements:
                    items.append(_requirement(report,"php",requirements["php"],"composer","PHP project constraint"))
                lock=_lock_check(root,name,{"composer":"composer.lock"})
                items.append(lock)
                if lock.status=="present":
                    items.append(_composer_lock_requirements(root,report))
                extensions=[k for k in requirements if re.fullmatch(r"ext-[a-z0-9_-]{1,40}",k)]
                if extensions:
                    items.append(Finding("requirement","PHP extensions","unknown",f"{len(extensions)} extension declarations detected.","Run Composer's check-platform-reqs in a trusted project; extension availability was not probed."))
                config=_object(obj.get("config",{}))
                if "platform" in config:
                    items.append(Finding("project","Composer platform override","warning","Composer platform override declared.","Compare the configured target against the actual runtime; never assume an override proves compatibility."))
            else:
                project=_object(obj.get("project",{}))
                if "requires-python" in project:
                    items.append(_requirement(report,"python",project["requires-python"],"python","Python running DevDoctor"))
            findings.append(Finding("project",name,"present","Manifest parsed; only selected runtime metadata inspected."))
            findings.extend(items)
        except (OSError,ValueError,UnicodeError,RecursionError,TypeError):
            findings.append(Finding("project",name,"warning","Manifest could not be safely parsed.","Review file syntax, size, permissions and regular-file status."))
    if not findings:
        findings.append(Finding("project","Project detection","unknown","No supported manifest found in the selected directory.","Choose the directory containing package.json, composer.json or pyproject.toml."))
    return findings

def add_project(report:dict,root:Path,progress=None) -> dict:
    report["project_analyzed"]=True
    if progress:
        progress("Checking project manifests and requirements", None)
    for finding in inspect_project(root,report):
        row = asdict(finding)
        report["findings"].append(row)
        if progress:
            progress(None, row)
    return report
