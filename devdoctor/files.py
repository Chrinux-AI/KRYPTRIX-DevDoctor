"""Local exact-content duplicate analysis and explicitly requested review copies."""
from __future__ import annotations
from collections import defaultdict
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import stat
import secrets
from datetime import datetime,timezone

MAX_FILES=100_000
MAX_HASH_BYTES=50*1024**3
CHUNK=1024*1024
REPARSE=0x400

@dataclass(frozen=True)
class Candidate:
    path: Path
    relative: str
    size: int
    signature: tuple[int,int,int,int,int]

def signature(s):
    return s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns

def linked(s):
    return stat.S_ISLNK(s.st_mode) or bool(getattr(s,"st_file_attributes",0)&REPARSE)

def root_directory(root:Path) -> Path:
    root=Path(root).absolute()
    info=root.lstat()
    if linked(info) or not stat.S_ISDIR(info.st_mode):
        raise ValueError("Select a real, existing directory, not a link.")
    return root.resolve(strict=True)

def _open_candidate(candidate:Candidate):
    info=candidate.path.lstat()
    if linked(info) or not stat.S_ISREG(info.st_mode) or signature(info)!=candidate.signature:
        raise OSError("File changed.")
    fd=os.open(candidate.path,os.O_RDONLY|getattr(os,"O_BINARY",0)|getattr(os,"O_NOFOLLOW",0))
    stream=os.fdopen(fd,"rb")
    try:
        if signature(os.fstat(stream.fileno()))!=candidate.signature:
            raise OSError("File changed.")
        return stream
    except BaseException:
        stream.close()
        raise

def digest_candidate(candidate:Candidate, dest=None):
    digest=hashlib.sha256()
    count=0
    with _open_candidate(candidate) as inp:
        while True:
            block=inp.read(CHUNK)
            if not block:break
            count+=len(block)
            if count>candidate.size:raise OSError("File grew.")
            digest.update(block)
            if dest is not None:dest.write(block)
        if count!=candidate.size or signature(os.fstat(inp.fileno()))!=candidate.signature:
            raise OSError("File changed.")
    if signature(candidate.path.lstat())!=candidate.signature:
        raise OSError("File changed.")
    return digest.hexdigest()

def scan_files(root:Path,*,exclude=(),max_files=MAX_FILES,max_hash_bytes=MAX_HASH_BYTES,progress=None):
    root=root_directory(root)
    base_device=root.stat().st_dev
    excluded={Path(p).resolve() for p in exclude}
    if root in excluded:raise ValueError("Choose a folder other than the log folder.")
    buckets=defaultdict(list);seen=set();errors=[]
    metrics={"files":0,"folders":0,"logical_bytes":0,"hashed_files":0,"hashed_bytes":0,
             "hard_links_skipped":0,"links_skipped":0,"excluded_folders":0,"unreadable_or_changed":0,
             "duplicate_groups":0,"extra_copies":0,"duplicate_logical_bytes":0}
    limits=[]
    def event(stage):
        if progress:progress(stage,dict(metrics))
    def issue(rel,reason):
        metrics["unreadable_or_changed"]+=1
        if len(errors)<1000:errors.append({"relative_path":rel,"reason":reason})
    stack=[root];stop=False
    event("Enumerating selected folders")
    while stack and not stop:
        folder=stack.pop()
        try:
            info=folder.lstat()
            if linked(info) or not stat.S_ISDIR(info.st_mode):
                metrics["links_skipped"]+=1;continue
            if info.st_dev!=base_device:
                metrics["links_skipped"]+=1;continue
            if folder.resolve() in excluded:
                metrics["excluded_folders"]+=1;continue
            if metrics["folders"]>=max_files:
                limits.append("Folder count limit reached.");stop=True;break
            metrics["folders"]+=1
            with os.scandir(folder) as entries:
                for entry in entries:
                    path=Path(entry.path);rel=path.relative_to(root).as_posix()
                    try:
                        info=entry.stat(follow_symlinks=False)
                        if linked(info):
                            metrics["links_skipped"]+=1;continue
                        if stat.S_ISDIR(info.st_mode):
                            stack.append(path);continue
                        if not stat.S_ISREG(info.st_mode):continue
                        if metrics["files"]>=max_files:
                            limits.append("File count limit reached.");stop=True;break
                        metrics["files"]+=1
                        metrics["logical_bytes"]+=info.st_size
                        identity=(info.st_dev,info.st_ino)
                        if info.st_ino and identity in seen:
                            metrics["hard_links_skipped"]+=1;continue
                        if info.st_ino:seen.add(identity)
                        buckets[info.st_size].append(Candidate(path,rel,info.st_size,signature(info)))
                    except OSError:issue(rel,"Could not inspect file metadata.")
            event("Enumerating selected folders")
        except OSError:
            issue(folder.relative_to(root).as_posix(),"Could not inspect folder.")
    event("Hashing same-size candidate files")
    groups=[];internal={};budget_hit=False
    for size,items in sorted(buckets.items()):
        if len(items)<2:continue
        digests=defaultdict(list)
        for item in sorted(items,key=lambda x:x.relative):
            if metrics["hashed_bytes"]+size>max_hash_bytes:
                if not budget_hit:limits.append("SHA-256 byte budget reached.")
                budget_hit=True;break
            # Charge the full planned read even on error.
            metrics["hashed_bytes"]+=size
            try:
                digest=digest_candidate(item)
                metrics["hashed_files"]+=1
                digests[digest].append(item)
            except OSError:issue(item.relative,"Could not read stable file contents.")
            event("Hashing same-size candidate files")
        for digest,items in digests.items():
            if len(items)<2:continue
            members=sorted(items,key=lambda x:x.relative)
            groups.append({"sha256":digest,"size_bytes":size,"keep":members[0].relative,
                           "duplicates":[m.relative for m in members[1:]]})
            for m in members[1:]:internal[m.relative]=(m,digest)
            metrics["duplicate_groups"]+=1;metrics["extra_copies"]+=len(members)-1
            metrics["duplicate_logical_bytes"]+=size*(len(members)-1)
        if budget_hit:break
    groups.sort(key=lambda g:(-g["size_bytes"]*len(g["duplicates"]),g["keep"]))
    result={"schema_version":1,"mode":"file_inspector","status":"partial" if limits or metrics["unreadable_or_changed"] else "complete",
            "private_paths":True,"metrics":metrics,"groups":groups,"errors":errors,"limits":limits,
            "note":"Exact size and SHA-256 matches; logical duplicate bytes are not guaranteed disk savings. Hard links and links/reparse points are skipped. No source files were changed."}
    event("Duplicate analysis complete")
    return result,internal

def validate_destination(root:Path,destination:Path):
    root=root_directory(root);destination=Path(destination).absolute()
    if destination.is_symlink():raise ValueError("Review destination cannot be a link.")
    resolved=destination.resolve()
    if resolved==root or root in resolved.parents:
        raise ValueError("Review destination must be outside the scanned tree.")
    return resolved

def copy_review(root:Path,destination:Path,report:dict,internal:dict,progress=None):
    if report.get("status")!="complete":raise ValueError("Copy is disabled after an incomplete scan.")
    target=validate_destination(root,destination)
    target.mkdir(parents=True,exist_ok=True)
    if not target.is_dir() or linked(target.lstat()):raise ValueError("Review folder is not a real directory.")
    stamp=datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    batch=target/f"devdoctor-duplicates-{stamp}-{secrets.token_hex(4)}"
    batch.mkdir(mode=0o700,exist_ok=False)
    outcomes=[]
    for relative,(candidate,wanted) in sorted(internal.items()):
        # Candidate paths originated only from traversal of the explicitly selected tree.
        out=batch/Path(relative)
        temp=None
        try:
            if root_directory(root) not in candidate.path.resolve(strict=True).parents:
                raise OSError("Source escaped selected folder.")
            out.parent.mkdir(parents=True,exist_ok=True)
            temp=out.parent/(".devdoctor-copy-"+secrets.token_hex(8)+".tmp")
            fd=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,"wb") as stream:
                if digest_candidate(candidate,stream)!=wanted:raise OSError("Source hash changed.")
                stream.flush();os.fsync(stream.fileno())
            # Link atomically when available, otherwise exclusive-create a final copy.
            # No replacement of an existing destination path.
            try:
                os.link(temp,out)
            except OSError:
                with temp.open("rb") as src, out.open("xb") as dst:
                    try:
                        while True:
                            chunk=src.read(CHUNK)
                            if not chunk:break
                            dst.write(chunk)
                        dst.flush();os.fsync(dst.fileno())
                    except OSError:
                        try:out.unlink()
                        except OSError:pass
                        raise
            with out.open("rb") as stream:
                actual=hashlib.sha256()
                while block:=stream.read(CHUNK):actual.update(block)
            if actual.hexdigest()!=wanted:
                out.unlink();raise OSError("Copied hash mismatch.")
            outcomes.append({"relative_path":relative,"status":"copied_verified","sha256":wanted})
        except (OSError,ValueError):
            outcomes.append({"relative_path":relative,"status":"failed"})
        finally:
            if temp is not None:
                try:temp.unlink()
                except OSError:pass
        if progress:progress(len(outcomes),len(internal))
    return {"schema_version":1,"mode":"duplicate_review_copy","batch_name":batch.name,
            "status":"complete" if all(o["status"]=="copied_verified" for o in outcomes) else "partial",
            "total_requested":len(internal),"copied":sum(o["status"]=="copied_verified" for o in outcomes),
            "outcomes":outcomes,"note":"Original files were not moved or deleted. Review copies increase disk usage."}
