"""Bounded, safe acquisition of PR source as inert data, plus coverage and
diff mapping. Nothing extracted here is ever executed or used as config."""
from __future__ import annotations

import fnmatch
import io
import os
import re
import tarfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Dict, List, Optional, Tuple

import gh

MAX_TARBALL_BYTES = 200 * 1024 * 1024
MAX_EXTRACTED_BYTES = 500 * 1024 * 1024
MAX_MEMBERS = 50_000
MAX_FILE_BYTES = 10 * 1024 * 1024
MAX_DIFF_BYTES = 400_000
NEUTRALIZE = ("CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", ".claude", ".mcp.json", ".cursor")
NEUTRALIZE_PATHS = (".github/copilot-instructions.md",)
SUFFIX = ".untrusted"


class SourceError(Exception):
    pass


@dataclass
class Coverage:
    skipped: Dict[str, str] = field(default_factory=dict)   # repo path -> reason
    renamed: Dict[str, str] = field(default_factory=dict)   # repo path -> stored path
    files: int = 0
    bytes: int = 0


def _neutralize(rel: str) -> str:
    if rel in NEUTRALIZE_PATHS:
        return rel + SUFFIX
    parts = rel.split("/")
    return "/".join(p + SUFFIX if p in NEUTRALIZE else p for p in parts)


def _clean(name: str) -> Optional[str]:
    """Strip GitHub's top-level folder; None if the name is unsafe."""
    if name.startswith("/") or "\\" in name:
        return None
    parts = PurePosixPath(name).parts
    if any(p == ".." for p in parts):
        return None
    if len(parts) < 2:
        return ""          # the top-level folder itself
    return "/".join(parts[1:])


def safe_extract(tar_bytes: bytes, dest: Path) -> Coverage:
    if len(tar_bytes) > MAX_TARBALL_BYTES:
        raise SourceError("tarball larger than limit")
    cov = Coverage()
    seen: Dict[str, str] = {}
    dest.mkdir(parents=True, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:*") as tf:
        for count, m in enumerate(tf, start=1):
            if count > MAX_MEMBERS:
                raise SourceError("too many archive members")
            rel = _clean(m.name)
            if rel is None:
                cov.skipped[m.name] = "traversal"
                continue
            if rel == "" or m.isdir():
                continue
            if m.issym():
                cov.skipped[rel] = "symlink"
                continue
            if m.islnk():
                cov.skipped[rel] = "hardlink"
                continue
            if not m.isfile():
                cov.skipped[rel] = "device"
                continue
            if m.size > MAX_FILE_BYTES:
                cov.skipped[rel] = "oversized"
                continue
            stored = _neutralize(rel)
            key = stored.lower()
            if key in seen:
                raise SourceError(f"path collision: {rel} and {seen[key]}")
            seen[key] = rel
            if stored != rel:
                cov.renamed[rel] = stored
            cov.bytes += m.size
            if cov.bytes > MAX_EXTRACTED_BYTES:
                raise SourceError("extracted size larger than limit")
            target = dest / stored
            if not str(target.resolve()).startswith(str(dest.resolve()) + os.sep):
                cov.skipped[rel] = "traversal"
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            src = tf.extractfile(m)
            with open(target, "wb") as out:
                while True:
                    chunk = src.read(1 << 20)
                    if not chunk:
                        break
                    out.write(chunk)
            os.chmod(target, 0o444)
            cov.files += 1
    return cov


def fetch(repo: str, sha: str, dest: Path, runner: gh.Runner) -> Coverage:
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise SourceError("refusing to fetch by anything but a full commit SHA")
    data = gh.api(f"repos/{repo}/tarball/{sha}", runner, raw=True)
    return safe_extract(data, dest)


def _excluded(path: str, cfg: dict) -> Optional[str]:
    for d in cfg.get("exclude_dirs", []):
        d = d.strip().strip("/")
        if d and (path == d or path.startswith(d + "/")):
            return "excluded directory (trusted config)"
    for g in cfg.get("generated_globs", []):
        if fnmatch.fnmatch(path, g):
            return "generated (trusted config)"
    return None


def _available(path: str, root: Optional[Path], cov: Optional[Coverage], which: str) -> Optional[str]:
    """None if `path` was extracted under `root`, else the reason it is not."""
    if root is None or cov is None:
        return f"{which} snapshot not available"
    if path in cov.skipped:
        return f"{which}: {cov.skipped[path]}"
    if not (root / cov.renamed.get(path, path)).is_file():
        return f"{which}: missing from snapshot"
    return None


# Which snapshots a file needs, by GitHub file status.
_NEEDS = {"added": (True, False), "removed": (False, True), "modified": (True, True),
          "changed": (True, True), "renamed": (True, True), "copied": (True, True),
          "unchanged": (True, True)}


def build_scan_input(files: List[dict], head_dir: Path, head_cov: Coverage, cfg: dict,
                     base_dir: Optional[Path] = None, base_cov: Optional[Coverage] = None) -> dict:
    """Decide what the scanner must cover. Untrusted in-file markers such as
    '@generated' never exclude a file; only trusted config does.

    Every changed file, deleted ones included, is in the required coverage.
    Each file must be present in the snapshot(s) its change needs: head for
    added, merge base for removed, both for modified/renamed (renamed and
    copied files at their previous path in the merge base). Anything missing
    makes the run incomplete."""
    expected: List[str] = []
    deleted: List[str] = []
    disclosed: Dict[str, str] = {}
    problems: Dict[str, str] = {}
    patches: List[str] = []
    to_read: List[str] = []
    base_to_read: List[str] = []
    for f in files:
        path = f["filename"]
        status = f.get("status") or "modified"
        reason = _excluded(path, cfg)
        if reason:
            disclosed[path] = reason
            continue
        need_head, need_base = _NEEDS.get(status, (True, True))
        old = f.get("previous_filename") or path
        why = (_available(path, head_dir, head_cov, "head") if need_head else None) or \
              (_available(old, base_dir, base_cov, "merge base") if need_base else None)
        if why:
            problems[path] = why
            continue
        expected.append(path)
        if status == "removed":
            deleted.append(path)
        if f.get("patch"):
            new = "/dev/null" if status == "removed" else f"b/{path}"
            src = "/dev/null" if status == "added" else f"a/{old}"
            patches.append(f"--- {src}\n+++ {new}\n{f['patch']}\n")
        elif status == "removed":
            base_to_read.append(old)
        else:
            to_read.append(path)
    diff = "".join(patches)
    mode = "inline"
    if len(diff.encode()) > MAX_DIFF_BYTES:
        mode, diff = "files-only", ""
        to_read = [p for p in expected if p not in deleted]
        base_to_read = list(deleted)
    if problems:
        status = "incomplete"
    elif not expected:
        status = "no_eligible_files"
    else:
        status = "ok"
    return {"status": status, "mode": mode, "diff": diff, "files_to_read": to_read,
            "base_files_to_read": base_to_read, "deleted_files": deleted,
            "expected_files": expected, "not_scanned": disclosed, "problems": problems,
            "renamed": head_cov.renamed, "base_renamed": (base_cov.renamed if base_cov else {})}


_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def commentable_lines(patch: Optional[str]) -> set:
    lines: set = set()
    if not patch:
        return lines
    right = None
    for row in patch.split("\n"):
        m = _HUNK.match(row)
        if m:
            right = int(m.group(1))
            continue
        if right is None or row.startswith("\\"):
            continue
        if row.startswith("-"):
            continue
        if row.startswith("+") or row.startswith(" ") or row == "":
            if row == "":
                continue
            lines.add(right)
            right += 1
    return lines


def split_inline(findings: List[dict], files: List[dict]) -> Tuple[List[dict], List[dict]]:
    by_name = {f["filename"]: f for f in files}
    inline, body = [], []
    for f in findings:
        meta = by_name.get(f["file"])
        lines = set(meta["commentable"]) if meta and "commentable" in meta else \
            commentable_lines((meta or {}).get("patch"))
        if meta and meta.get("status") != "removed" and f["line"] in lines:
            inline.append(f)
        else:
            body.append(f)
    return inline, body
