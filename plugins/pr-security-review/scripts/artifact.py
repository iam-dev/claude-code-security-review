"""Review artifact: the only thing analysis hands to the trusted publisher.

The digest detects accidental change only. The publisher's authority comes
from re-validating every field and re-deriving the snapshot's security-relevant
fields from GitHub. No raw diff text is exported: only commentable line numbers.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from typing import List

import findings as fnd
import source

VERSION = 1
PUBLISHABLE = ("ready_with_findings", "ready_clean")
_SHA = re.compile(r"[0-9a-f]{40}")


def _canonical(obj: dict) -> bytes:
    body = {k: v for k, v in obj.items() if k != "digest"}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def build(snapshot: dict, kept: List[dict], not_scanned: dict, status: str,
          run_id: str) -> dict:
    keep_keys = ("file", "line", "severity", "category", "description",
                 "exploit_scenario", "recommendation", "confidence", "title",
                 "label", "verifier_confidence")
    art = {
        "version": VERSION,
        "run_id": run_id,
        "status": status,
        "snapshot": {k: snapshot[k] for k in ("repo", "pr", "head_sha", "base_sha",
                                               "merge_base_sha", "head_repo")},
        "files": [{"filename": f["filename"], "status": f.get("status"),
                   "commentable": sorted(source.commentable_lines(f.get("patch")))}
                  for f in snapshot["files"]],
        "findings": [{k: f[k] for k in keep_keys if k in f} for f in kept],
        "not_scanned": dict(not_scanned),
        "created_at": int(time.time()),
    }
    art["digest"] = hashlib.sha256(_canonical(art)).hexdigest()
    return art


def verify(art: dict) -> List[str]:
    errs: List[str] = []
    if not isinstance(art, dict):
        return ["artifact is not an object"]
    if art.get("version") != VERSION:
        errs.append("unsupported artifact version")
    if art.get("digest") != hashlib.sha256(_canonical(art)).hexdigest():
        errs.append("digest mismatch")
    if art.get("status") not in PUBLISHABLE:
        errs.append(f"status {art.get('status')!r} is not publishable")
    s = art.get("snapshot") or {}
    for k in ("head_sha", "base_sha", "merge_base_sha"):
        if not isinstance(s.get(k), str) or not _SHA.fullmatch(s[k]):
            errs.append(f"snapshot.{k} is not a commit SHA")
    if not isinstance(s.get("repo"), str) or not re.fullmatch(r"[\w.-]+/[\w.-]+", s.get("repo", "")):
        errs.append("snapshot.repo invalid")
    if not isinstance(s.get("pr"), int) or isinstance(s.get("pr"), bool) or s.get("pr", 0) < 1:
        errs.append("snapshot.pr invalid")
    if not isinstance(art.get("run_id"), str) or not re.fullmatch(r"[0-9a-f]{32}", art.get("run_id", "")):
        errs.append("run_id invalid")
    fs = art.get("findings")
    if not isinstance(fs, list):
        errs.append("findings must be a list")
        fs = []
    for i, f in enumerate(fs):
        for e in fnd.validate_finding(f):
            errs.append(f"finding {i}: {e}")
        if not isinstance(f, dict):
            continue
        if f.get("label") != fnd.LABELS.get(f.get("severity")):
            errs.append(f"finding {i}: label does not match severity")
        c = f.get("confidence")
        if isinstance(c, (int, float)) and not isinstance(c, bool) and c < fnd.SCAN_MIN_CONFIDENCE:
            errs.append(f"finding {i}: scan confidence below {fnd.SCAN_MIN_CONFIDENCE}")
        vc = f.get("verifier_confidence")
        if not isinstance(vc, int) or isinstance(vc, bool) or not fnd.VERIFY_MIN_CONFIDENCE <= vc <= 10:
            errs.append(f"finding {i}: verifier_confidence must be an integer "
                        f"{fnd.VERIFY_MIN_CONFIDENCE}-10")
    if art.get("status") == "ready_clean" and fs:
        errs.append("ready_clean artifact has findings")
    if art.get("status") == "ready_with_findings" and not fs:
        errs.append("ready_with_findings artifact has no findings")
    files = art.get("files")
    if not isinstance(files, list) or not all(
            isinstance(x, dict) and isinstance(x.get("filename"), str) and "patch" not in x
            and isinstance(x.get("commentable"), list)
            and all(isinstance(n, int) and not isinstance(n, bool) for n in x["commentable"])
            for x in files):
        errs.append("files must list filename, status and commentable line numbers only")
    if not isinstance(art.get("not_scanned"), dict):
        errs.append("not_scanned must be an object")
    return errs
