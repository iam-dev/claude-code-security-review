"""Analysis CLI. Makes GET requests only: it cannot publish.

  python3 run.py prepare OWNER/REPO N
  python3 run.py list-findings RUN_DIR
  python3 run.py finalize RUN_DIR

Output layout under RUN_DIR (root: $PR_SECURITY_REVIEW_ROOT or /tmp/pr-security-review):
  run.json (read-only), head/, base/, out/scanner/scan.json,
  out/verifier-<i>/verdict.json, artifact.json, outcome.json
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))

import artifact as art_mod  # noqa: E402
import config  # noqa: E402
import findings as fnd  # noqa: E402
import gh  # noqa: E402
import ledger  # noqa: E402
import snapshot as snap  # noqa: E402
import source  # noqa: E402

MAX_FINDINGS = 30
MAX_SCAN_BYTES = 256 * 1024
MAX_VERDICT_BYTES = 16 * 1024


def root() -> Path:
    return Path(os.environ.get("PR_SECURITY_REVIEW_ROOT", "/tmp/pr-security-review"))


class RunError(Exception):
    pass


def _emit(obj: dict) -> None:
    print(json.dumps(obj, indent=2))


def _run_dir(arg: str) -> Path:
    d = Path(arg).resolve()
    if d.parent != root().resolve() or not re.fullmatch(r"[0-9a-f]{32}", d.name):
        raise RunError("run dir is not a run created by prepare")
    meta = json.loads((d / "run.json").read_text())
    if meta.get("run_id") != d.name:
        raise RunError("run.json does not belong to this run dir")
    return d


def prepare(repo: str, pr: int, runner: gh.Runner = gh.default_runner,
            allowlist: Optional[Path] = None) -> dict:
    try:
        entry = config.entry(repo, allowlist)
    except config.NotAllowed as exc:
        return {"status": "not_allowed", "reason": str(exc)}
    try:
        s = snap.take(repo, pr, runner)
    except snap.SnapshotError as exc:
        return {"status": "incomplete", "reason": str(exc)}
    if s.state != "open":
        return {"status": "pr_closed"}
    if snap.is_fork(s) and not entry["forks"]:
        return {"status": "fork_not_allowed"}
    pid = entry.get("publisher_id")
    if isinstance(pid, int):
        try:
            st, recs = ledger.records(repo, pr, pid, runner)
            if st == "ok" and any(r.get("head_sha") == s.head_sha and
                                  r.get("merge_base_sha") == s.merge_base_sha for r in recs):
                return {"status": "already_reviewed"}
        except (gh.GhError, gh.AmbiguousError):
            pass  # advisory only
    cfg = config.merged(entry, config.repo_config(repo, s.merge_base_sha, runner))
    d = root() / s.run_id
    (d / "out" / "scanner").mkdir(parents=True)
    try:
        head_cov = source.fetch(repo, s.head_sha, d / "head", runner)
        base_cov = source.fetch(repo, s.merge_base_sha, d / "base", runner)
    except source.SourceError as exc:
        return {"status": "incomplete", "reason": str(exc), "run_dir": str(d)}
    si = source.build_scan_input(list(s.files), d / "head", head_cov, cfg, d / "base", base_cov)
    meta = {"run_id": s.run_id, "created_at": int(time.time()), "snapshot": s.to_dict(),
            "exclude_dirs": cfg["exclude_dirs"], "scan_input": si}
    (d / "run.json").write_text(json.dumps(meta, indent=2))
    os.chmod(d / "run.json", 0o444)
    status = {"ok": "ok"}.get(si["status"], si["status"])
    return {"status": status, "run_dir": str(d), "mode": si["mode"],
            "expected_files": len(si["expected_files"]), "problems": si["problems"]}


def _load_json(path: Path, limit: int):
    if not path.is_file():
        raise RunError(f"missing {path.name}")
    if path.stat().st_size > limit:
        raise RunError(f"{path.name} exceeds {limit} bytes")
    return json.loads(path.read_text())


def _scan(d: Path, meta: dict):
    raw = _load_json(d / "out" / "scanner" / "scan.json", MAX_SCAN_BYTES)
    found, errors = fnd.validate_scan(raw, meta["scan_input"]["expected_files"])
    if len(found) > MAX_FINDINGS:
        errors.append(f"more than {MAX_FINDINGS} findings")
    si = meta["scan_input"]
    deleted = set(si.get("deleted_files", []))
    for i, f in enumerate(found):
        if f["file"] in deleted:
            p = d / "base" / si.get("base_renamed", {}).get(f["file"], f["file"])
        else:
            p = d / "head" / si.get("renamed", {}).get(f["file"], f["file"])
        try:
            lines = p.read_text(errors="replace").split("\n")
            line_text = lines[f["line"] - 1] if f["line"] <= len(lines) else ""
        except OSError:
            line_text = ""
        if fnd.quotes_line_secret(f, line_text):
            errors.append(f"finding {i}: reproduces a secret value from the source line")
    return found, errors


def list_findings(run_dir: str) -> dict:
    d = _run_dir(run_dir)
    meta = json.loads((d / "run.json").read_text())
    try:
        found, errors = _scan(d, meta)
    except (RunError, ValueError) as exc:
        return {"status": "incomplete", "count": 0, "indices": [], "reason": str(exc)}
    if errors:
        return {"status": "incomplete", "count": 0, "indices": [], "errors": len(errors)}
    for i, f in enumerate(found):
        vd = d / "out" / f"verifier-{i}"
        vd.mkdir(exist_ok=True)
        (vd / "finding.json").write_text(json.dumps(
            {"index": i, "finding_sha256": fnd.finding_digest(f), "finding": f}, indent=2))
    return {"status": "ok", "count": len(found), "indices": list(range(len(found)))}


def finalize(run_dir: str) -> dict:
    d = _run_dir(run_dir)
    meta = json.loads((d / "run.json").read_text())
    s = meta["snapshot"]
    outcome = {"run_id": meta["run_id"], "repo": s["repo"], "pr": s["pr"],
               "head_sha": s["head_sha"], "merge_base_sha": s["merge_base_sha"]}
    si = meta["scan_input"]
    if si["status"] != "ok":
        status, kept = si["status"], []
    else:
        try:
            found, errors = _scan(d, meta)
        except (RunError, ValueError):
            found, errors = [], ["scan output unreadable"]
        if errors:
            status, kept = "incomplete", []
        else:
            verdicts = []
            for i in range(len(found)):
                try:
                    v, _err = fnd.validate_verdict(_load_json(d / "out" / f"verifier-{i}" / "verdict.json",
                                                              MAX_VERDICT_BYTES))
                except (RunError, ValueError):
                    v = None
                # a verdict counts only for the exact finding it was given
                if v is not None and v.get("finding_sha256") != fnd.finding_digest(found[i]):
                    v = None
                verdicts.append(v)
            kept, _excluded, status = fnd.apply(found, verdicts, meta.get("exclude_dirs", []))
    a = art_mod.build(s, kept, si.get("not_scanned", {}), status, meta["run_id"])
    (d / "artifact.json").write_text(json.dumps(a, indent=2))
    counts = {lab: sum(1 for f in kept if f["label"] == lab) for lab in ("blocker", "should-fix", "nit")}
    outcome.update({"status": status, "counts": counts, "artifact": str(d / "artifact.json"),
                    "digest": a["digest"]})
    (d / "outcome.json").write_text(json.dumps(outcome, indent=2))
    return outcome


def main(argv=None, runner: gh.Runner = gh.default_runner) -> int:
    ap = argparse.ArgumentParser(prog="run.py")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("prepare")
    p.add_argument("repo")
    p.add_argument("pr", type=int)
    sub.add_parser("list-findings").add_argument("run_dir")
    sub.add_parser("finalize").add_argument("run_dir")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "prepare":
            res = prepare(a.repo, a.pr, runner)
        elif a.cmd == "list-findings":
            res = list_findings(a.run_dir)
        else:
            res = finalize(a.run_dir)
    except RunError as exc:
        res = {"status": "failed", "reason": str(exc)}
    _emit(res)
    st = res.get("status")
    return 0 if st in ("ok", "ready_with_findings", "ready_clean") else \
        4 if st in ("incomplete", "failed") else 3


if __name__ == "__main__":
    sys.exit(main())
