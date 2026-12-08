"""Trusted publisher. Run by the owner from a trusted checkout with their own
authenticated `gh`, never from a Claude analysis session.

  python3 publish.py publish ARTIFACT.json [--dry-run] [--best-effort]
  python3 publish.py reconcile OWNER/REPO N
  python3 publish.py repair OWNER/REPO N --run-id ID --confirm-stopped TEXT
        [--abandon-unresolved "I accept that a duplicate review may be posted"]
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
import uuid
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

EVENT = "COMMENT"
CAP = 5
CAP_LINE = "Review limit reached (5/5): human reconcile needed."
REPAIR_WAIT_MINUTES = 15
ABANDON_ACK = "I accept that a duplicate review may be posted"
BEST_EFFORT_WARNING = ("best-effort mode: no ledger refs, so duplicate prevention and "
                       "the 5-review cap are NOT guaranteed")


def _clean(text: str) -> str:
    return fnd.escape_markers(fnd.redact(text or ""))


def _finding_md(f: dict) -> str:
    return (f"**{f['label']}** · {f['severity']} · {_clean(f['category'])}\n\n"
            f"{_clean(f['description'])}\n\n"
            f"**Exploit scenario:** {_clean(f['exploit_scenario'])}\n\n"
            f"**Recommendation:** {_clean(f['recommendation'])}")


def build_review(art: dict, k: int, inline_ok: bool = True) -> dict:
    s = art["snapshot"]
    kept = art["findings"]
    inline, body_only = source.split_inline(kept, art["files"]) if inline_ok else ([], list(kept))
    counts = {lab: sum(1 for f in kept if f["label"] == lab) for lab in ("blocker", "should-fix", "nit")}
    parts = [f"### Security review {k}/{CAP}", ""]
    if kept:
        parts.append(", ".join(f"{n} {lab}" for lab, n in counts.items()))
    else:
        parts.append("No high-confidence security findings.")
    if body_only:
        parts += ["", "Findings outside the diff:"]
        for f in body_only:
            parts.append(f"- `{_clean(f['file'])}:{f['line']}` " + _finding_md(f).replace("\n\n", " "))
    if art.get("not_scanned"):
        parts += ["", "Not scanned (trusted configuration):"]
        parts += [f"- `{_clean(p)}`: {_clean(r)}" for p, r in sorted(art["not_scanned"].items())]
    if k == CAP:
        parts += ["", CAP_LINE]
    parts += ["", ledger.marker(art["run_id"], k), "", ledger.FOOTER]
    comments = [{"path": f["file"], "line": f["line"], "side": "RIGHT",
                 "body": _finding_md(f) + "\n\n" + ledger.FOOTER} for f in inline]
    return {"commit_id": s["head_sha"], "event": EVENT, "body": "\n".join(parts), "comments": comments}


def _publisher_id(entry: dict, runner) -> int:
    pid = entry.get("publisher_id")
    if isinstance(pid, int) and not isinstance(pid, bool):
        return pid
    return gh.api("user", runner)["id"]


def _snapshot_from_art(art: dict) -> snap.Snapshot:
    s = art["snapshot"]
    return snap.Snapshot(repo=s["repo"], pr=s["pr"], run_id=art["run_id"], head_sha=s["head_sha"],
                         base_sha=s["base_sha"], merge_base_sha=s["merge_base_sha"],
                         head_repo=s.get("head_repo", ""), state="open", changed_files=0, files=())


def _post(repo: str, pr: int, review: dict, runner) -> dict:
    return gh.api(f"repos/{repo}/pulls/{pr}/reviews", runner, method="POST", body=review)


def publish(art: dict, runner: gh.Runner = gh.default_runner, allowlist: Optional[Path] = None,
            dry_run: bool = False, best_effort: bool = False) -> dict:
    errs = art_mod.verify(art)
    if errs:
        return {"status": "invalid_artifact", "errors": errs}
    s = _snapshot_from_art(art)
    repo, pr = s.repo, s.pr
    try:
        entry = config.entry(repo, allowlist)
    except config.NotAllowed as exc:
        return {"status": "invalid_artifact", "errors": [str(exc)]}
    # Never trust security-sensitive fields from the artifact: re-derive them.
    live = snap.live_identity(s, runner)
    if live["state"] != "ok":
        return {"status": live["state"]}
    mismatch = [k for k in ("head_repo", "merge_base_sha") if live[k] != getattr(s, k)]
    if mismatch:
        return {"status": "invalid_artifact",
                "errors": [f"snapshot.{k} does not match GitHub" for k in mismatch]}
    if live["head_repo"].lower() != repo.lower() and not entry["forks"]:
        return {"status": "invalid_artifact", "errors": ["fork PRs are not allowed for this repo"]}
    if dry_run:
        return {"status": "dry_run", "review": build_review(art, 1)}
    pid = _publisher_id(entry, runner)
    if best_effort:
        return _publish_best_effort(art, s, pid, runner)

    attempt_id = uuid.uuid4().hex
    lock = ledger.acquire(repo, pr, art["run_id"], art["digest"], s.head_sha, runner,
                          s.merge_base_sha, attempt_id=attempt_id)
    if lock == "held":
        return {"status": "claimed_elsewhere"}
    if lock == "unknown":
        return {"status": "publication_unknown", "note": "lock create outcome unknown; nothing posted"}

    def done(result: dict, release: bool = True) -> dict:
        if release:
            rel = ledger.release(repo, pr, attempt_id, runner)
            if rel == "unknown":
                result = {**result, "status": "publication_unknown" if result["status"].startswith("completed") else result["status"],
                          "note": "lock delete outcome unknown"}
            result["lock_release"] = rel
        return result

    rec_status, recs = ledger.records(repo, pr, pid, runner)
    if rec_status != "ok":
        return done({"status": "needs_reconciliation"})
    if any(r.get("head_sha") == s.head_sha and r.get("merge_base_sha") == s.merge_base_sha for r in recs):
        return done({"status": "already_reviewed"})
    if len(recs) >= CAP:
        return done({"status": "cap_reached"})
    state = snap.current_state(s, runner)
    if state != "ok":
        return done({"status": state})
    k = len(recs) + 1
    review = build_review(art, k)
    try:
        created = _post(repo, pr, review, runner)
    except gh.AmbiguousError:
        return done({"status": "publication_unknown", "k": k,
                     "note": "POST outcome unknown; lock kept; run reconcile"}, release=False)
    except gh.GhError as exc:
        msg = exc.message.lower()
        if exc.status == 422 and not re.search(r"rate limit|abuse|secondary", msg) and \
                re.search(r"line|position|path|pull_request_review_thread", msg):
            review = build_review(art, k, inline_ok=False)
            try:
                created = _post(repo, pr, review, runner)
            except gh.AmbiguousError:
                return done({"status": "publication_unknown", "k": k}, release=False)
            except gh.GhError as exc2:
                return done({"status": "failed", "error": f"HTTP {exc2.status}"})
        else:
            return done({"status": "failed", "error": f"HTTP {exc.status}"})
    rec = {"run_id": art["run_id"], "digest": art["digest"], "review_id": created["id"],
           "head_sha": s.head_sha, "merge_base_sha": s.merge_base_sha, "k": k}
    if ledger.write_record(repo, pr, k, rec, runner) != "ok":
        return done({"status": "publication_unknown", "k": k, "review_id": created["id"],
                     "note": "review posted but record write unknown; lock kept"}, release=False)
    status = "completed_with_findings" if art["findings"] else "completed_clean"
    return done({"status": status, "k": k, "review_id": created["id"],
                 "review_url": created.get("html_url")})


def _publish_best_effort(art: dict, s: snap.Snapshot, pid: int, runner) -> dict:
    reviews = gh.paged(f"repos/{s.repo}/pulls/{s.pr}/reviews", runner)
    mine = [rv for rv in reviews if (rv.get("user") or {}).get("id") == pid
            and ledger.MARKER_RE.search(rv.get("body") or "")]
    if any(rv.get("commit_id") == s.head_sha for rv in mine):
        return {"status": "already_reviewed", "warning": BEST_EFFORT_WARNING}
    if len(mine) >= CAP:
        return {"status": "cap_reached", "warning": BEST_EFFORT_WARNING}
    k = len(mine) + 1
    try:
        created = _post(s.repo, s.pr, build_review(art, k), runner)
    except gh.AmbiguousError:
        return {"status": "publication_unknown", "warning": BEST_EFFORT_WARNING}
    except gh.GhError as exc:
        return {"status": "failed", "error": f"HTTP {exc.status}", "warning": BEST_EFFORT_WARNING}
    return {"status": "completed_with_findings" if art["findings"] else "completed_clean",
            "k": k, "review_id": created["id"], "warning": BEST_EFFORT_WARNING}


def repair(repo: str, pr: int, run_id: str, confirm_stopped: str,
           runner: gh.Runner = gh.default_runner, allowlist: Optional[Path] = None,
           now: Optional[float] = None, wait_minutes: int = REPAIR_WAIT_MINUTES,
           abandon_ack: Optional[str] = None) -> dict:
    """Supervised recovery of a lock left by `run_id`.

    Releases the lock only when the outcome is established: a valid review for
    the run exists on the commit the lock recorded (its record is written
    first). If no such review is visible, the POST may still land, so the lock
    is kept unless the owner passes `abandon_ack` == ABANDON_ACK, accepting
    that a duplicate review may be posted."""
    if not confirm_stopped or not confirm_stopped.strip():
        return {"status": "refused", "reason": "--confirm-stopped is required"}
    if abandon_ack is not None and abandon_ack != ABANDON_ACK:
        return {"status": "refused", "reason": f"--abandon-unresolved must be exactly: {ABANDON_ACK}"}
    entry = config.entry(repo, allowlist)
    pid = _publisher_id(entry, runner)
    lock = ledger.owner(repo, pr, runner)
    if lock is None:
        return {"status": "nothing_to_repair"}
    if lock.get("run_id") != run_id:
        return {"status": "refused", "reason": "lock belongs to another run"}
    age_min = ((now or time.time()) - int(lock.get("created_at", 0))) / 60
    if age_min < wait_minutes:
        return {"status": "refused", "reason": f"lock is {age_min:.0f} min old; wait {wait_minutes} min"}
    attempt_id = lock.get("attempt_id", "")
    rec_status, recs = ledger.records(repo, pr, pid, runner)
    review = ledger.find_review_for_run(repo, pr, run_id, pid, runner)
    if review is None:
        if abandon_ack != ABANDON_ACK:
            return {"status": "publication_unknown",
                    "reason": "no review for this run is visible; the original POST may still land. "
                              "Lock kept. Re-run later, or pass --abandon-unresolved to accept duplicate risk."}
        rel = ledger.release(repo, pr, attempt_id, runner)
        return {"status": "abandoned" if rel == "ok" else "publication_unknown",
                "actions": [f"lock release: {rel}"], "warning": "duplicate review risk accepted by owner"}
    if review.get("commit_id") != lock.get("head_sha"):
        return {"status": "needs_reconciliation",
                "reason": "review commit does not match the commit recorded in the lock; lock kept"}
    actions = []
    if not any(r.get("run_id") == run_id for r in recs):
        if rec_status != "ok":
            return {"status": "needs_reconciliation", "reason": "existing records are inconsistent; lock kept"}
        k = int(ledger.MARKER_RE.findall(review["body"])[-1][1])
        if k != len(recs) + 1:
            return {"status": "refused", "reason": f"review number {k} does not follow {len(recs)} records"}
        rec = {"run_id": run_id, "digest": lock.get("digest"), "review_id": review["id"],
               "head_sha": lock.get("head_sha"), "merge_base_sha": lock.get("merge_base_sha"), "k": k}
        if ledger.write_record(repo, pr, k, rec, runner) != "ok":
            return {"status": "publication_unknown", "reason": "record write unknown; lock kept"}
        actions.append(f"wrote record-{k}")
    rel = ledger.release(repo, pr, attempt_id, runner)
    actions.append(f"lock release: {rel}")
    return {"status": "repaired" if rel == "ok" else "publication_unknown", "actions": actions}


def main(argv=None, runner: gh.Runner = gh.default_runner) -> int:
    ap = argparse.ArgumentParser(prog="publish.py")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("publish")
    p.add_argument("artifact")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--best-effort", action="store_true")
    r = sub.add_parser("reconcile")
    r.add_argument("repo")
    r.add_argument("pr", type=int)
    q = sub.add_parser("repair")
    q.add_argument("repo")
    q.add_argument("pr", type=int)
    q.add_argument("--run-id", required=True)
    q.add_argument("--confirm-stopped", required=True)
    q.add_argument("--abandon-unresolved", default=None,
                   help=f"exact text: {ABANDON_ACK!r}")
    a = ap.parse_args(argv)
    if a.cmd == "publish":
        art = json.loads(Path(a.artifact).read_text())
        res = publish(art, runner, dry_run=a.dry_run, best_effort=a.best_effort)
        if a.best_effort:
            print("WARNING: " + BEST_EFFORT_WARNING, file=sys.stderr)
    elif a.cmd == "reconcile":
        entry = config.entry(a.repo)
        res = ledger.reconcile(a.repo, a.pr, _publisher_id(entry, runner), runner)
    else:
        res = repair(a.repo, a.pr, a.run_id, a.confirm_stopped, runner,
                     abandon_ack=a.abandon_unresolved)
    print(json.dumps(res, indent=2, default=str))
    st = res.get("status", "")
    return 0 if st.startswith("completed") or st in ("dry_run", "repaired", "abandoned") or a.cmd == "reconcile" else \
        5 if st == "publication_unknown" else 3


if __name__ == "__main__":
    sys.exit(main())
