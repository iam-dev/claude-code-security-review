"""Immutable PR snapshot with a complete file inventory.

compare/{base}...{head} is used ONLY for the merge-base SHA: its file list is
capped at 300 by GitHub. The inventory comes from the paginated PR files
endpoint (max 3,000) and must match the PR's own changed_files count.
"""
from __future__ import annotations

import uuid
from dataclasses import asdict, dataclass, field
from typing import Optional

import gh

MAX_PR_FILES = 3000


class SnapshotError(Exception):
    pass


@dataclass(frozen=True)
class Snapshot:
    repo: str
    pr: int
    run_id: str
    head_sha: str
    base_sha: str
    merge_base_sha: str
    head_repo: str
    state: str
    changed_files: int
    files: tuple = field(default_factory=tuple)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["files"] = [dict(f) for f in self.files]
        return d

    @staticmethod
    def from_dict(d: dict) -> "Snapshot":
        return Snapshot(**{**d, "files": tuple(d["files"])})


def _pr(repo: str, pr: int, runner) -> dict:
    return gh.api(f"repos/{repo}/pulls/{pr}", runner)


def take(repo: str, pr: int, runner: gh.Runner = gh.default_runner,
         run_id: Optional[str] = None) -> Snapshot:
    first = _pr(repo, pr, runner)
    head, base = first["head"]["sha"], first["base"]["sha"]
    changed = int(first["changed_files"])
    if changed > MAX_PR_FILES:
        raise SnapshotError("incomplete-inventory: more than 3000 changed files")
    cmp = gh.api(f"repos/{repo}/compare/{base}...{head}", runner)
    merge_base = cmp["merge_base_commit"]["sha"]
    files = gh.paged(f"repos/{repo}/pulls/{pr}/files", runner)
    if len(files) != changed:
        raise SnapshotError(f"incomplete-inventory: got {len(files)} of {changed} files")
    second = _pr(repo, pr, runner)
    if second["head"]["sha"] != head or second["base"]["sha"] != base:
        raise SnapshotError("moved")
    keep = ("filename", "status", "patch", "previous_filename", "additions", "deletions")
    return Snapshot(
        repo=repo, pr=pr, run_id=run_id or uuid.uuid4().hex,
        head_sha=head, base_sha=base, merge_base_sha=merge_base,
        head_repo=(first["head"].get("repo") or {}).get("full_name") or "",
        state=first["state"], changed_files=changed,
        files=tuple({k: f.get(k) for k in keep} for f in files))


def current_state(s: Snapshot, runner: gh.Runner) -> str:
    """'ok', 'stale_snapshot' or 'pr_closed'."""
    now = _pr(s.repo, s.pr, runner)
    if now["state"] != "open":
        return "pr_closed"
    if now["head"]["sha"] != s.head_sha or now["base"]["sha"] != s.base_sha:
        return "stale_snapshot"
    return "ok"


def is_fork(s: Snapshot) -> bool:
    return s.head_repo.lower() != s.repo.lower()


def live_identity(s: Snapshot, runner: gh.Runner) -> dict:
    """Security-sensitive snapshot fields read fresh from GitHub, for the
    trusted publisher to compare against an artifact. Never trusts `s` beyond
    repo, pr and the SHAs it asks about."""
    now = _pr(s.repo, s.pr, runner)
    if now["state"] != "open":
        return {"state": "pr_closed"}
    if now["head"]["sha"] != s.head_sha or now["base"]["sha"] != s.base_sha:
        return {"state": "stale_snapshot"}
    cmp = gh.api(f"repos/{s.repo}/compare/{s.base_sha}...{s.head_sha}", runner)
    return {"state": "ok",
            "head_repo": (now["head"].get("repo") or {}).get("full_name") or "",
            "merge_base_sha": cmp["merge_base_commit"]["sha"]}
