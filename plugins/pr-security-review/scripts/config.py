"""Trusted configuration. Nothing here is ever read from a PR head.

The allowlist lives on the owner's machine (or the reviewer environment):
  $PR_SECURITY_REVIEW_ALLOWLIST or ~/.config/pr-security-review/allowlist.json
  {"repos": {"owner/repo": {"forks": false, "exclude_dirs": [],
                            "generated_globs": [], "publisher_id": 123}}}
A repo may add `.github/pr-security-review.json` with the same exclusion keys;
it is read at the merge-base SHA (already merged, so trusted) and can only add
exclusions, never enable forks or change the publisher.
"""
from __future__ import annotations

import base64
import json
import os
from pathlib import Path
from typing import Optional

import gh

REPO_CONFIG_PATH = ".github/pr-security-review.json"
ENTRY_DEFAULTS = {"forks": False, "exclude_dirs": [], "generated_globs": [], "publisher_id": None}


class NotAllowed(Exception):
    pass


def allowlist_path() -> Path:
    env = os.environ.get("PR_SECURITY_REVIEW_ALLOWLIST")
    return Path(env) if env else Path.home() / ".config" / "pr-security-review" / "allowlist.json"


def load_allowlist(path: Optional[Path] = None) -> dict:
    p = path or allowlist_path()
    if not p.exists():
        raise NotAllowed(f"no allowlist at {p}")
    data = json.loads(p.read_text())
    repos = data.get("repos")
    if not isinstance(repos, dict):
        raise NotAllowed("allowlist has no 'repos' object")
    return repos


def entry(repo: str, path: Optional[Path] = None) -> dict:
    repos = load_allowlist(path)
    key = next((k for k in repos if k.lower() == repo.lower()), None)
    if key is None:
        raise NotAllowed(f"{repo} is not in the allowlist")
    e = {**ENTRY_DEFAULTS, **repos[key]}
    if not isinstance(e["forks"], bool):
        raise NotAllowed("'forks' must be a boolean")
    for k in ("exclude_dirs", "generated_globs"):
        if not isinstance(e[k], list) or not all(isinstance(x, str) for x in e[k]):
            raise NotAllowed(f"'{k}' must be a list of strings")
    return e


def repo_config(repo: str, merge_base_sha: str, runner: gh.Runner) -> dict:
    """Optional exclusions committed in the repo, read at the merge base."""
    try:
        obj = gh.api(f"repos/{repo}/contents/{REPO_CONFIG_PATH}?ref={merge_base_sha}", runner)
    except gh.GhError as exc:
        if exc.status == 404:
            return {}
        raise
    raw = base64.b64decode(obj.get("content", "")).decode("utf-8")
    data = json.loads(raw)
    out = {}
    for k in ("exclude_dirs", "generated_globs"):
        v = data.get(k, [])
        if isinstance(v, list) and all(isinstance(x, str) for x in v):
            out[k] = v
    return out


def merged(e: dict, rc: dict) -> dict:
    return {**e,
            "exclude_dirs": sorted(set(e["exclude_dirs"]) | set(rc.get("exclude_dirs", []))),
            "generated_globs": sorted(set(e["generated_globs"]) | set(rc.get("generated_globs", [])))}
