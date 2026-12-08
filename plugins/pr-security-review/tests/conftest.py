"""Test helpers: puts scripts/ on sys.path and provides FakeGitHub, an
in-memory, thread-safe double for the REST calls the plugin makes."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import re
import sys
import tarfile
import threading
from pathlib import Path
from typing import Callable, Dict, List, Optional

import pytest

PLUGIN = Path(__file__).resolve().parents[1]
REPO_ROOT = PLUGIN.parents[1]
sys.path.insert(0, str(PLUGIN / "scripts"))

import gh  # noqa: E402

REPO = "iam-dev/pilot"
PUBLISHER = 30754770


def sha(n: int) -> str:
    return hashlib.sha1(str(n).encode()).hexdigest()


HEAD, BASE, MBASE = sha(1), sha(2), sha(3)


def make_tar(files: Dict[str, bytes], top: str = "iam-dev-pilot-abc", extra: Optional[Callable] = None) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in files.items():
            ti = tarfile.TarInfo(f"{top}/{name}")
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
        if extra:
            extra(tf, top)
    return buf.getvalue()


class FakeGitHub:
    def __init__(self, n_files: int = 1, patch: str = "@@ -0,0 +1,3 @@\n+a\n+b\n+c"):
        self.lock = threading.RLock()
        self.calls: List[tuple] = []
        self.pr = {"number": 7, "state": "open", "changed_files": n_files,
                   "head": {"sha": HEAD, "repo": {"full_name": REPO}},
                   "base": {"sha": BASE}}
        self.files = [{"filename": f"src/f{i}.py", "status": "modified", "patch": patch,
                       "additions": 3, "deletions": 0} for i in range(n_files)]
        self.merge_base = MBASE
        self.reviews: List[dict] = []
        self.refs: Dict[str, str] = {}
        self.tags: Dict[str, dict] = {}
        self.tarballs: Dict[str, bytes] = {}
        self.contents: Dict[str, str] = {}
        self.user_id = PUBLISHER
        self.pr_reads = 0
        self.on_pr_read: Optional[Callable[[int], None]] = None
        self.review_post_effects: List[str] = []   # per POST: ok | timeout_stored | timeout_delayed | 422_line | 422_rate
        self.pending: List[tuple] = []             # (gets_remaining, review)
        self.ref_effects: Dict[str, List[str]] = {}  # "create:<suffix>" / "delete:<suffix>" -> effects
        self._next = 1000

    # -- helpers ---------------------------------------------------------
    def count(self, method: str, frag: str) -> int:
        return sum(1 for m, p in self.calls if m == method and frag in p)

    def writes(self) -> List[tuple]:
        return [c for c in self.calls if c[0] != "GET"]

    def _id(self) -> int:
        self._next += 1
        return self._next

    def _effect(self, key: str) -> str:
        for k, effs in self.ref_effects.items():
            if key.startswith(k.split(":")[0] + ":") and key.endswith(k.split(":", 1)[1]) and effs:
                return effs.pop(0)
        return "ok"

    # -- runner ----------------------------------------------------------
    def __call__(self, args: list, stdin: Optional[bytes] = None) -> bytes:
        method = "GET"
        a = list(args[1:])
        if "-X" in a:
            i = a.index("-X")
            method = a[i + 1]
            del a[i:i + 2]
        while "-H" in a:
            i = a.index("-H")
            del a[i:i + 2]
        if "--input" in a:
            a.remove("--input")
            a.remove("-")
        path = a[0]
        body = json.loads(stdin) if stdin else None
        with self.lock:
            self.calls.append((method, path))
            res = self.handle(method, path, body)
        if isinstance(res, bytes):
            return res
        return json.dumps(res).encode() if res is not None else b""

    def handle(self, method: str, path: str, body):
        p, _, q = path.partition("?")
        qs = dict(kv.split("=") for kv in q.split("&") if kv)
        m = re.fullmatch(r"repos/[^/]+/[^/]+/(.*)", p)
        rest = m.group(1) if m else p
        if p == "user":
            return {"id": self.user_id, "login": "iam-dev"}
        if method == "GET" and re.fullmatch(r"pulls/\d+", rest):
            self.pr_reads += 1
            if self.on_pr_read:
                self.on_pr_read(self.pr_reads)
            return json.loads(json.dumps(self.pr))
        if method == "GET" and rest.startswith("compare/"):
            return {"merge_base_commit": {"sha": self.merge_base}, "files": self.files[:300]}
        if method == "GET" and re.fullmatch(r"pulls/\d+/files", rest):
            return self._page(self.files, qs)
        if re.fullmatch(r"pulls/\d+/reviews", rest):
            if method == "GET":
                still = []
                for left, rv in self.pending:
                    if left <= 0:
                        self.reviews.append(rv)
                    else:
                        still.append((left - 1, rv))
                self.pending = still
                return self._page(self.reviews, qs)
            return self._post_review(body)
        if method == "POST" and rest == "git/tags":
            s = hashlib.sha1(json.dumps(body, sort_keys=True).encode() + str(self._id()).encode()).hexdigest()
            self.tags[s] = {"sha": s, "message": body["message"]}
            return {"sha": s}
        if method == "GET" and rest.startswith("git/tags/"):
            t = self.tags.get(rest.split("/")[-1])
            if not t:
                raise gh.GhError(404, "Not Found")
            return t
        if method == "POST" and rest == "git/refs":
            ref = body["ref"][len("refs/"):]
            eff = self._effect("create:" + ref)
            if eff == "timeout_before":
                raise gh.AmbiguousError("timeout")
            if ref in self.refs:
                raise gh.GhError(422, "Reference already exists")
            self.refs[ref] = body["sha"]
            if eff == "timeout_after":
                raise gh.AmbiguousError("timeout")
            return {"ref": body["ref"], "object": {"sha": body["sha"], "type": "tag"}}
        if method == "GET" and rest.startswith("git/ref/"):
            ref = rest[len("git/ref/"):]
            if ref not in self.refs:
                raise gh.GhError(404, "Not Found")
            return {"ref": "refs/" + ref, "object": {"sha": self.refs[ref], "type": "tag"}}
        if method == "GET" and rest.startswith("git/matching-refs/"):
            pre = rest[len("git/matching-refs/"):]
            return [{"ref": "refs/" + r, "object": {"sha": s, "type": "tag"}}
                    for r, s in sorted(self.refs.items()) if r.startswith(pre)]
        if method == "DELETE" and rest.startswith("git/refs/"):
            ref = rest[len("git/refs/"):]
            eff = self._effect("delete:" + ref)
            if eff == "timeout_before":
                raise gh.AmbiguousError("timeout")
            if ref not in self.refs:
                raise gh.GhError(422, "Reference does not exist")
            del self.refs[ref]
            if eff == "timeout_after":
                raise gh.AmbiguousError("timeout")
            return None
        if method == "GET" and rest.startswith("tarball/"):
            s = rest.split("/")[-1]
            return self.tarballs.get(s) or make_tar({f["filename"]: b"x = 1\n" for f in self.files})
        if method == "GET" and rest.startswith("contents/"):
            fp = rest[len("contents/"):]
            if fp not in self.contents:
                raise gh.GhError(404, "Not Found")
            return {"content": base64.b64encode(self.contents[fp].encode()).decode(), "encoding": "base64"}
        raise AssertionError(f"unhandled {method} {path}")

    def _page(self, items, qs):
        per, page = int(qs.get("per_page", 30)), int(qs.get("page", 1))
        return items[(page - 1) * per: page * per]

    def _post_review(self, body):
        eff = self.review_post_effects.pop(0) if self.review_post_effects else "ok"
        if eff == "422_line":
            if body.get("comments"):
                raise gh.GhError(422, "Unprocessable Entity: pull_request_review_thread.line must be part of the diff")
            eff = "ok"
        if eff == "422_rate":
            raise gh.GhError(422, "You have exceeded a secondary rate limit")
        rv = {"id": self._id(), "user": {"id": self.user_id, "login": "iam-dev"}, "state": "COMMENTED",
              "commit_id": body["commit_id"], "body": body["body"],
              "html_url": f"https://github.com/{REPO}/pull/7#review", "comments": body.get("comments", [])}
        if eff == "timeout_stored":
            self.reviews.append(rv)
            raise gh.AmbiguousError("timeout")
        if eff == "timeout_delayed":
            self.pending.append((1, rv))
            raise gh.AmbiguousError("timeout")
        self.reviews.append(rv)
        return rv


@pytest.fixture
def fake():
    return FakeGitHub()


@pytest.fixture
def allowlist(tmp_path):
    p = tmp_path / "allowlist.json"
    p.write_text(json.dumps({"repos": {REPO: {"forks": False, "exclude_dirs": [],
                                              "generated_globs": [], "publisher_id": PUBLISHER}}}))
    return p


def finding(**kw) -> dict:
    base = {"file": "src/f0.py", "line": 2, "severity": "HIGH", "category": "command_injection",
            "description": "User input reaches subprocess with shell=True",
            "exploit_scenario": "Attacker sends ; rm -rf ~", "recommendation": "Pass a list, no shell",
            "confidence": 0.9}
    base.update(kw)
    return base


def verdict(keep=True, score=9) -> dict:
    return {"original_severity": "HIGH", "confidence_score": score, "keep_finding": keep,
            "exclusion_reason": None, "justification": "x"}
