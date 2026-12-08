"""Regression tests for the PR 1 review findings (written before the fixes)."""
import json
import os
import time

import pytest
from conftest import HEAD, MBASE, PUBLISHER, REPO, FakeGitHub, finding, make_tar, sha, verdict

import artifact as art_mod
import ledger
import publish
import run
import source
from test_publish import make_art, pub

LOCK = "pr-security-review/pr-7/publish-lock"


def redigest(art):
    art["digest"] = art_mod.hashlib.sha256(art_mod._canonical(art)).hexdigest()
    return art


# --- blocker 1: repair must not release a lock whose POST outcome is unknown ---
def test_repair_without_confirmed_post_outcome_keeps_lock(fake, allowlist):
    fake.review_post_effects = ["timeout_delayed"]
    art = make_art(fake)
    assert pub(fake, art, allowlist)["status"] == "publication_unknown"
    fake.pending = [(10 ** 6, p[1]) for p in fake.pending]  # still in flight server-side
    later = time.time() + 3600
    res = publish.repair(REPO, 7, art["run_id"], "session ended", fake, allowlist, now=later)
    assert res["status"] == "publication_unknown"
    assert LOCK in fake.refs
    assert pub(fake, make_art(fake), allowlist)["status"] == "claimed_elsewhere"


def test_repair_abandon_needs_exact_acknowledgement(fake, allowlist):
    fake.review_post_effects = ["timeout_delayed"]
    art = make_art(fake)
    pub(fake, art, allowlist)
    fake.pending = [(10 ** 6, p[1]) for p in fake.pending]
    later = time.time() + 3600
    res = publish.repair(REPO, 7, art["run_id"], "session ended", fake, allowlist, now=later,
                         abandon_ack="yes")
    assert res["status"] == "refused" and LOCK in fake.refs
    res = publish.repair(REPO, 7, art["run_id"], "session ended", fake, allowlist, now=later,
                         abandon_ack=publish.ABANDON_ACK)
    assert res["status"] == "abandoned" and LOCK not in fake.refs


def test_repair_review_on_other_commit_than_lock_refused(fake, allowlist):
    fake.review_post_effects = ["timeout_stored"]
    art = make_art(fake)
    pub(fake, art, allowlist)
    fake.reviews[0]["commit_id"] = sha(42)  # review not on the commit the lock recorded
    res = publish.repair(REPO, 7, art["run_id"], "session ended", fake, allowlist, now=time.time() + 3600)
    assert res["status"] != "repaired" and LOCK in fake.refs


# --- blocker 2: lock ownership per publish attempt, not per artifact -----------
def test_concurrent_same_artifact_ambiguous_acquire(fake, allowlist):
    art = make_art(fake)
    # another publisher of the SAME artifact already holds the lock
    assert ledger.acquire(REPO, 7, art["run_id"], art["digest"], HEAD, fake,
                          MBASE, attempt_id="a" * 32) == "ok"
    fake.ref_effects["create:publish-lock"] = ["timeout_before"]
    assert pub(fake, art, allowlist)["status"] == "claimed_elsewhere"
    assert fake.reviews == [] and LOCK in fake.refs


def test_release_requires_attempt_id(fake):
    assert ledger.acquire(REPO, 7, "r" * 32, "d", HEAD, fake, MBASE, attempt_id="a" * 32) == "ok"
    assert ledger.release(REPO, 7, "b" * 32, fake) == "not_owner"
    assert ledger.release(REPO, 7, "a" * 32, fake) == "ok"


# --- blocker 3: publisher re-derives security-sensitive snapshot fields --------
def test_forged_head_repo_rejected(fake, allowlist):
    fake.pr["head"]["repo"]["full_name"] = "evil/pilot"
    art = make_art(fake)
    art["snapshot"]["head_repo"] = REPO
    redigest(art)
    assert pub(fake, art, allowlist)["status"] == "invalid_artifact"
    assert fake.writes() == []


def test_forged_merge_base_rejected(fake, allowlist):
    art = make_art(fake)
    art["snapshot"]["merge_base_sha"] = sha(123)
    redigest(art)
    assert pub(fake, art, allowlist)["status"] == "invalid_artifact"
    assert pub(fake, art, allowlist, dry_run=True)["status"] == "invalid_artifact"
    assert fake.writes() == []


# --- should-fix 4 and 5: deleted files and merge-base coverage -----------------
@pytest.fixture
def env(tmp_path, monkeypatch, allowlist):
    monkeypatch.setenv("PR_SECURITY_REVIEW_ROOT", str(tmp_path / "runs"))
    monkeypatch.setenv("PR_SECURITY_REVIEW_ALLOWLIST", str(allowlist))
    (tmp_path / "runs").mkdir()
    return tmp_path


def two_file_pr(base_files, head_files):
    fake = FakeGitHub(n_files=2)
    fake.files = [
        {"filename": "src/app.py", "status": "modified", "patch": "@@ -1 +1 @@\n-x = 0\n+x = 1",
         "additions": 1, "deletions": 1},
        {"filename": "src/auth_middleware.py", "status": "removed",
         "patch": "@@ -1,2 +0,0 @@\n-def require_login(req):\n-    check(req)", "additions": 0, "deletions": 2},
    ]
    fake.tarballs = {HEAD: make_tar(head_files), MBASE: make_tar(base_files)}
    return fake


def test_deleted_security_file_is_reviewed(env):
    fake = two_file_pr({"src/app.py": b"x = 0\n", "src/auth_middleware.py": b"def require_login(req):\n    check(req)\n"},
                       {"src/app.py": b"x = 1\n"})
    res = run.prepare(REPO, 7, fake)
    assert res["status"] == "ok", res
    meta = json.load(open(os.path.join(res["run_dir"], "run.json")))
    si = meta["scan_input"]
    assert "src/auth_middleware.py" in si["expected_files"]
    assert "src/auth_middleware.py" not in si["not_scanned"]
    assert "auth_middleware" in si["diff"]
    # scanner that skips the deletion leaves the run incomplete
    d = res["run_dir"]
    os.makedirs(os.path.join(d, "out/scanner"), exist_ok=True)
    with open(os.path.join(d, "out/scanner/scan.json"), "w") as fh:
        json.dump({"findings": [], "analysis_summary": {"review_completed": True,
                                                        "reviewed_files": ["src/app.py"]}}, fh)
    assert run.finalize(d)["status"] == "incomplete"


def test_missing_required_merge_base_file_is_incomplete(env):
    fake = two_file_pr({"src/app.py": b"x = 0\n"},  # deleted file missing from merge base
                       {"src/app.py": b"x = 1\n"})
    assert run.prepare(REPO, 7, fake)["status"] == "incomplete"


def test_oversized_merge_base_file_is_incomplete(env, monkeypatch):
    monkeypatch.setattr(source, "MAX_FILE_BYTES", 10)
    fake = FakeGitHub()
    fake.tarballs = {HEAD: make_tar({"src/f0.py": b"x = 1\n"}), MBASE: make_tar({"src/f0.py": b"y" * 50})}
    assert run.prepare(REPO, 7, fake)["status"] == "incomplete"


def test_added_file_needs_no_merge_base_copy(env):
    fake = FakeGitHub()
    fake.files[0]["status"] = "added"
    fake.tarballs = {HEAD: make_tar({"src/f0.py": b"x = 1\n"}), MBASE: make_tar({"README": b"r"})}
    assert run.prepare(REPO, 7, fake)["status"] == "ok"


# --- hardening ------------------------------------------------------------------
@pytest.mark.parametrize("field,value", [("confidence", 0.5), ("verifier_confidence", 7)])
def test_artifact_enforces_thresholds(fake, allowlist, field, value):
    art = make_art(fake, [finding()])
    art["findings"][0][field] = value
    redigest(art)
    assert pub(fake, art, allowlist)["status"] == "invalid_artifact"


def test_artifact_has_no_raw_patches(fake):
    art = make_art(fake, [finding()])
    assert "patch" not in json.dumps(art["files"])
    assert art["files"][0]["commentable"] == [1, 2, 3]


def test_verdict_bound_to_finding_digest(env):
    fake = FakeGitHub()
    d = run.prepare(REPO, 7, fake)["run_dir"]
    scan = {"findings": [finding()], "analysis_summary": {"review_completed": True, "reviewed_files": ["src/f0.py"]}}
    with open(os.path.join(d, "out/scanner/scan.json"), "w") as fh:
        json.dump(scan, fh)
    assert run.list_findings(d)["count"] == 1
    bound = json.load(open(os.path.join(d, "out/verifier-0/finding.json")))
    v = verdict()
    with open(os.path.join(d, "out/verifier-0/verdict.json"), "w") as fh:
        json.dump(v, fh)  # no digest
    assert run.finalize(d)["status"] == "incomplete"
    v["finding_sha256"] = bound["finding_sha256"]
    with open(os.path.join(d, "out/verifier-0/verdict.json"), "w") as fh:
        json.dump(v, fh)
    assert run.finalize(d)["status"] == "ready_with_findings"
    # scan output swapped after verification: verdict no longer matches
    scan["findings"][0]["description"] = "a different finding entirely"
    with open(os.path.join(d, "out/scanner/scan.json"), "w") as fh:
        json.dump(scan, fh)
    assert run.finalize(d)["status"] == "incomplete"


def test_docs_warn_session_not_read_only():
    from conftest import REPO_ROOT
    text = (REPO_ROOT / "docs/keyless-mode.md").read_text()
    assert "does not make the Claude session read-only" in text


def test_concurrent_publishers_of_same_artifact_post_once(fake, allowlist):
    import threading
    art = make_art(fake, [finding()])
    fake.ref_effects["create:publish-lock"] = ["timeout_after", "timeout_before", "timeout_after"]
    results = []
    ts = [threading.Thread(target=lambda: results.append(pub(fake, dict(art), allowlist)["status"]))
          for _ in range(8)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert len(fake.reviews) <= 1
    assert results.count("completed_with_findings") <= 1
