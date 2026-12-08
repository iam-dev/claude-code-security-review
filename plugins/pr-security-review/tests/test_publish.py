import json
import threading
import uuid

import pytest
from conftest import HEAD, MBASE, PUBLISHER, REPO, FakeGitHub, finding, sha

import artifact as art_mod
import findings as fnd
import ledger
import publish
import snapshot as snap


def make_art(fake, kept=None, status=None):
    kept = [] if kept is None else kept
    kept = [{**f, "label": fnd.LABELS[f["severity"]], "verifier_confidence": 9} for f in kept]
    s = snap.take(REPO, 7, fake).to_dict()
    return art_mod.build(s, kept, {}, status or ("ready_with_findings" if kept else "ready_clean"),
                         uuid.uuid4().hex)


def pub(fake, art, allowlist, **kw):
    return publish.publish(art, fake, allowlist=allowlist, **kw)


def test_publishes_comment_with_marker_record_and_releases(fake, allowlist):
    art = make_art(fake, [finding()])
    res = pub(fake, art, allowlist)
    assert res["status"] == "completed_with_findings" and res["k"] == 1
    rv = fake.reviews[0]
    assert rv["commit_id"] == HEAD and rv["body"].rstrip().endswith(ledger.FOOTER)
    assert ledger.marker(art["run_id"], 1) in rv["body"]
    assert "pr-security-review/pr-7/record-1" in fake.refs
    assert "pr-security-review/pr-7/publish-lock" not in fake.refs
    posts = [c for c in fake.writes() if c[1].endswith("/reviews")]
    assert len(posts) == 1


def test_event_is_always_comment(fake):
    for kept in ([], [finding()], [finding(severity="LOW")]):
        art = make_art(FakeGitHub(), kept)
        assert publish.build_review(art, 1)["event"] == "COMMENT"


def test_clean_review_message(fake, allowlist):
    pub(fake, make_art(fake), allowlist)
    assert "No high-confidence security findings." in fake.reviews[0]["body"]


def test_republish_same_artifact_already_reviewed(fake, allowlist):
    art = make_art(fake, [finding()])
    pub(fake, art, allowlist)
    assert pub(fake, art, allowlist)["status"] == "already_reviewed"
    assert len(fake.reviews) == 1


def test_concurrent_publish_single_review(fake, allowlist):
    arts = [make_art(fake, [finding()]) for _ in range(8)]
    results = []
    ts = [threading.Thread(target=lambda a=a: results.append(pub(fake, a, allowlist)["status"])) for a in arts]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert len(fake.reviews) == 1
    assert results.count("completed_with_findings") == 1
    assert set(results) <= {"completed_with_findings", "claimed_elsewhere", "already_reviewed"}


def test_concurrent_at_four_never_exceeds_five(allowlist):
    fake = FakeGitHub()
    for i in range(4):
        fake.pr["head"]["sha"] = sha(100 + i)
        assert pub(fake, make_art(fake), allowlist)["status"] == "completed_clean"
    arts = []
    for i in range(6):
        fake.pr["head"]["sha"] = sha(200 + i)
        arts.append(make_art(fake))
    # all six analysed different heads; only the last is current, others are stale
    results = []
    ts = [threading.Thread(target=lambda a=a: results.append(pub(fake, a, allowlist)["status"])) for a in arts]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert len(fake.reviews) == 5


def test_cap_reached_after_five(allowlist):
    fake = FakeGitHub()
    for i in range(5):
        fake.pr["head"]["sha"] = sha(300 + i)
        pub(fake, make_art(fake), allowlist)
    assert "Review limit reached (5/5): human reconcile needed." in fake.reviews[4]["body"]
    fake.pr["head"]["sha"] = sha(400)
    assert pub(fake, make_art(fake), allowlist)["status"] == "cap_reached"
    assert len(fake.reviews) == 5


def test_same_head_new_merge_base_reviews_again(fake, allowlist):
    pub(fake, make_art(fake), allowlist)
    fake.merge_base = sha(77)
    assert pub(fake, make_art(fake), allowlist)["status"] == "completed_clean"
    assert len(fake.reviews) == 2


def test_delayed_post_completion_is_unknown_single_post(fake, allowlist):
    fake.review_post_effects = ["timeout_delayed"]
    art = make_art(fake, [finding()])
    res = pub(fake, art, allowlist)
    assert res["status"] == "publication_unknown"
    assert fake.count("POST", "/reviews") == 1
    assert "pr-security-review/pr-7/publish-lock" in fake.refs
    # later publishers cannot take over
    assert pub(fake, make_art(fake), allowlist)["status"] == "claimed_elsewhere"
    assert fake.count("POST", "/reviews") == 1


def test_lock_never_auto_released(fake, allowlist):
    fake.review_post_effects = ["timeout_stored"]
    pub(fake, make_art(fake), allowlist)
    for _ in range(3):
        assert pub(fake, make_art(fake), allowlist)["status"] == "claimed_elsewhere"


def test_release_only_by_owner(fake):
    assert ledger.acquire(REPO, 7, "r" * 32, "d", HEAD, fake, MBASE, attempt_id="a" * 32) == "ok"
    assert ledger.release(REPO, 7, "b" * 32, fake) == "not_owner"
    assert "pr-security-review/pr-7/publish-lock" in fake.refs


def test_reconcile_never_writes(fake, allowlist):
    fake.review_post_effects = ["timeout_stored"]
    art = make_art(fake)
    pub(fake, art, allowlist)
    before = len(fake.writes())
    rep = ledger.reconcile(REPO, 7, PUBLISHER, fake)
    assert len(fake.writes()) == before
    assert rep["lock"]["run_id"] == art["run_id"] and rep["review_for_lock_run"]


def test_repair_requires_confirmation_and_wait(fake, allowlist):
    fake.review_post_effects = ["timeout_stored"]
    art = make_art(fake)
    pub(fake, art, allowlist)
    assert publish.repair(REPO, 7, art["run_id"], "", fake, allowlist)["status"] == "refused"
    assert publish.repair(REPO, 7, art["run_id"], "session ended", fake, allowlist)["status"] == "refused"
    import time
    res = publish.repair(REPO, 7, art["run_id"], "session ended", fake, allowlist, now=time.time() + 3600)
    assert res["status"] == "repaired" and "wrote record-1" in res["actions"]
    assert "pr-security-review/pr-7/publish-lock" not in fake.refs
    assert ledger.records(REPO, 7, PUBLISHER, fake)[0] == "ok"


def test_edited_marker_needs_reconciliation(fake, allowlist):
    pub(fake, make_art(fake), allowlist)
    fake.reviews[0]["body"] = "edited"
    fake.pr["head"]["sha"] = sha(500)
    assert pub(fake, make_art(fake), allowlist)["status"] == "needs_reconciliation"
    assert len(fake.reviews) == 1


def test_record_gap_fails_closed(fake, allowlist):
    pub(fake, make_art(fake), allowlist)
    fake.refs["pr-security-review/pr-7/record-3"] = fake.refs["pr-security-review/pr-7/record-1"]
    assert ledger.records(REPO, 7, PUBLISHER, fake)[0] == "needs_reconciliation"


def test_wrong_user_or_commit_invalid(fake, allowlist):
    pub(fake, make_art(fake), allowlist)
    fake.reviews[0]["user"]["id"] = 1
    assert ledger.records(REPO, 7, PUBLISHER, fake)[0] == "needs_reconciliation"
    fake.reviews[0]["user"]["id"] = PUBLISHER
    fake.reviews[0]["commit_id"] = sha(9)
    assert ledger.records(REPO, 7, PUBLISHER, fake)[0] == "needs_reconciliation"


def test_forged_marker_without_record_ignored(fake, allowlist):
    fake.reviews.append({"id": 1, "user": {"id": PUBLISHER}, "state": "COMMENTED", "commit_id": HEAD,
                         "body": ledger.marker("c" * 32, 1) + "\n\n" + ledger.FOOTER})
    assert pub(fake, make_art(fake), allowlist)["status"] == "completed_clean"


@pytest.mark.parametrize("change", ["head", "closed"])
def test_stale_or_closed_does_not_post(fake, allowlist, change):
    art = make_art(fake)
    if change == "head":
        fake.pr["head"]["sha"] = sha(600)
    else:
        fake.pr["state"] = "closed"
    assert pub(fake, art, allowlist)["status"] == {"head": "stale_snapshot", "closed": "pr_closed"}[change]
    assert fake.reviews == []


def test_422_line_fallback_keeps_marker_and_footer(allowlist):
    fake = FakeGitHub(patch="@@ -0,0 +1,3 @@\n+a\n+b\n+c")
    fake.review_post_effects = ["422_line"]
    art = make_art(fake, [finding(line=2)])
    assert pub(fake, art, allowlist)["status"] == "completed_with_findings"
    body = fake.reviews[0]["body"]
    assert "`src/f0.py:2`" in body and ledger.marker(art["run_id"], 1) in body and body.endswith(ledger.FOOTER)


def test_rate_limit_is_failed_no_retry(fake, allowlist):
    fake.review_post_effects = ["422_rate"]
    assert pub(fake, make_art(fake), allowlist)["status"] == "failed"
    assert fake.count("POST", "/reviews") == 1
    assert "pr-security-review/pr-7/publish-lock" not in fake.refs


def test_ambiguous_lock_create_read_back(fake, allowlist):
    fake.ref_effects["create:publish-lock"] = ["timeout_after"]
    assert pub(fake, make_art(fake), allowlist)["status"] == "completed_clean"
    fake2 = FakeGitHub()
    fake2.ref_effects["create:publish-lock"] = ["timeout_before"]
    assert pub(fake2, make_art(fake2), allowlist)["status"] == "publication_unknown"
    assert fake2.reviews == []


def test_ambiguous_lock_delete_reported(fake, allowlist):
    fake.ref_effects["delete:publish-lock"] = ["timeout_before"]
    res = pub(fake, make_art(fake), allowlist)
    assert res["status"] == "publication_unknown" and res["lock_release"] == "unknown"


def test_credential_never_in_posted_body(fake, allowlist):
    f = finding(line=99, description="Hardcoded credential at src/f0.py:99. Rotate it.")
    art = make_art(fake, [f])
    art["findings"][0]["exploit_scenario"] = "use password=hunter22secret"
    art["digest"] = art_mod.hashlib.sha256(art_mod._canonical(art)).hexdigest()
    assert pub(fake, art, allowlist)["status"] == "invalid_artifact"  # rejected, not redacted
    assert fake.reviews == []


def test_invalid_artifacts_refused(fake, allowlist):
    art = make_art(fake, [finding()])
    art["findings"][0]["line"] = 5
    assert pub(fake, art, allowlist)["status"] == "invalid_artifact"
    a2 = make_art(fake, status="no_eligible_files")
    assert pub(fake, a2, allowlist)["status"] == "invalid_artifact"


def test_fork_refused(fake, allowlist):
    fake.pr["head"]["repo"]["full_name"] = "evil/pilot"
    assert pub(fake, make_art(fake), allowlist)["status"] == "invalid_artifact"


def test_dry_run_zero_writes(fake, allowlist):
    assert pub(fake, make_art(fake), allowlist, dry_run=True)["status"] == "dry_run"
    assert fake.writes() == []


def test_best_effort_warns(fake, allowlist):
    res = pub(fake, make_art(fake), allowlist, best_effort=True)
    assert res["status"] == "completed_clean" and "NOT guaranteed" in res["warning"]
    assert fake.refs == {}
