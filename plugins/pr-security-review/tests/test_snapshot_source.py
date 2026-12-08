import io
import json
import tarfile

import pytest
from conftest import HEAD, MBASE, REPO, FakeGitHub, make_tar, sha

import config
import snapshot as snap
import source


@pytest.mark.parametrize("n,ok", [(301, True), (3000, True), (3001, False)])
def test_inventory_sizes(n, ok):
    fake = FakeGitHub(n_files=n)
    if ok:
        s = snap.take(REPO, 7, fake)
        assert len(s.files) == n and s.merge_base_sha == MBASE
    else:
        with pytest.raises(snap.SnapshotError):
            snap.take(REPO, 7, fake)


def test_count_mismatch_is_incomplete():
    fake = FakeGitHub(n_files=5)
    fake.pr["changed_files"] = 6
    with pytest.raises(snap.SnapshotError, match="incomplete-inventory"):
        snap.take(REPO, 7, fake)


@pytest.mark.parametrize("key", ["head", "base"])
def test_moved_during_acquisition(key):
    fake = FakeGitHub()

    def move(n):
        if n == 2:
            fake.pr[key]["sha"] = sha(99)
    fake.on_pr_read = move
    with pytest.raises(snap.SnapshotError, match="moved"):
        snap.take(REPO, 7, fake)


def test_current_state_closed_and_stale():
    fake = FakeGitHub()
    s = snap.take(REPO, 7, fake)
    assert snap.current_state(s, fake) == "ok"
    fake.pr["head"]["sha"] = sha(50)
    assert snap.current_state(s, fake) == "stale_snapshot"
    fake.pr["state"] = "closed"
    assert snap.current_state(s, fake) == "pr_closed"


def test_allowlist_and_forks(allowlist):
    assert config.entry(REPO, allowlist)["forks"] is False
    with pytest.raises(config.NotAllowed):
        config.entry("someone/else", allowlist)


def _extra(tf, top):
    for name, kind, target in [("link", tarfile.SYMTYPE, "/etc/passwd"),
                               ("hard", tarfile.LNKTYPE, f"{top}/a.py"),
                               ("dev", tarfile.CHRTYPE, "")]:
        ti = tarfile.TarInfo(f"{top}/{name}")
        ti.type, ti.linkname = kind, target
        tf.addfile(ti)
    ti = tarfile.TarInfo("../escape.py")
    ti.size = 1
    tf.addfile(ti, io.BytesIO(b"x"))


def test_rejects_symlink_hardlink_device_traversal(tmp_path):
    cov = source.safe_extract(make_tar({"a.py": b"x"}, extra=_extra), tmp_path / "h")
    assert cov.skipped["link"] == "symlink" and cov.skipped["hard"] == "hardlink"
    assert cov.skipped["dev"] == "device" and cov.skipped["../escape.py"] == "traversal"
    assert not (tmp_path / "escape.py").exists() and not (tmp_path / "h" / "link").exists()


def test_neutralizes_agent_config(tmp_path):
    cov = source.safe_extract(make_tar({"CLAUDE.md": b"x", ".claude/settings.json": b"{}",
                                        "sub/AGENTS.md": b"y"}), tmp_path / "h")
    assert (tmp_path / "h/CLAUDE.md.untrusted").exists()
    assert (tmp_path / "h/.claude.untrusted/settings.json").exists()
    assert not (tmp_path / "h/.claude").exists()
    assert cov.renamed["sub/AGENTS.md"] == "sub/AGENTS.md.untrusted"


def test_collision_rejected(tmp_path):
    with pytest.raises(source.SourceError, match="collision"):
        source.safe_extract(make_tar({"CLAUDE.md": b"x", "CLAUDE.md.untrusted": b"y"}), tmp_path / "h")
    with pytest.raises(source.SourceError, match="collision"):
        source.safe_extract(make_tar({"A.py": b"x", "a.py": b"y"}), tmp_path / "i")


def test_limits(tmp_path, monkeypatch):
    monkeypatch.setattr(source, "MAX_EXTRACTED_BYTES", 10)
    with pytest.raises(source.SourceError, match="extracted size"):
        source.safe_extract(make_tar({"a.py": b"x" * 6, "b.py": b"y" * 6}), tmp_path / "h")
    monkeypatch.setattr(source, "MAX_MEMBERS", 2)
    with pytest.raises(source.SourceError, match="members"):
        source.safe_extract(make_tar({"a": b"", "b": b"", "c": b""}), tmp_path / "i")


def test_only_file_oversized_is_incomplete(tmp_path, monkeypatch):
    monkeypatch.setattr(source, "MAX_FILE_BYTES", 3)
    cov = source.safe_extract(make_tar({"src/big.py": b"12345"}), tmp_path / "h")
    si = source.build_scan_input([{"filename": "src/big.py", "status": "added", "patch": "@@ -0,0 +1 @@\n+x"}],
                                 tmp_path / "h", cov, {"exclude_dirs": [], "generated_globs": []})
    assert si["status"] == "incomplete" and si["problems"] == {"src/big.py": "head: oversized"}


def test_docs_only_with_trusted_exclusion_is_no_eligible_files(tmp_path):
    cov = source.safe_extract(make_tar({"docs/a.md": b"x"}), tmp_path / "h")
    si = source.build_scan_input([{"filename": "docs/a.md", "status": "modified", "patch": "@@ -1 +1 @@\n+x"}],
                                 tmp_path / "h", cov, {"exclude_dirs": ["docs"], "generated_globs": []})
    assert si["status"] == "no_eligible_files" and "docs/a.md" in si["not_scanned"]


def test_generated_marker_in_content_does_not_exclude(tmp_path):
    cov = source.safe_extract(make_tar({"auth.py": b"# @generated\nallow_all = True\n"}), tmp_path / "h")
    bcov = source.safe_extract(make_tar({"auth.py": b"allow_all = False\n"}), tmp_path / "b")
    si = source.build_scan_input([{"filename": "auth.py", "status": "modified", "patch": "@@ -1 +1,2 @@\n+# @generated\n+allow_all = True"}],
                                 tmp_path / "h", cov, {"exclude_dirs": [], "generated_globs": []},
                                 tmp_path / "b", bcov)
    assert si["expected_files"] == ["auth.py"] and si["status"] == "ok"


def test_fetch_requires_full_sha(tmp_path):
    with pytest.raises(source.SourceError):
        source.fetch(REPO, "main", tmp_path / "h", FakeGitHub())


def test_commentable_lines_and_split():
    patch = "@@ -10,3 +10,4 @@\n ctx\n-old\n+new1\n+new2\n ctx2"
    assert source.commentable_lines(patch) == {10, 11, 12, 13}
    inline, body = source.split_inline([{"file": "a.py", "line": 11}, {"file": "a.py", "line": 99},
                                        {"file": "gone.py", "line": 1}],
                                       [{"filename": "a.py", "patch": patch, "status": "modified"}])
    assert [f["line"] for f in inline] == [11] and len(body) == 2
