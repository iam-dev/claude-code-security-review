import importlib.util
import json

import pytest
from conftest import PLUGIN, REPO_ROOT, finding, verdict

import findings as fnd


def test_manifests_exact():
    mk = json.loads((REPO_ROOT / ".claude-plugin/marketplace.json").read_text())
    assert mk == {"name": "iam-dev-security", "owner": {"name": "iam-dev"},
                  "metadata": {"description": "Keyless, comment-only PR security review plugin"},
                  "plugins": [{"name": "pr-security-review", "source": "./plugins/pr-security-review"}]}
    p = json.loads((PLUGIN / ".claude-plugin/plugin.json").read_text())
    assert p["name"] == "pr-security-review" and p["version"] == "0.1.0" and p["author"] == {"name": "iam-dev"}


def test_no_api_key_anywhere():
    text = "\n".join(f.read_text() for f in PLUGIN.rglob("*")
                     if f.is_file() and f.suffix in {".py", ".md", ".json"} and "tests" not in f.parts)
    for banned in ("ANTHROPIC_API_KEY", "CLAUDE_API_KEY", "import anthropic"):
        assert banned not in text


def scan(fs, reviewed=("src/f0.py",)):
    return {"findings": fs, "analysis_summary": {"review_completed": True, "reviewed_files": list(reviewed)}}


def test_valid_scan():
    found, errs = fnd.validate_scan(scan([finding()]), ["src/f0.py"])
    assert errs == [] and len(found) == 1


def test_line_missing_is_error():
    f = finding()
    del f["line"]
    found, errs = fnd.validate_scan(scan([f]), ["src/f0.py"])
    assert found == [] and any("line" in e for e in errs)


def test_confidence_out_of_range_is_error_not_clamped():
    found, errs = fnd.validate_scan(scan([finding(confidence=99)]), ["src/f0.py"])
    assert found == [] and any("confidence" in e for e in errs)


def test_coverage_gap_is_error():
    _, errs = fnd.validate_scan(scan([], reviewed=["src/f0.py"]), ["src/f0.py", "src/f1.py"])
    assert "coverage: src/f1.py not reviewed" in errs


def test_review_not_completed_is_error():
    obj = scan([])
    obj["analysis_summary"]["review_completed"] = False
    assert fnd.validate_scan(obj, [])[1]


def test_keep_true_confidence_5_dropped():
    kept, excluded, status = fnd.apply([finding()], [verdict(True, 5)], [])
    assert kept == [] and status == "ready_clean" and "verifier confidence 5" in excluded[0]["excluded_reason"]


def test_keep_true_confidence_8_kept_with_label():
    kept, _, status = fnd.apply([finding()], [verdict(True, 8)], [])
    assert status == "ready_with_findings" and kept[0]["label"] == "blocker"


def test_one_verifier_failed_is_incomplete():
    assert fnd.apply([finding(), finding(line=3)], [verdict(), None], [])[2] == "incomplete"


def test_title_used_by_hard_exclusion():
    _, excluded, _ = fnd.apply([finding(title="Denial of service", description="loop")], [verdict()], [])
    assert excluded[0]["excluded_reason"].startswith("Generic DOS")


def test_low_is_nit():
    kept, _, _ = fnd.apply([finding(severity="LOW")], [verdict()], [])
    assert kept[0]["label"] == "nit"


def test_secret_value_in_description_rejected():
    errs = fnd.validate_finding(finding(description="Hardcoded token ghp_" + "a" * 36))
    assert any("secret" in e for e in errs)


def test_quotes_line_secret():
    line = 'API_TOKEN = "TEST_FAKE_TOKEN_789"'
    assert fnd.quotes_line_secret(finding(description="value TEST_FAKE_TOKEN_789 is hardcoded"), line)
    assert not fnd.quotes_line_secret(finding(description="hardcoded credential at config.py:1"), line)


def test_escape_markers():
    assert "<!--" not in fnd.escape_markers("x <!-- pr-security-review run=a k=1 -->")


@pytest.mark.skipif(importlib.util.find_spec("anthropic") is None, reason="upstream module needs anthropic")
def test_parity_with_upstream():
    from claudecode.findings_filter import HardExclusionRules as Up
    cases = [{"title": "Denial of Service", "description": "x"}, {"description": "missing rate limit"},
             {"description": "potential memory leak"}, {"description": "open redirect"},
             {"description": "regex injection"}, {"file": "a.py", "description": "buffer overflow"},
             {"file": "a.c", "description": "buffer overflow"}, {"file": "a.html", "description": "SSRF"},
             {"file": "README.md", "description": "x"}, {"file": "a.py", "description": "SQL injection"}]
    for c in cases:
        assert fnd.HardExclusionRules.get_exclusion_reason(c) == Up.get_exclusion_reason(c)


def test_copy_is_verbatim():
    upstream = (REPO_ROOT / "claudecode/findings_filter.py").read_text().split("\n")[26:154]
    assert "\n".join(upstream) in (PLUGIN / "scripts/findings.py").read_text()
