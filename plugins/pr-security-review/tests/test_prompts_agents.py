import re

from conftest import PLUGIN, REPO_ROOT

REFS = PLUGIN / "skills/pr-security-review/references"


def frontmatter(path):
    text = path.read_text()
    m = re.match(r"---\n(.*?)\n---\n", text, re.S)
    return dict(line.split(": ", 1) for line in m.group(1).splitlines())


def test_agents_tools_exact():
    for name in ("security-scanner", "finding-verifier"):
        fm = frontmatter(PLUGIN / f"agents/{name}.md")
        assert [t.strip() for t in fm["tools"].split(",")] == ["Read", "Grep", "Glob", "Write"]


def test_skill_frontmatter_and_scripts_exist():
    fm = frontmatter(PLUGIN / "skills/pr-security-review/SKILL.md")
    assert fm["name"] == "pr-security-review" and len(fm["description"]) < 1024
    text = (PLUGIN / "skills/pr-security-review/SKILL.md").read_text()
    for name in re.findall(r"scripts/(\w+\.py)", text):
        assert (PLUGIN / "scripts" / name).exists()


def test_skill_never_publishes():
    text = (PLUGIN / "skills/pr-security-review/SKILL.md").read_text()
    steps = text.split("Rules:")[0]
    assert "run.py\" publish" not in steps and "publish.py\" publish" not in steps


def test_scan_prompt_parity():
    src = (REPO_ROOT / "claudecode/prompts.py").read_text()
    scan = (REFS / "scan.md").read_text()
    for block in ("SECURITY CATEGORIES TO EXAMINE:", "SEVERITY GUIDELINES:", "CONFIDENCE SCORING:",
                  "IMPORTANT EXCLUSIONS - DO NOT REPORT:", "- 0.9-1.0: Certain exploit path identified"):
        assert block in src and block in scan
    assert "untrusted data" in scan and "never reproduce" in scan


def test_filter_prompt_parity():
    src = (REPO_ROOT / "claudecode/claude_api_client.py").read_text()
    f = (REFS / "filter.md").read_text()
    for n in range(1, 17):
        line = next(l.strip() for l in src.splitlines() if l.strip().startswith(f"{n}. ") and "HARD" not in l)
        assert line in f
    assert "17. Injecting into log queries" in f and '"keep_finding": true' in f
