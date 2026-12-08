"""Findings: strict schema validation, upstream exclusions, threshold, labels
and secret handling. Model output is untrusted data: nothing here clamps or
defaults an invalid value; invalid input becomes an error."""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Pattern, Tuple

LABELS = {"HIGH": "blocker", "MEDIUM": "should-fix", "LOW": "nit"}
SCAN_MIN_CONFIDENCE = 0.7      # prompts.py: "Below 0.7: Don't report"
VERIFY_MIN_CONFIDENCE = 8      # verifier 1-10 scale
REQUIRED_STR = ("file", "category", "description", "exploit_scenario", "recommendation")

# --- copied verbatim from claudecode/findings_filter.py:27-154 ---------------
class HardExclusionRules:
    """Hard exclusion rules for common false positives."""
    
    # Pre-compiled regex patterns for better performance
    _DOS_PATTERNS: List[Pattern] = [
        re.compile(r'\b(denial of service|dos attack|resource exhaustion)\b', re.IGNORECASE),
        re.compile(r'\b(exhaust|overwhelm|overload).*?(resource|memory|cpu)\b', re.IGNORECASE),
        re.compile(r'\b(infinite|unbounded).*?(loop|recursion)\b', re.IGNORECASE),
    ]
    
    
    _RATE_LIMITING_PATTERNS: List[Pattern] = [
        re.compile(r'\b(missing|lack of|no)\s+rate\s+limit', re.IGNORECASE),
        re.compile(r'\brate\s+limiting\s+(missing|required|not implemented)', re.IGNORECASE),
        re.compile(r'\b(implement|add)\s+rate\s+limit', re.IGNORECASE),
        re.compile(r'\bunlimited\s+(requests|calls|api)', re.IGNORECASE),
    ]
    
    _RESOURCE_PATTERNS: List[Pattern] = [
        re.compile(r'\b(resource|memory|file)\s+leak\s+potential', re.IGNORECASE),
        re.compile(r'\bunclosed\s+(resource|file|connection)', re.IGNORECASE),
        re.compile(r'\b(close|cleanup|release)\s+(resource|file|connection)', re.IGNORECASE),
        re.compile(r'\bpotential\s+memory\s+leak', re.IGNORECASE),
        re.compile(r'\b(database|thread|socket|connection)\s+leak', re.IGNORECASE),
    ]
    
    _OPEN_REDIRECT_PATTERNS: List[Pattern] = [
        re.compile(r'\b(open redirect|unvalidated redirect)\b', re.IGNORECASE),
        re.compile(r'\b(redirect.(attack|exploit|vulnerability))\b', re.IGNORECASE),
        re.compile(r'\b(malicious.redirect)\b', re.IGNORECASE),
    ]
    
    _MEMORY_SAFETY_PATTERNS: List[Pattern] = [
        re.compile(r'\b(buffer overflow|stack overflow|heap overflow)\b', re.IGNORECASE),
        re.compile(r'\b(oob)\s+(read|write|access)\b', re.IGNORECASE),
        re.compile(r'\b(out.?of.?bounds?)\b', re.IGNORECASE),
        re.compile(r'\b(memory safety|memory corruption)\b', re.IGNORECASE),
        re.compile(r'\b(use.?after.?free|double.?free|null.?pointer.?dereference)\b', re.IGNORECASE),
        re.compile(r'\b(segmentation fault|segfault|memory violation)\b', re.IGNORECASE),
        re.compile(r'\b(bounds check|boundary check|array bounds)\b', re.IGNORECASE),
        re.compile(r'\b(integer overflow|integer underflow|integer conversion)\b', re.IGNORECASE),
        re.compile(r'\barbitrary.?(memory read|pointer dereference|memory address|memory pointer)\b', re.IGNORECASE),
    ]

    _REGEX_INJECTION: List[Pattern] = [
        re.compile(r'\b(regex|regular expression)\s+injection\b', re.IGNORECASE),
        re.compile(r'\b(regex|regular expression)\s+denial of service\b', re.IGNORECASE),
        re.compile(r'\b(regex|regular expression)\s+flooding\b', re.IGNORECASE),
    ]
    
    _SSRF_PATTERNS: List[Pattern] = [
        re.compile(r'\b(ssrf|server\s+.?side\s+.?request\s+.?forgery)\b', re.IGNORECASE),
    ]
    
    @classmethod
    def get_exclusion_reason(cls, finding: Dict[str, Any]) -> Optional[str]:
        """Check if a finding should be excluded based on hard rules.
        
        Args:
            finding: Security finding to check
            
        Returns:
            Exclusion reason if finding should be excluded, None otherwise
        """
        # Check if finding is in a Markdown file
        file_path = finding.get('file', '')
        if file_path.lower().endswith('.md'):
            return "Finding in Markdown documentation file"
        
        description = finding.get('description', '')
        title = finding.get('title', '')
        
        # Handle None values
        if description is None:
            description = ''
        if title is None:
            title = ''
            
        combined_text = f"{title} {description}".lower()
        
        # Check DOS patterns
        for pattern in cls._DOS_PATTERNS:
            if pattern.search(combined_text):
                return "Generic DOS/resource exhaustion finding (low signal)"
        
        
        # Check rate limiting patterns  
        for pattern in cls._RATE_LIMITING_PATTERNS:
            if pattern.search(combined_text):
                return "Generic rate limiting recommendation"
        
        # Check resource patterns - always exclude
        for pattern in cls._RESOURCE_PATTERNS:
            if pattern.search(combined_text):
                return "Resource management finding (not a security vulnerability)"
        
        # Check open redirect patterns
        for pattern in cls._OPEN_REDIRECT_PATTERNS:
            if pattern.search(combined_text):
                return "Open redirect vulnerability (not high impact)"
            
        # Check regex injection patterns
        for pattern in cls._REGEX_INJECTION:
            if pattern.search(combined_text):
                return "Regex injection finding (not applicable)"
        
        # Check memory safety patterns - exclude if NOT in C/C++ files
        c_cpp_extensions = {'.c', '.cc', '.cpp', '.h'}
        file_ext = ''
        if '.' in file_path:
            file_ext = f".{file_path.lower().split('.')[-1]}"
        
        # If file doesn't have a C/C++ extension (including no extension), exclude memory safety findings
        if file_ext not in c_cpp_extensions:
            for pattern in cls._MEMORY_SAFETY_PATTERNS:
                if pattern.search(combined_text):
                    return "Memory safety finding in non-C/C++ code (not applicable)"
        
        # Check SSRF patterns - exclude if in HTML files only
        html_extensions = {'.html'}
        
        # If file has HTML extension, exclude SSRF findings
        if file_ext in html_extensions:
            for pattern in cls._SSRF_PATTERNS:
                if pattern.search(combined_text):
                    return "SSRF finding in HTML file (not applicable to client-side code)"
        
        return None
# --- end of verbatim copy ------------------------------------------------------


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _is_num(v: Any) -> bool:
    return (isinstance(v, (int, float))) and not isinstance(v, bool)


def validate_finding(f: Any) -> List[str]:
    errs: List[str] = []
    if not isinstance(f, dict):
        return ["finding is not an object"]
    for key in REQUIRED_STR:
        if not isinstance(f.get(key), str) or not f.get(key).strip():
            errs.append(f"missing or empty '{key}'")
    if not _is_int(f.get("line")) or f.get("line") < 1:
        errs.append("line must be an integer >= 1")
    if f.get("severity") not in LABELS:
        errs.append("severity must be HIGH, MEDIUM or LOW")
    c = f.get("confidence")
    if not _is_num(c) or not 0.0 <= float(c) <= 1.0:
        errs.append("confidence must be a number in [0, 1]")
    if "title" in f and f["title"] is not None and not isinstance(f["title"], str):
        errs.append("title must be a string")
    if isinstance(f.get("file"), str) and (f["file"].startswith("/") or ".." in f["file"].split("/")):
        errs.append("file must be a relative path inside the repository")
    for key in ("description", "exploit_scenario", "recommendation", "title", "category"):
        if isinstance(f.get(key), str) and contains_secret(f[key]):
            errs.append(f"'{key}' reproduces a secret value")
    return errs


def validate_scan(obj: Any, expected_files: List[str]) -> Tuple[List[dict], List[str]]:
    """Validate scanner output. Returns (findings, errors); any error means
    the run is incomplete. Coverage: every expected file must be reviewed."""
    errors: List[str] = []
    if not isinstance(obj, dict):
        return [], ["scan output is not an object"]
    raw = obj.get("findings")
    if not isinstance(raw, list):
        errors.append("'findings' must be a list")
        raw = []
    summary = obj.get("analysis_summary")
    if not isinstance(summary, dict):
        errors.append("'analysis_summary' missing")
        summary = {}
    if summary.get("review_completed") is not True:
        errors.append("analysis_summary.review_completed is not true")
    reviewed = summary.get("reviewed_files")
    if not isinstance(reviewed, list) or not all(isinstance(x, str) for x in reviewed):
        errors.append("analysis_summary.reviewed_files must be a list of paths")
        reviewed = []
    missing = sorted(set(expected_files) - set(reviewed))
    for path in missing:
        errors.append(f"coverage: {path} not reviewed")
    findings: List[dict] = []
    for i, f in enumerate(raw):
        errs = validate_finding(f)
        if errs:
            errors.extend(f"finding {i}: {e}" for e in errs)
        else:
            findings.append(dict(f))
    return findings, errors


def finding_digest(f: dict) -> str:
    """SHA-256 of the canonical JSON of one scanner finding; binds a verdict
    to the exact finding it judged."""
    import hashlib
    import json
    return hashlib.sha256(json.dumps(f, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def validate_verdict(obj: Any) -> Tuple[Optional[dict], Optional[str]]:
    if not isinstance(obj, dict):
        return None, "verdict is not an object"
    if not _is_int(obj.get("confidence_score")) or not 1 <= obj["confidence_score"] <= 10:
        return None, "confidence_score must be an integer 1-10"
    if not isinstance(obj.get("keep_finding"), bool):
        return None, "keep_finding must be a boolean"
    return obj, None


def _in_dirs(path: str, dirs: List[str]) -> bool:
    for d in dirs:
        d = d.strip().strip("/")
        if d and (path == d or path.startswith(d + "/")):
            return True
    return False


def apply(findings: List[dict], verdicts: List[Optional[dict]],
          excluded_dirs: List[str]) -> Tuple[List[dict], List[dict], str]:
    """Filter in order: trusted excluded dirs, hard exclusions, scan
    confidence, verifier rule. A missing verdict makes the run incomplete."""
    if len(verdicts) != len(findings):
        return [], [], "incomplete"
    kept: List[dict] = []
    excluded: List[dict] = []
    incomplete = False
    for f, v in zip(findings, verdicts):
        reason = None
        if _in_dirs(f["file"], excluded_dirs):
            reason = "excluded directory (trusted config)"
        else:
            reason = HardExclusionRules.get_exclusion_reason(f)
        if reason is None and float(f["confidence"]) < SCAN_MIN_CONFIDENCE:
            reason = f"scan confidence {f['confidence']} < {SCAN_MIN_CONFIDENCE}"
        if reason is None:
            if v is None:
                incomplete = True
                continue
            if not v["keep_finding"]:
                reason = "verifier: keep_finding false"
            elif v["confidence_score"] < VERIFY_MIN_CONFIDENCE:
                reason = f"verifier confidence {v['confidence_score']} < {VERIFY_MIN_CONFIDENCE}"
        if reason:
            excluded.append({**f, "excluded_reason": reason})
        else:
            kept.append({**f, "label": LABELS[f["severity"]],
                         "verifier_confidence": v["confidence_score"]})
    if incomplete:
        return [], excluded, "incomplete"
    return kept, excluded, ("ready_with_findings" if kept else "ready_clean")


# --- secrets -----------------------------------------------------------------
SECRET_PATTERNS: List[Pattern] = [
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"sk-ant-[A-Za-z0-9_\-]{10,}"),
    re.compile(r"\bsk-[A-Za-z0-9]{20,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[abpr]-[A-Za-z0-9\-]{10,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?i)\b(password|passwd|secret|token|api[_-]?key)\b\s*[:=]\s*[\"']?[^\s\"']{8,}"),
]


def contains_secret(text: str) -> bool:
    return any(p.search(text or "") for p in SECRET_PATTERNS)


_SECRETISH_LINE = re.compile(r"(?i)(key|token|secret|passw|cred|auth|bearer)")
_LITERAL = re.compile(r"[\"'`]([^\"'`\s]{8,})[\"'`]")


def quotes_line_secret(finding: dict, line_text: str) -> bool:
    """True if a finding reproduces a string literal from a credential-like
    source line (e.g. token = "abc..."), even when no pattern matches."""
    if not line_text or not _SECRETISH_LINE.search(line_text):
        return False
    literals = _LITERAL.findall(line_text)
    texts = " ".join(str(finding.get(k) or "") for k in
                     ("title", "description", "exploit_scenario", "recommendation", "category"))
    return any(lit in texts for lit in literals)


def redact(text: str) -> str:
    """Secondary safeguard only; findings that quote secrets are rejected."""
    out = text or ""
    for p in SECRET_PATTERNS:
        out = p.sub("[REDACTED]", out)
    return out


def escape_markers(text: str) -> str:
    return (text or "").replace("<!--", "&lt;!--").replace("-->", "--&gt;")
