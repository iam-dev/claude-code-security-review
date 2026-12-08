"""Thin wrapper around `gh api` (REST only).

Every caller passes a `runner`, so tests can substitute a fake GitHub.
A runner takes (args, stdin_bytes) and returns stdout bytes, raising
GhError for a definite HTTP rejection and AmbiguousError when the outcome
of the request is unknown (timeout, connection reset, 5xx).
"""
from __future__ import annotations

import json
import re
import subprocess
from typing import Any, Callable, Optional

Runner = Callable[[list, Optional[bytes]], bytes]

DEFAULT_TIMEOUT = 60


class GhError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(f"HTTP {status}: {message}")
        self.status = status
        self.message = message


class AmbiguousError(Exception):
    """The request may or may not have taken effect."""


_STATUS_RE = re.compile(r"HTTP (\d{3})")


def default_runner(args: list, stdin: Optional[bytes] = None) -> bytes:
    try:
        proc = subprocess.run(["gh", *args], input=stdin, capture_output=True,
                              timeout=DEFAULT_TIMEOUT)
    except subprocess.TimeoutExpired as exc:
        raise AmbiguousError(f"timeout: {' '.join(args[:4])}") from exc
    if proc.returncode == 0:
        return proc.stdout
    err = (proc.stderr or b"").decode("utf-8", "replace")
    m = _STATUS_RE.search(err)
    if not m:
        raise AmbiguousError(err.strip()[:300] or "gh failed without HTTP status")
    status = int(m.group(1))
    if status >= 500:
        raise AmbiguousError(f"HTTP {status}: {err.strip()[:300]}")
    raise GhError(status, err.strip()[:500])


def api(path: str, runner: Runner = default_runner, method: str = "GET",
        body: Optional[dict] = None, accept: Optional[str] = None,
        raw: bool = False) -> Any:
    args = ["api"]
    if method != "GET":
        args += ["-X", method]
    if accept:
        args += ["-H", f"Accept: {accept}"]
    args.append(path)
    stdin = None
    if body is not None:
        args += ["--input", "-"]
        stdin = json.dumps(body).encode()
    out = runner(args, stdin)
    if raw:
        return out
    if not out or not out.strip():
        return None
    return json.loads(out)


def paged(path: str, runner: Runner = default_runner, per_page: int = 100,
          max_pages: int = 100) -> list:
    """Page with per_page/page until a short page (never `--paginate`)."""
    sep = "&" if "?" in path else "?"
    items: list = []
    for page in range(1, max_pages + 1):
        chunk = api(f"{path}{sep}per_page={per_page}&page={page}", runner)
        if not isinstance(chunk, list):
            raise GhError(0, f"expected a list from {path}")
        items.extend(chunk)
        if len(chunk) < per_page:
            return items
    raise GhError(0, f"more than {max_pages} pages at {path}")
