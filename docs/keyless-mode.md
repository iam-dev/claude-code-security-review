# Keyless mode (Claude subscription, no API key)

The `pr-security-review` plugin runs the same security review as this Action inside a Claude Code session on your Claude subscription. Analysis and publication are separate programs:

1. **Analysis** (Claude Code): `/pr-security-review:pr-security-review OWNER/REPO N` produces `artifact.json`. The analysis scripts only read from GitHub.
2. **Publication** (you, on your machine, with your own `gh` login): `python3 plugins/pr-security-review/scripts/publish.py publish ARTIFACT`.

> **The analysis CLI being read-only does not make the Claude session read-only.** The session that runs the skill keeps whatever GitHub access and tools that session has (for example a connected GitHub account, `gh`, or a GitHub connector). Run analysis where you are comfortable with that access; the separation only guarantees that `run.py` itself never writes.

The artifact holds findings, snapshot SHAs and per-file commentable line numbers; it contains no raw diff text. The publisher does not trust it for anything security-relevant: it re-reads the PR's head repository and merge base from GitHub and refuses the artifact on any mismatch.

## Install

```
/plugin marketplace add iam-dev/claude-code-security-review
/plugin install pr-security-review@iam-dev-security
```

## Allowlist (required)

Analysis and publication refuse any repository that is not listed in `~/.config/pr-security-review/allowlist.json` (or the file named by `PR_SECURITY_REVIEW_ALLOWLIST`):

```json
{"repos": {"owner/repo": {"forks": false, "exclude_dirs": ["docs"], "generated_globs": ["*.pb.go"], "publisher_id": 12345}}}
```

A repository may add exclusions in `.github/pr-security-review.json`; it is read at the merge-base commit, never from the PR.

## Publishing

```
python3 plugins/pr-security-review/scripts/publish.py publish /path/artifact.json --dry-run
python3 plugins/pr-security-review/scripts/publish.py publish /path/artifact.json
```

The publisher re-validates the artifact (schema, scan confidence ≥ 0.7, verifier confidence ≥ 8), refuses it if the PR moved or closed or its head repository or merge base differ from GitHub, takes a per-PR lock owned by this publisher invocation only (`refs/pr-security-review/pr-N/publish-lock`), posts one COMMENT review, writes `refs/pr-security-review/pr-N/record-K` and releases the lock. This needs Contents: write on the repository. These refs are ordinary repository state, visible to anyone who can read the repository.

`--best-effort` skips the refs. Duplicate prevention and the 5-review cap are then **not guaranteed**.

## Unknown outcomes

`publication_unknown` means GitHub may or may not have accepted a write. The lock stays in place and nothing is retried.

```
python3 plugins/pr-security-review/scripts/publish.py reconcile OWNER/REPO N        # read-only report
python3 plugins/pr-security-review/scripts/publish.py repair OWNER/REPO N --run-id ID --confirm-stopped "session X ended"
```

`repair` waits until the lock is at least 15 minutes old. If a valid review for the run exists on the commit the lock recorded, it writes the missing record and releases the lock. If no review is visible, the original POST may still land, so the lock is kept (`publication_unknown`). Only if you accept that a duplicate review may be posted:

```
python3 plugins/pr-security-review/scripts/publish.py repair OWNER/REPO N --run-id ID --confirm-stopped "session X ended" \
  --abandon-unresolved "I accept that a duplicate review may be posted"
```

The 15 minutes count from lock creation, not from when the publishing process stopped; make sure it has stopped before running `repair`.

## Not supported in v0.1.0

- Publishing from a Claude session, and automatic publication.
- GitHub PR-triggered sessions (they start at the PR head, so the PR's own settings would load).
