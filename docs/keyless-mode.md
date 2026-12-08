# Keyless mode (Claude subscription, no API key)

The `pr-security-review` plugin runs the same security review as this Action inside a Claude Code session on your Claude subscription. Analysis and publication are separate programs:

1. **Analysis** (Claude Code): `/pr-security-review:pr-security-review OWNER/REPO N` produces `artifact.json`. It never writes to GitHub.
2. **Publication** (you, on your machine, with your own `gh` login): `python3 plugins/pr-security-review/scripts/publish.py publish ARTIFACT`.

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

The publisher re-validates the artifact, refuses it if the PR moved or closed, takes a per-PR lock (`refs/pr-security-review/pr-N/publish-lock`), posts one COMMENT review, writes `refs/pr-security-review/pr-N/record-K` and releases the lock. This needs Contents: write on the repository. These refs are ordinary repository state, visible to anyone who can read the repository.

`--best-effort` skips the refs. Duplicate prevention and the 5-review cap are then **not guaranteed**.

## Unknown outcomes

`publication_unknown` means GitHub may or may not have accepted a write. The lock stays in place and nothing is retried.

```
python3 plugins/pr-security-review/scripts/publish.py reconcile OWNER/REPO N        # read-only report
python3 plugins/pr-security-review/scripts/publish.py repair OWNER/REPO N --run-id ID --confirm-stopped "session X ended"
```

`repair` waits until the lock is at least 15 minutes old, records a review that did land, and releases the lock.

## Not supported in v0.1.0

- Publishing from a Claude session, and automatic publication.
- GitHub PR-triggered sessions (they start at the PR head, so the PR's own settings would load).
