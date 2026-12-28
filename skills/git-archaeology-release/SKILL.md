---
name: git-archaeology-release
description: >-
  Use when hunting git regressions (bisect/pickaxe/blame), auditing commit
  ranges, recovering lost commits (reflog/fsck), or cutting/validating SemVer
  tags and changelogs (not worktree setup or branch integration).
---

# Git Archaeology & Release Hygiene

## 1. Non-Destructive Inspection First
- Never run `git reset --hard`, `git clean -fd`, or force-pushes during forensics. Inspect read-only first, and recover dropped commits by pinning a branch (`git branch recover-<id> <sha>`).

## 2. Forensics Gotchas & Workflows
- **Pickaxe & merges (`git log`)**: `-S` matches net occurrence count changes; `-G` matches any diff line regex. Both skip merge diffs by default—pass `-m` (or `--first-parent`) when a regression may live in a merge resolution. Use `git log -L` / `--follow` across renames.
- **Blame & `.git-blame-ignore-revs`**: Use `git blame -w -C -C -C <file>`. `.git-blame-ignore-revs` requires **full unabbreviated hashes** (40-char SHA-1 / 64-char SHA-256). Short hashes abort with exit `128`; nonexistent full SHAs silently exit `0`—verify every hash with `git cat-file -t <sha> == commit`.
- **Automated `git bisect run`**: Start on a clean tree, pass `--term-old`/`--term-new` for fixes or speed changes, and always run `git bisect reset`. Exit contract: `0` good, `1..127` (except `125`) bad, `125` skip, `128..255` abort.
- **Series diff & recovery**: Use `git range-diff` (tune `--creation-factor`, default `60`) for rebased series. Reflogs expire after `90d` reachable / `30d` unreachable; after expiry, run `git fsck --no-reflogs --lost-found` and inspect `.git/lost-found/commit/`.
- See [references/forensics-and-release-ref.md](references/forensics-and-release-ref.md) for the full command matrix, exit-code table, and official SemVer 2.0.0 regex.

## 3. Release-Engineering Hygiene
- Require an empty `git status --porcelain=v1 --untracked-files=all` and no in-progress merge, rebase, bisect, or cherry-pick.
- Cut annotated SemVer tags with `git tag -a vX.Y.Z -m "Release vX.Y.Z"` (or `-s`). Lightweight tags are ignored by `git describe` by default and skipped by `git push --follow-tags`.
- Omit the leading `v` in Keep a Changelog `## [X.Y.Z] - YYYY-MM-DD` headings, review `<prev-tag>..HEAD`, and emit `SHA256SUMS` for release artifacts. Use `security-audit` for adversarial lockfile diffing.

## 4. Automated Release Verification Script
- Run the stdlib verifier before cutting or pushing a release tag (`0` pass, `1` hygiene fail, `2` invalid path/non-git dir/bad args):
  ```powershell
  python scripts/check_release_hygiene.py <repo-path> --tag v1.2.3
  python scripts/check_release_hygiene.py <repo-path> --tag v1.2.3 --pre-tag --check-changelog --check-ignore-revs
  ```
