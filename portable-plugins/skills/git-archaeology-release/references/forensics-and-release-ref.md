# Git Forensics & Release Hygiene Reference

## 1. `git bisect run` Exit-Code Contract

| Exit Code | Meaning | Git Action |
| :--- | :--- | :--- |
| `0` | Good / old | Mark revision good; bisect forward |
| `1..124`, `126`, `127` | Bad / new | Mark revision bad; bisect backward |
| `125` | Untestable (e.g., build failure) | Auto-skip revision (`git bisect skip`) |
| `128..255` | Fatal / signal (e.g., `exit -1` → `255`) | Abort `git bisect run` immediately |

## 2. Forensics Command Quick Reference

| Goal | Command | Notes |
| :--- | :--- | :--- |
| When token count changed | `git log -S "<str>" --oneline` | Add `--pickaxe-regex` for regex, `--pickaxe-all` for full commit, `-m` for merges |
| When diff lines matched regex | `git log -G "<regex>" -p` | Matches edits even when total occurrence count stays equal |
| Line / function evolution | `git log -L 40,60:path/file` or `git log -L :fn:path/file` | Follows renames; language hunk headers driven by `.gitattributes` `diff=<lang>` |
| Deep copy/move blame | `git blame -w -C -C -C <file>` | `-C` ×1 same commit, ×2 creation commit, ×3 any commit |
| Find when line vanished | `git blame --reverse <old>..<new> -- <file>` | Shows last commit where each line still existed |
| Compare rebased patch series | `git range-diff <old-base>..<old-tip> <new-base>..<new-tip>` | Tune `--creation-factor=<pct>` (default `60`); `--left-only`/`--right-only` filters |
| Inspect tag object type | `git for-each-ref --sort=-v:refname --format="%(refname:short) %(objecttype) %(creatordate:short)" refs/tags` | `tag` = annotated/signed; `commit` = lightweight |
| Recover expired/dangling commits | `git fsck --no-reflogs --lost-found` | Inspect `.git/lost-found/commit/<sha>` with `git show`, restore via `git branch recover <sha>` |

## 3. SemVer 2.0.0 Official Regex (PCRE / Python / Go)

```regex
^(?P<major>0|[1-9]\d*)\.(?P<minor>0|[1-9]\d*)\.(?P<patch>0|[1-9]\d*)(?:-(?P<prerelease>(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\+(?P<buildmetadata>[0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$
```

- Tag naming: `v1.2.3` is a common Git tag convention; the semantic version itself is `1.2.3` (no leading `v`).
- Precedence: `1.0.0-alpha < 1.0.0-alpha.1 < 1.0.0-beta < 1.0.0`. Build metadata (`+...`) is ignored when determining version precedence.

## 4. Keep a Changelog 1.1.0 Structure

- Required heading format: `## [Unreleased]` at top, followed by reverse-chronological releases `## [X.Y.Z] - YYYY-MM-DD` (append `[YANKED]` if pulled).
- Standard `###` subsections only: `Added`, `Changed`, `Deprecated`, `Removed`, `Fixed`, `Security`.
- Link version headings at bottom with diff compare URLs (e.g., `[1.2.3]: https://.../compare/v1.2.2...v1.2.3`).

## 5. Lockfile & Checksum Verification Matrix

| Ecosystem | Frozen / Lockfile Verification | Artifact Checksum / Integrity |
| :--- | :--- | :--- |
| Node (npm / pnpm / yarn) | `npm ci` / `pnpm install --frozen-lockfile` / `yarn install --immutable` (v2+; `--frozen-lockfile` on v1) | Lockfile `integrity` SRI hashes; `npm pack --dry-run` |
| Python (uv / pip / Poetry) | `uv sync --locked` (`uv lock --check`) / `pip install --require-hashes -r requirements.txt` | Wheel/sdist SHA-256 via `Get-FileHash -Algorithm SHA256` / `sha256sum` |
| Rust (Cargo) | `cargo build --locked` / `cargo test --locked` | `Cargo.lock` checksums; `cargo package --list` |
| Go | `go mod verify` / `go test -mod=readonly ./...` | `go.sum` module checksum database verification |
| Generic release artifacts | Commit range review: `git log --no-merges --oneline <prev-tag>..HEAD`; use `security-audit` for adversarial lockfile diffing | Generate `SHA256SUMS` and verify before publishing; push with `git push origin main --follow-tags` |
