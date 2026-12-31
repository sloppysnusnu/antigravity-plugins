# Autoclave

Autoclave is an offline, zero-dependency, stdlib-only Python plugin for auditing installed AI agent skills, plugins, rules, hooks, and MCP configs and optimizing owned skill trigger descriptions across Antigravity, Claude Code, Cursor, Codex, and Gemini CLI. Everything runs locally with no third-party packages, proxies, or API keys required.

## Bundled Skills

- **`skill-plugin-audit`** (`skills/skill-plugin-audit/`): Read-only inventory, token-budget, SHA-256 integrity snapshot, static lint, security/AST/MCP CVE-class, SARIF 2.1.0, and opt-in TOFU hash-pinning checks, plus a verification gate for controlled `RED`/`GREEN` TDD evals and transcript adherence.
- **`skill-trigger-optimizer`** (`skills/skill-trigger-optimizer/`): Tunes `OWNED` skill YAML descriptions (single or pairwise) against the full host catalog using BM25 competitor ranking, blinded train-only rewriting, paired order shuffling, slop/drift hygiene checks, a 1-shot held-out gate, and atomic apply-with-rollback.

## Multi-Harness Support

Both skills default to `--harness antigravity` (exact backwards compatibility). Pass `--harness <csv|all>` (`antigravity`, `claude-code`, `cursor`, `codex`, `gemini-cli`, or `all`) and optional `--workspace <dir>` to `audit_tools.py` (`snapshot`, `pin`, `inventory`, `lint`, `verify`) and `optimizer_tools.py` (`prepare`, `apply`) to scan or optimize across multiple harnesses with path deduplication and cross-harness collision checks.

## Opt-In TOFU Hash-Pinning

Pin MCP tool schemas, secret-safe server config metadata, and skill/rule/hook file hashes across sessions without a proxy or third-party dependencies:

```powershell
# Create baseline lockfile outside scanned roots (refuses lint errors unless --allow-errors)
python -B skills/skill-plugin-audit/scripts/audit_tools.py pin --out pins.json

# Verify during lint (no behavior change when --pins is omitted)
python -B skills/skill-plugin-audit/scripts/audit_tools.py lint --pins pins.json

# Selectively re-approve a drifted or removed item (or <server>/ prefix)
python -B skills/skill-plugin-audit/scripts/audit_tools.py pin --pins pins.json --update <selector>
```

## Standalone CLI & Repo CI

Run Autoclave directly as a zero-dependency standalone CLI (PEP 621 `pyproject.toml`, Python >=3.11) or in GitHub Actions via the composite `action.yml`:

```bash
# Standalone CLI (uvx / pipx)
uvx --from . autoclave lint --workspace . --harness all --fail-on error --sarif-out autoclave.sarif
```

```yaml
# .github/workflows/autoclave.yml
- uses: ./ # or owner/autoclave@v1
  with:
    workspace: "."
    harness: "all"
    fail-on: "error" # error | warning | none
    sarif-out: "autoclave.sarif"
    upload-sarif: "true"
```

## Portability

All scripts resolve sibling paths relative to the plugin layout and run with standard library Python only (no third-party dependencies required). Always invoke Python with `-B` to avoid writing `__pycache__` directories inside the plugin bundle. `audit_tools.py` optionally runs `node`, `bash`, or `pwsh` syntax checks when those binaries are on `PATH` (pass `--skip-external-syntax` to disable).

## Scope & Complementary Tools

Autoclave focuses on local, offline auditing and trigger optimization. If you also need live MCP traffic proxying or Toxic Flow Analysis, pair it with `mcp-scan`; for remote MCP server scanning, use Cisco `mcp-scanner`; for Python dependency CVE scanning, use `pip-audit`.

## Development

Source and tests live in the dev folder (`C:\dev\autoclave`), not in the installed plugin. Run tests from the dev root:

```powershell
python -B -m unittest discover -s tests -p 'test_*.py'
```

Deploy runtime files only (runs tests, syncs `plugin.json`, `README.md`, `LICENSE`, `assets/`, `lib/`, `skills/`, then `agy plugin validate --strict`):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1
```
