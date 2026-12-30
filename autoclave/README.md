# Autoclave

Autoclave is a zero-dependency, stdlib-only Python plugin that audits installed AI agent skills, plugins, rules, hooks, and MCP configs and tunes owned skill trigger descriptions across Antigravity, Claude Code, Cursor, Codex, and Gemini CLI. Its `skill-plugin-audit` skill runs read-only inventory, token-budget, SHA-256 integrity snapshot, static lint, security/AST/MCP CVE-class, SARIF 2.1.0, and opt-in TOFU hash-pinning checks, alongside a verification gate for controlled `RED`/`GREEN` TDD evals and transcript adherence. Its `skill-trigger-optimizer` companion tunes `OWNED` skill YAML descriptions (single or pairwise) against the full host catalog using BM25 competitor ranking, blinded train-only rewriting, paired order shuffling, slop/drift hygiene checks, a 1-shot held-out gate, and atomic apply-with-rollback. Everything runs offline with no third-party packages, proxies, or API keys required.

## Bundled Skills

- **`skill-plugin-audit`** (`skills/skill-plugin-audit/`): Read-only audit across all installed skills, plugins, global rules, hooks, and MCP configs, or targeted full/quick static checks on a single skill or plugin.
- **`skill-trigger-optimizer`** (`skills/skill-trigger-optimizer/`): Remediates skill trigger collisions, under-triggering, or over-triggering by tuning owned skill YAML descriptions against the full host catalog.

## Multi-Harness Support

Both skills default to `--harness antigravity` (exact backwards compatibility). Pass `--harness <csv|all>` (`antigravity`, `claude-code`, `cursor`, `codex`, `gemini-cli`, or `all`) and optional `--workspace <dir>` to `audit_tools.py` (`snapshot`, `pin`, `inventory`, `lint`, `verify`) and `optimizer_tools.py prepare` to scan or optimize across multiple harnesses with path deduplication and cross-harness collision checks.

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

## Portability

All scripts resolve sibling paths relative to the plugin layout and run with standard library Python only (no third-party dependencies required). Always invoke Python with `-B` to avoid writing `__pycache__` directories inside the plugin bundle.

## Running Tests

From the plugin root directory:

```powershell
python -B -m unittest discover -s tests -p test_*.py
```
