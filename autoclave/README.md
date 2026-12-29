# Autoclave

Skills-only Antigravity plugin for auditing installed customizations and optimizing owned skill trigger descriptions.

## Bundled Skills

- **`skill-plugin-audit`** (`skills/skill-plugin-audit/`): Read-only audit across all installed skills, plugins, global rules, hooks, and MCP configs, or targeted full/quick static checks on a single skill or plugin.
- **`skill-trigger-optimizer`** (`skills/skill-trigger-optimizer/`): Remediates skill trigger collisions, under-triggering, or over-triggering by tuning owned skill YAML descriptions against the full host catalog.

## Multi-Harness Support

Both skills default to `--harness antigravity` (exact backwards compatibility). Pass `--harness <csv|all>` (`antigravity`, `claude-code`, `cursor`, `codex`, `gemini-cli`, or `all`) and optional `--workspace <dir>` to `audit_tools.py` (`snapshot`, `inventory`, `lint`, `verify`) and `optimizer_tools.py prepare` to scan or optimize across multiple harnesses with path deduplication and cross-harness collision checks.

## Portability

All scripts resolve sibling paths relative to the plugin layout and run with standard library Python only (no third-party dependencies required). Always invoke Python with `-B` to avoid writing `__pycache__` directories inside the plugin bundle.

## Running Tests

From the plugin root directory:

```powershell
python -B -m unittest discover -s tests -p test_*.py
```
