"""Feature-grouped unit tests for skill-plugin-audit (inventory discovery, snapshots, budget, and multi-harness)."""

from __future__ import annotations

import io
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True

from _helpers import (
    AUDIT_TOOLS_PATH,
    PLUGIN_ROOT,
    adherence,
    audit_tools,
    constants,
    inventory,
    lint,
    lint_mcp,
    lint_python_ast,
    lint_security,
    make_skill as _make_skill,
    run_audit_cli as _run_cli,
    verify,
    yaml_frontmatter,
)


class TestInventoryAndSnapshots(unittest.TestCase):
    def test_inventory_ownership_strays_orphans_and_budget(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            # Owned standalone skill
            _make_skill(home / ".agents" / "skills", "owned-skill", desc="Use when owning.")
            # Stray file in skills root
            (home / ".agents" / "skills" / "stray.txt").write_text("stray", encoding="utf-8")
            # Builtin skill
            _make_skill(home / ".gemini" / "antigravity" / "builtin" / "skills", "builtin-skill", desc="Builtin.")

            # Plugins: owned, third-party, marketplace, malformed
            p_root = home / ".gemini" / "config" / "plugins"
            # Owned plugin with top-level skills/SKILL.md + companion references/
            p_owned = p_root / "my-plug"
            (p_owned / "skills" / "references").mkdir(parents=True)
            (p_owned / "plugin.json").write_text(json.dumps({"name": "my-plug", "author": "Alice Dev"}), encoding="utf-8")
            (p_owned / "skills" / "SKILL.md").write_text("---\nname: my-plug\ndescription: Top level.\n---\nBody\n", encoding="utf-8")
            (p_owned / "skills" / "references" / "doc.md").write_text("Ref doc", encoding="utf-8")

            # Third-party plugin (disabled via config.json)
            p_tp = p_root / "tp-plug"
            p_tp.mkdir(parents=True)
            (p_tp / "plugin.json").write_text(json.dumps({"name": "tp-plug", "author": "External Corp"}), encoding="utf-8")
            _make_skill(p_tp / "skills", "tp-skill", desc="External skill.")

            # Marketplace plugin
            p_mkt = p_root / "mkt-plug"
            p_mkt.mkdir(parents=True)
            (p_mkt / "plugin.json").write_text(json.dumps({"name": "mkt-plug"}), encoding="utf-8")
            _make_skill(p_mkt / "skills", "mkt-skill", desc="Marketplace skill.")

            # Malformed plugin.json
            p_bad = p_root / "bad-plug"
            p_bad.mkdir(parents=True)
            (p_bad / "plugin.json").write_text("{not json", encoding="utf-8")

            # config.json with orphaned key + disabled tp-plug + installedFrom mkt-plug
            cfg_dir = home / ".gemini" / "config"
            cfg_dir.mkdir(parents=True, exist_ok=True)
            (cfg_dir / "config.json").write_text(
                json.dumps(
                    {
                        "plugins": {
                            "tp-plug": {"enabled": False},
                            "mkt-plug": {"enabled": True, "installedFrom": "marketplace"},
                            "ghost-plug": {"enabled": True},
                        }
                    }
                ),
                encoding="utf-8",
            )

            # Rules + MCP schemas
            (home / ".gemini" / "GEMINI.md").write_text("Global always-on rule.\n", encoding="utf-8")
            rules_dir = cfg_dir / "rules"
            rules_dir.mkdir(parents=True, exist_ok=True)
            (rules_dir / "cond.md").write_text("---\ndescription: cond\n---\nConditional rule.\n", encoding="utf-8")
            mcp_dir = home / ".gemini" / "antigravity" / "mcp" / "tp-plug_srv"
            mcp_dir.mkdir(parents=True)
            (mcp_dir / "tool.json").write_text('{"name": "t"}', encoding="utf-8")

            out_inv = home / "out" / "inv.json"
            out_bud = home / "out" / "budget.json"
            rc, _, _ = _run_cli(
                [
                    "inventory",
                    "--home", str(home),
                    "--owner", "Alice",
                    "--out", str(out_inv),
                    "--budget-out", str(out_bud),
                ]
            )
            self.assertEqual(rc, 0)

            inv = json.loads(out_inv.read_text(encoding="utf-8"))
            by_plugin = {p["name"]: p for p in inv["plugins"]}
            self.assertEqual(by_plugin["my-plug"]["ownership"], "OWNED")
            self.assertEqual(by_plugin["tp-plug"]["ownership"], "THIRD_PARTY_LOCAL")
            self.assertFalse(by_plugin["tp-plug"]["enabled"])
            self.assertEqual(by_plugin["mkt-plug"]["ownership"], "MARKETPLACE")
            self.assertEqual(by_plugin["bad-plug"]["ownership"], "UNKNOWN")
            self.assertEqual(len(inv["plugin_errors"]), 1)
            self.assertEqual(inv["orphaned_config_keys"], ["ghost-plug"])
            # Companion references/ under top-level skills/ should NOT be flagged as stray
            self.assertTrue(any("stray.txt" in s for s in inv["stray_items"]))
            self.assertFalse(any("references" in s for s in inv["stray_items"]))

            budget = json.loads(out_bud.read_text(encoding="utf-8"))
            self.assertGreater(budget["always_on_rules_est_tokens"], 0)
            self.assertGreater(budget["conditional_rules_est_tokens"], 0)
            self.assertGreater(budget["enabled_skill_frontmatter_est_tokens"], 0)
            self.assertGreater(budget["disabled_skill_frontmatter_est_tokens"], 0)
            self.assertGreater(budget["disabled_mcp_schema_est_tokens"], 0)

            # Target resolution: missing and ambiguous name checks
            _make_skill(home / ".gemini" / "config" / "skills", "owned-skill", desc="Duplicate name.")
            with redirect_stderr(io.StringIO()):
                inv2, _ = audit_tools.scan_inventory(home, [])
            with self.assertRaises(LookupError):
                audit_tools.resolve_target(inv2, "skill:owned-skill-missing")
            # Two skills share name 'owned-skill' -> resolving by folder/name when slug doesn't match uniquely
            _make_skill(home / ".agents" / "skills", "dup-a", name="shared-name", desc="A.")
            _make_skill(home / ".agents" / "skills", "dup-b", name="shared-name", desc="B.")
            with redirect_stderr(io.StringIO()):
                inv3, _ = audit_tools.scan_inventory(home, [])
            with self.assertRaisesRegex(LookupError, "Ambiguous"):
                audit_tools.resolve_target(inv3, "skill:shared-name")
            # Slug lookup still unique
            res = audit_tools.resolve_target(inv2, "skill:owned-skill-2")
            self.assertEqual(res["spec"], "skill:owned-skill-2")

    def test_snapshot_pass_and_detects_modifications_and_skipped_dirs(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            sdir = _make_skill(home / ".agents" / "skills", "snap-skill")
            pre = home / "pre.json"
            post_ok = home / "post_ok.json"
            post_bad = home / "post_bad.json"

            rc, _, _ = _run_cli(["snapshot", "--home", str(home), "--target", "skill:snap-skill", "--out", str(pre)])
            self.assertEqual(rc, 0)

            rc, out, _ = _run_cli(
                ["snapshot", "--home", str(home), "--target", "skill:snap-skill", "--out", str(post_ok), "--diff", str(pre)]
            )
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["status"], "PASS")

            # Mutate file + add __pycache__ skipped dir
            (sdir / "SKILL.md").write_text("---\nname: snap-skill\ndescription: Changed.\n---\n", encoding="utf-8")
            (sdir / "extra.txt").write_text("new", encoding="utf-8")
            (sdir / "__pycache__").mkdir()
            (sdir / "__pycache__" / "x.pyc").write_bytes(b"\x00\x01")

            rc, out, _ = _run_cli(
                ["snapshot", "--home", str(home), "--target", "skill:snap-skill", "--out", str(post_bad), "--diff", str(pre)]
            )
            self.assertEqual(rc, 1)
            diff = json.loads(out)
            self.assertEqual(diff["status"], "INTEGRITY_FAILED")
            self.assertEqual(len(diff["modified"]), 1)
            self.assertEqual(len(diff["added"]), 1)
            self.assertEqual(len(diff["skipped_dirs_added"]), 1)

    def test_snapshot_target_mismatch_returns_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            _make_skill(home / ".agents" / "skills", "s1")
            pre = home / "pre.json"
            post = home / "post.json"
            _run_cli(["snapshot", "--home", str(home), "--out", str(pre)])
            rc, _, err = _run_cli(
                ["snapshot", "--home", str(home), "--target", "skill:s1", "--out", str(post), "--diff", str(pre)]
            )
            self.assertEqual(rc, 2)
            self.assertIn("target mismatch", err)

    def test_default_antigravity_preserves_exact_18_roots(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            roots_default = audit_tools.get_candidate_roots(home)
            roots_explicit = audit_tools.get_candidate_roots(home, harnesses=("antigravity",), workspace=None)
            self.assertEqual(len(roots_default), 18)
            self.assertEqual(list(roots_default.keys()), list(roots_explicit.keys()))
            self.assertEqual(list(roots_default.values()), list(roots_explicit.values()))

    def test_unknown_harness_fails_fast_nonzero(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            out_path = home / "out.json"
            for cmd in (
                ["snapshot", "--home", str(home), "--harness", "bogus", "--out", str(out_path)],
                ["inventory", "--home", str(home), "--harness", "antigravity,bogus", "--out", str(out_path)],
                ["lint", "--home", str(home), "--harness", "all,nope", "--out", str(out_path)],
                ["verify", "--audit-dir", str(home), "--harness", "unknown-h"],
            ):
                rc, _, err = _run_cli(cmd)
                self.assertEqual(rc, 2, f"expected exit 2 for {cmd}")
                self.assertIn("Unknown harness", err)

    def test_each_harness_discovery_and_dedup(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            ws = Path(tmp) / "workspace"
            home.mkdir()
            ws.mkdir()

            # antigravity
            _make_skill(home / ".agents" / "skills", "agy-skill", desc="Use when agy.")
            # claude-code (home + ws)
            _make_skill(home / ".claude" / "skills", "cc-skill", desc="Use when claude.")
            cc_plug = home / ".claude" / "plugins" / "cc-plug"
            cc_plug.mkdir(parents=True)
            (cc_plug / "plugin.json").write_text(json.dumps({"name": "cc-plug"}), encoding="utf-8")
            (home / ".claude" / "CLAUDE.md").write_text("Global Claude rules.\n", encoding="utf-8")
            (home / ".claude" / "settings.json").write_text("{}", encoding="utf-8")
            (home / ".claude.json").write_text("{}", encoding="utf-8")
            _make_skill(ws / ".claude" / "skills", "ws-cc-skill", desc="Use when ws claude.")
            (ws / ".claude" / "commands").mkdir(parents=True)
            (ws / ".claude" / "commands" / "cmd.md").write_text("Command doc.\n", encoding="utf-8")
            (ws / ".claude" / "settings.json").write_text("{}", encoding="utf-8")
            (ws / "CLAUDE.md").write_text("Workspace Claude rules.\n", encoding="utf-8")
            (ws / ".mcp.json").write_text(json.dumps({"mcpServers": {"srv": {"command": "node"}}}), encoding="utf-8")

            # cursor (home + ws)
            _make_skill(home / ".cursor" / "skills", "cur-skill", desc="Use when cursor.")
            (home / ".cursor" / "rules").mkdir(parents=True)
            (home / ".cursor" / "rules" / "global.mdc").write_text(
                "---\ndescription: Global cursor rule\nalwaysApply: true\n---\nAlways on.\n",
                encoding="utf-8",
            )
            (home / ".cursor" / "mcp.json").write_text(json.dumps({"mcpServers": {"c": {"command": "node"}}}), encoding="utf-8")
            _make_skill(ws / ".cursor" / "skills", "ws-cur-skill", desc="Use when ws cursor.")
            (ws / ".cursor" / "rules").mkdir(parents=True)
            (ws / ".cursor" / "rules" / "local.mdc").write_text(
                "---\ndescription: Scoped cursor rule\nalwaysApply: false\n---\nConditional.\n",
                encoding="utf-8",
            )
            (ws / ".cursor" / "mcp.json").write_text("{}", encoding="utf-8")
            (ws / ".cursorrules").write_text("Legacy cursor rules.\n", encoding="utf-8")

            # codex (home + ws)
            _make_skill(home / ".codex" / "skills", "cx-skill", desc="Use when codex.")
            (home / ".codex" / "config.toml").write_text("model = \"gpt\"\n", encoding="utf-8")
            (home / ".codex" / "AGENTS.md").write_text("Codex agents.\n", encoding="utf-8")
            _make_skill(ws / ".codex" / "skills", "ws-cx-skill", desc="Use when ws codex.")
            (ws / "AGENTS.md").write_text("Workspace agents.\n", encoding="utf-8")

            # gemini-cli
            g_ext = home / ".gemini" / "extensions" / "g-ext"
            g_ext.mkdir(parents=True)
            _make_skill(g_ext / "skills", "g-ext-skill", desc="Use when gemini ext.")
            (home / ".gemini" / "settings.json").write_text("{}", encoding="utf-8")

            # Verify --harness all deduplicates resolved paths and records metadata
            all_roots = audit_tools.get_candidate_roots(home, harnesses="all", workspace=ws)
            resolved_paths = [str(p.resolve(strict=False)).lower() for p in all_roots.values()]
            self.assertEqual(len(resolved_paths), len(set(resolved_paths)))

            # When workspace == home, claude/cursor/codex home & ws paths deduplicate cleanly
            same_roots = audit_tools.get_candidate_roots(home, harnesses="all", workspace=home)
            same_resolved = [str(p.resolve(strict=False)).lower() for p in same_roots.values()]
            self.assertEqual(len(same_resolved), len(set(same_resolved)))

            inv_out = Path(tmp) / "inv.json"
            bud_out = Path(tmp) / "budget.json"
            rc, _, _ = _run_cli(
                [
                    "inventory",
                    "--home", str(home),
                    "--workspace", str(ws),
                    "--harness", "all",
                    "--out", str(inv_out),
                    "--budget-out", str(bud_out),
                ]
            )
            self.assertEqual(rc, 0)
            inv = json.loads(inv_out.read_text(encoding="utf-8"))
            self.assertEqual(inv["harnesses"], list(audit_tools.SUPPORTED_HARNESSES))
            self.assertEqual(Path(inv["workspace"]).resolve(), ws.resolve())

            skill_harnesses = {s["name"]: s["harness"] for s in inv["skills"]}
            self.assertEqual(skill_harnesses["agy-skill"], "antigravity")
            self.assertEqual(skill_harnesses["cc-skill"], "claude-code")
            self.assertEqual(skill_harnesses["ws-cc-skill"], "claude-code")
            self.assertEqual(skill_harnesses["cur-skill"], "cursor")
            self.assertEqual(skill_harnesses["ws-cur-skill"], "cursor")
            self.assertEqual(skill_harnesses["cx-skill"], "codex")
            self.assertEqual(skill_harnesses["ws-cx-skill"], "codex")
            self.assertEqual(skill_harnesses["g-ext-skill"], "gemini-cli")

            plug_harnesses = {p["name"]: p["harness"] for p in inv["plugins"]}
            self.assertEqual(plug_harnesses["cc-plug"], "claude-code")
            self.assertEqual(plug_harnesses["g-ext"], "gemini-cli")

            budget = json.loads(bud_out.read_text(encoding="utf-8"))
            by_slug = {e["slug"]: e for e in budget["entries"]}
            self.assertEqual(by_slug["rule--cursor--global"]["kind"], "always_on_rule")
            self.assertEqual(by_slug["rule--cursor--global"]["harness"], "cursor")
            self.assertEqual(by_slug["rule--ws-cursor--local"]["kind"], "conditional_rule")
            self.assertEqual(by_slug["ws_cursorrules"]["kind"], "always_on_rule")
            self.assertEqual(by_slug["mcp--ws-claude"]["kind"], "mcp_schema")
            self.assertEqual(by_slug["mcp--ws-claude"]["tool_count"], 1)

    def test_expanded_non_antigravity_harness_roots(self):
        with tempfile.TemporaryDirectory() as td:
            home = Path(td) / "home"
            ws = Path(td) / "ws"
            home.mkdir()
            ws.mkdir()

            # gemini-cli standalone roots
            _make_skill(home / ".gemini" / "skills", "g-home-skill", desc="Use when g home.")
            (home / ".gemini" / "GEMINI.md").write_text("Gemini home instructions.\n", encoding="utf-8")
            _make_skill(ws / ".gemini" / "skills", "g-ws-skill", desc="Use when g ws.")
            (ws / "GEMINI.md").write_text("Gemini ws instructions.\n", encoding="utf-8")
            (ws / ".gemini" / "settings.json").write_text("{}", encoding="utf-8")

            g_roots = audit_tools.get_candidate_roots(home, harnesses="gemini-cli", workspace=ws)
            self.assertIn("gemini_skills", g_roots)
            self.assertIn("gemini_cli_md", g_roots)
            self.assertIn("ws_gemini_skills", g_roots)
            self.assertIn("ws_gemini_md", g_roots)
            self.assertIn("ws_gemini_settings_json", g_roots)

            g_inv, g_budget = audit_tools.scan_inventory(home, [], harnesses="gemini-cli", workspace=ws)
            g_skills = {s["name"]: s["harness"] for s in g_inv["skills"]}
            self.assertEqual(g_skills["g-home-skill"], "gemini-cli")
            self.assertEqual(g_skills["g-ws-skill"], "gemini-cli")
            g_budget_slugs = {e["slug"] for e in g_budget}
            self.assertIn("gemini_cli_md", g_budget_slugs)
            self.assertIn("ws_gemini_md", g_budget_slugs)

            # cursor standalone roots
            (home / ".cursor").mkdir(parents=True)
            (home / ".cursor" / "hooks.json").write_text("{}", encoding="utf-8")
            (ws / ".cursor").mkdir(parents=True)
            (ws / ".cursor" / "hooks.json").write_text("{}", encoding="utf-8")
            (ws / "AGENTS.md").write_text("Workspace agents.\n", encoding="utf-8")

            cur_roots = audit_tools.get_candidate_roots(home, harnesses="cursor", workspace=ws)
            self.assertIn("cursor_hooks_json", cur_roots)
            self.assertIn("ws_cursor_hooks_json", cur_roots)
            self.assertIn("ws_cursor_agents_md", cur_roots)
            _, cur_budget = audit_tools.scan_inventory(home, [], harnesses="cursor", workspace=ws)
            self.assertIn("ws_cursor_agents_md", {e["slug"] for e in cur_budget})

            # codex standalone roots (.agents/skills home + ws)
            _make_skill(home / ".agents" / "skills", "cx-shared-home", desc="Use when shared home.")
            _make_skill(ws / ".agents" / "skills", "cx-shared-ws", desc="Use when shared ws.")
            cx_roots = audit_tools.get_candidate_roots(home, harnesses="codex", workspace=ws)
            self.assertIn("codex_agents_skills", cx_roots)
            self.assertIn("ws_codex_agents_skills", cx_roots)
            cx_inv, _ = audit_tools.scan_inventory(home, [], harnesses="codex", workspace=ws)
            cx_skills = {s["name"]: s["harness"] for s in cx_inv["skills"]}
            self.assertEqual(cx_skills["cx-shared-home"], "codex")
            self.assertEqual(cx_skills["cx-shared-ws"], "codex")

            # --harness all still deduplicates shared resolved paths
            all_roots = audit_tools.get_candidate_roots(home, harnesses="all", workspace=ws)
            resolved_paths = [str(p.resolve(strict=False)).lower() for p in all_roots.values()]
            self.assertEqual(len(resolved_paths), len(set(resolved_paths)))

    def test_cross_harness_name_collision_warning(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            _make_skill(home / ".agents" / "skills", "shared-tool", desc="Use when agy tool.")
            _make_skill(home / ".claude" / "skills", "shared-tool", desc="Use when claude tool.")

            # Single harness: no cross-harness collision
            rc_single, out_single, _ = _run_cli(
                ["lint", "--home", str(home), "--harness", "antigravity", "--skip-external-syntax"]
            )
            rep_single = json.loads(out_single)
            self.assertEqual(rc_single, 0)
            self.assertNotIn("CROSS_HARNESS_NAME_COLLISION", {f["code"] for f in rep_single["findings"]})

            # Multi-harness: emits CROSS_HARNESS_NAME_COLLISION warning
            rc_multi, out_multi, _ = _run_cli(
                ["lint", "--home", str(home), "--harness", "antigravity,claude-code", "--skip-external-syntax"]
            )
            rep_multi = json.loads(out_multi)
            self.assertEqual(rc_multi, 0)
            colls = [f for f in rep_multi["findings"] if f["code"] == "CROSS_HARNESS_NAME_COLLISION"]
            self.assertEqual(len(colls), 1)
            self.assertEqual(colls[0]["severity"], "WARNING")
            self.assertIn("antigravity", colls[0]["message"])
            self.assertIn("claude-code", colls[0]["message"])

    def test_snapshot_diff_multi_harness_and_workspace(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            ws = Path(tmp) / "ws"
            home.mkdir()
            ws.mkdir()
            _make_skill(home / ".claude" / "skills", "cc-snap", desc="Use when snapping.")
            rule_file = ws / ".cursorrules"
            rule_file.write_text("Rule v1.\n", encoding="utf-8")

            pre = Path(tmp) / "pre.json"
            post_ok = Path(tmp) / "post_ok.json"
            post_bad = Path(tmp) / "post_bad.json"

            rc, _, _ = _run_cli(
                ["snapshot", "--home", str(home), "--workspace", str(ws), "--harness", "all", "--out", str(pre)]
            )
            self.assertEqual(rc, 0)
            rc, out_ok, _ = _run_cli(
                ["snapshot", "--home", str(home), "--workspace", str(ws), "--harness", "all", "--out", str(post_ok), "--diff", str(pre)]
            )
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out_ok)["status"], "PASS")

            # Modify workspace .cursorrules -> diff must fail
            rule_file.write_text("Rule v2 modified.\n", encoding="utf-8")
            rc, out_bad, _ = _run_cli(
                ["snapshot", "--home", str(home), "--workspace", str(ws), "--harness", "all", "--out", str(post_bad), "--diff", str(pre)]
            )
            self.assertEqual(rc, 1)
            diff = json.loads(out_bad)
            self.assertEqual(diff["status"], "INTEGRITY_FAILED")
            self.assertEqual(len(diff["modified"]), 1)

    def test_malformed_plugin_errors_snapshot_diff_budget_bom_unicode_pgp(self):
        # PGP private key block
        self.assertTrue(lint_security._find_inline_secrets("-----BEGIN PGP PRIVATE " + "KEY BLOCK-----"))

        # YAML 1.2 Unicode unquoted key
        m, _, errs = audit_tools.parse_frontmatter_mapping("---\nname: foo\ndescription: bar\ncafé: latte\n---\nbody\n")
        self.assertEqual(errs, [])
        self.assertEqual(m.get("café"), "latte")

        # _validate_catalog_budget_json validates always_on_rules_est_tokens and conditional_rules_est_tokens
        with tempfile.TemporaryDirectory() as tmp:
            bp = Path(tmp) / "budget.json"
            bp.write_text(
                json.dumps(
                    {
                        "entries": [],
                        "enabled_skill_frontmatter_est_tokens": 0,
                        "always_on_rules_est_tokens": 999,
                        "conditional_rules_est_tokens": -5,
                    }
                ),
                encoding="utf-8",
            )
            err = verify._validate_catalog_budget_json(bp)
            self.assertIsNotNone(err)

            # snapshot --diff missing does not write --out
            out_p = Path(tmp) / "post.json"
            rc, _, _ = _run_cli(["snapshot", "--home", tmp, "--out", str(out_p), "--diff", str(Path(tmp) / "missing.json")])
            self.assertEqual(rc, 2)
            self.assertFalse(out_p.exists())

            # cmd_lint malformed plugin_errors exits 2 cleanly
            inv_p = Path(tmp) / "inv.json"
            inv_p.write_text(json.dumps({"target": "machine", "skills": [], "plugins": [], "plugin_errors": [{}]}), encoding="utf-8")
            rc_l, _, err_l = _run_cli(["lint", "--inventory", str(inv_p)])
            self.assertEqual(rc_l, 2)
            self.assertIn("malformed plugin_errors", err_l)

    def test_4_backtick_inline_code_nested_parens_budget_totals_and_malformed_inv(self):
        stripped = lint._strip_code_spans("Use ````[bad](missing.md)```` here")
        self.assertEqual(list(audit_tools.MD_LINK_RE.finditer(stripped)), [])
        self.assertIsNotNone(audit_tools.MD_LINK_RE.search("[a](dir((1))/missing.md)"))

        with tempfile.TemporaryDirectory() as tmp:
            bp = Path(tmp) / "budget.json"
            bp.write_text(
                json.dumps(
                    {
                        "entries": [],
                        "enabled_skill_frontmatter_est_tokens": 0,
                        "disabled_skill_frontmatter_est_tokens": -999,
                        "mcp_schema_est_tokens": "TAMPERED",
                    }
                ),
                encoding="utf-8",
            )
            self.assertIsNotNone(verify._validate_catalog_budget_json(bp))

            for bad_inv in (
                {"skills": [], "plugins": [], "plugin_errors": None},
                {"skills": [], "plugins": [{"enabled": True}], "plugin_errors": []},
                {"skills": [{"slug": "x", "ownership": "OWNED", "enabled": True}], "plugins": [], "plugin_errors": []},
            ):
                inv_p = Path(tmp) / "inv.json"
                inv_p.write_text(json.dumps(bad_inv), encoding="utf-8")
                rc, _, _ = _run_cli(["lint", "--inventory", str(inv_p)])
                self.assertEqual(rc, 2)

        errs_c = adherence._validate_adherence_block(
            "s",
            {"pristine": False, "adherence": {"required_checks": 1, "passed_checks": 1, "violations": [], "turn_to_skill_read": 1, "references_read": [], "scripts_invoked": [], "contaminated": True}},
            {"references_used": False, "scripts_used": False},
        )
        self.assertTrue(any("contaminated=true requires non-empty violations" in e for e in errs_c))

    def test_scan_inventory_agents_rules_plugins_and_nested_brackets_and_malformed_inv(self):
        self.assertIsNotNone(audit_tools.MD_LINK_RE.search("See [Array [T]](missing.md)."))
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            (home / ".agents" / "rules").mkdir(parents=True)
            (home / ".agents" / "rules" / "myrule.md").write_text("# rule\n", encoding="utf-8")
            p_skill = home / ".agents" / "plugins" / "myplug" / "skills" / "myskill"
            p_skill.mkdir(parents=True)
            (home / ".agents" / "plugins" / "myplug" / "plugin.json").write_text('{"name":"myplug"}', encoding="utf-8")
            (p_skill / "SKILL.md").write_text("---\nname: myskill\ndescription: Use when testing.\n---\n", encoding="utf-8")
            inv, budget_entries = audit_tools.scan_inventory(home, [])
            self.assertTrue(any(s["name"] == "myskill" and s.get("plugin") == "myplug" for s in inv["skills"]))
            self.assertTrue(any(e["kind"] in ("always_on_rule", "rule", "conditional_rule") for e in budget_entries))

            for bad_inv in (
                {"skills": "bad", "plugins": []},
                {"skills": [], "plugins": 123},
                {"skills": ["bad"], "plugins": []},
                {"skills": [], "plugins": [], "roots_scanned": "bad"},
            ):
                inv_p = Path(tmp) / "inv.json"
                inv_p.write_text(json.dumps(bad_inv), encoding="utf-8")
                rc, _, _ = _run_cli(["lint", "--inventory", str(inv_p)])
                self.assertEqual(rc, 2)

    def test_finding_targets_skill_top_level_and_skill_dotdot_and_diff_snapshots_collision(self):
        pdir = Path(r"C:\p\plug")
        sdir = pdir / "skills"
        sib = pdir / "skills" / "other"
        self.assertFalse(
            verify._finding_targets_skill(
                "plug/skills/other/SKILL.md", "plug--plug", "plug", skill_name="plug", skill_dir=sdir, plugin_dir=pdir, sibling_dirs=[sib]
            )
        )
        self.assertFalse(
            verify._finding_targets_skill(
                "skill:sk/../other/SKILL.md", "plug--sk", "plug", skill_name="sk", skill_dir=pdir / "skills" / "sk", plugin_dir=pdir, sibling_dirs=[sib]
            )
        )
        pre = {"os": "Windows", "target": "machine", "files": {r"C:\a\Foo.md": "111", r"C:\a\foo.md": "222"}, "symlinks": {}, "skipped_dirs": []}
        post = {"os": "Windows", "target": "machine", "files": {r"C:\a\foo.md": "222"}, "symlinks": {}, "skipped_dirs": []}
        with self.assertRaises(ValueError):
            inventory._diff_snapshots(pre, post)

    def test_jsonc_plugin_json_preserves_urls_and_keeps_other_json_strict(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            pdir = home / ".gemini" / "config" / "plugins" / "jsonc-plug"
            sdir = pdir / "skills" / "j-skill"
            sdir.mkdir(parents=True)
            (sdir / "SKILL.md").write_text("---\nname: j-skill\ndescription: Use when testing JSONC.\n---\n", encoding="utf-8")
            (pdir / "plugin.json").write_text(
                '{\n'
                '  // line comment\n'
                '  "name": "jsonc-plug", /* block comment */\n'
                '  "homepage": "https://example.com/a/*not-comment*/b,}",\n'
                '  "note": "escaped \\"quote\\" and slash \\\\",\n'
                '  "tags": ["one", "two",],\n'
                '}\n',
                encoding="utf-8",
            )
            inv, _ = audit_tools.scan_inventory(home, [])
            self.assertEqual(inv["plugin_errors"], [])
            p_entry = next(p for p in inv["plugins"] if p["name"] == "jsonc-plug")
            self.assertNotIn("parse_error", p_entry)
            parsed_pj = constants.read_jsonc_object(pdir / "plugin.json")
            self.assertEqual(parsed_pj["homepage"], "https://example.com/a/*not-comment*/b,}")
            self.assertEqual(parsed_pj["note"], 'escaped "quote" and slash \\')
            self.assertEqual(parsed_pj["tags"], ["one", "two"])

            # lint accepts JSONC plugin.json but stays strict on other .json files
            rc_ok, out_ok, _ = _run_cli(["lint", "--home", str(home), "--target", "plugin:jsonc-plug", "--skip-external-syntax"])
            self.assertEqual(rc_ok, 0, out_ok)

            (pdir / "other.json").write_text('{"a": 1, /* bad */ }\n', encoding="utf-8")
            rc_bad, out_bad, _ = _run_cli(["lint", "--home", str(home), "--target", "plugin:jsonc-plug", "--skip-external-syntax"])
            self.assertEqual(rc_bad, 1)
            self.assertTrue(
                any(f["code"] == "MALFORMED_JSON" and f["path"].endswith("other.json") for f in json.loads(out_bad)["findings"]),
                out_bad,
            )

            # Unterminated block comment fails loudly
            bad_c = home / "bad.jsonc"
            bad_c.write_text('{"a": 1 /* unterminated', encoding="utf-8")
            with self.assertRaises(ValueError):
                constants.read_jsonc_object(bad_c)

            # Bare-CR line endings inside /* ... */ block comments are preserved
            self.assertEqual(constants.strip_jsonc('{"a": 1, /* line1\rline2 */ "b": 2}'), '{"a": 1, \r "b": 2}')

    def test_manifest_name_mcp_prefix_matching_and_config_json_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            cfg_dir = home / ".gemini" / "config"
            plugins_dir = cfg_dir / "plugins"
            (plugins_dir / "short").mkdir(parents=True)
            (plugins_dir / "short" / "plugin.json").write_text(
                json.dumps({"name": "short-manifest-ext", "author": "Other Org"}), encoding="utf-8"
            )
            (plugins_dir / "exact").mkdir(parents=True)
            (plugins_dir / "exact" / "plugin.json").write_text(
                json.dumps({"name": "exact"}), encoding="utf-8"
            )
            cfg_dir.mkdir(parents=True, exist_ok=True)
            (cfg_dir / "config.json").write_text(
                json.dumps({"plugins": {"short": {"enabled": False}}}),
                encoding="utf-8",
            )
            mcp_dir = home / ".gemini" / "antigravity" / "mcp" / "short-manifest-ext_server"
            mcp_dir.mkdir(parents=True)
            (mcp_dir / "tool.json").write_text('{"name":"t","description":"desc"}', encoding="utf-8")

            inv, budget_entries = audit_tools.scan_inventory(home, [])
            self.assertNotIn("config_json_error", inv)
            p_short = next(p for p in inv["plugins"] if p["name"] == "short")
            self.assertEqual(p_short["manifest_name"], "short-manifest-ext")
            self.assertFalse(p_short["enabled"])
            p_exact = next(p for p in inv["plugins"] if p["name"] == "exact")
            self.assertNotIn("manifest_name", p_exact)

            mcp_entry = next(e for e in budget_entries if e["slug"] == "mcp--short-manifest-ext_server")
            self.assertEqual(mcp_entry["ownership"], "THIRD_PARTY_LOCAL")
            self.assertFalse(mcp_entry["enabled"])

            # Broken config.json records config_json_error
            (cfg_dir / "config.json").write_text("{not valid json", encoding="utf-8")
            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                inv_err, _ = audit_tools.scan_inventory(home, [])
            self.assertIn("config_json_error", inv_err)
            self.assertTrue(inv_err["config_json_error"])
            self.assertIn("WARN: failed to parse", err_buf.getvalue())
            self.assertIn("config.json", err_buf.getvalue())

    def test_antigravity_workspace_roots_inventory_and_underscore_agents_lint(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            ws = Path(tmp) / "ws"
            home.mkdir()
            ws.mkdir()

            roots = audit_tools.get_candidate_roots(home, harnesses=("antigravity",), workspace=ws)
            for key in (
                "ws_agents_skills",
                "ws_agents_rules",
                "ws_agents_plugins",
                "ws_underscore_agents_plugins",
                "ws_agents_hooks_json",
            ):
                self.assertIn(key, roots)

            _make_skill(ws / ".agents" / "skills", "ws-sk", desc="Use when ws testing.")
            (ws / ".agents" / "rules").mkdir(parents=True)
            (ws / ".agents" / "rules" / "wsrule.md").write_text("---\ntrigger: always_on\n---\n# rule\n", encoding="utf-8")
            (ws / ".agents" / "hooks.json").write_text("{}", encoding="utf-8")
            _make_skill(ws / ".agents" / "plugins" / "dotplug" / "skills", "dp-sk", desc="Use when dotplug.")
            (ws / ".agents" / "plugins" / "dotplug" / "plugin.json").write_text('{"name":"dotplug"}', encoding="utf-8")
            _make_skill(ws / "_agents" / "plugins" / "uplug" / "skills", "up-sk", desc="Use when uplug.")
            (ws / "_agents" / "plugins" / "uplug" / "plugin.json").write_text('{"name":"uplug"}', encoding="utf-8")
            # Invalid JSON inside _agents/plugins should be linted by machine lint
            (ws / "_agents" / "plugins" / "uplug" / "bad.json").write_text("{broken", encoding="utf-8")

            inv, budget_entries = audit_tools.scan_inventory(home, [], harnesses=("antigravity",), workspace=ws)
            skill_names = {s["name"] for s in inv["skills"]}
            self.assertTrue({"ws-sk", "dp-sk", "up-sk"}.issubset(skill_names), skill_names)
            plugin_names = {p["name"] for p in inv["plugins"]}
            self.assertTrue({"dotplug", "uplug"}.issubset(plugin_names), plugin_names)
            self.assertTrue(any(e["slug"] == "rule--ws--wsrule" for e in budget_entries), budget_entries)
            self.assertIn(str(ws / ".agents" / "hooks.json"), inv["roots_scanned"])

            rc_lint, out_lint, _ = _run_cli(["lint", "--home", str(home), "--workspace", str(ws), "--skip-external-syntax"])
            self.assertEqual(rc_lint, 1)
            self.assertTrue(
                any(f["code"] == "MALFORMED_JSON" and f["path"].endswith("bad.json") for f in json.loads(out_lint)["findings"]),
                out_lint,
            )

    def test_harden_r1_inventory_symlink_guards(self):
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            pdir = home / ".gemini" / "config" / "plugins" / "sym-plug"
            sdir = pdir / "skills" / "s1"
            sdir.mkdir(parents=True)
            (sdir / "SKILL.md").write_text("---\nname: s1\ndescription: Use when s1.\n---\n# s1\n", encoding="utf-8")
            cfg = home / ".gemini" / "config" / "config.json"
            cfg.parent.mkdir(parents=True, exist_ok=True)
            cfg.write_text('{"plugins":{"sym-plug":{"enabled":false}}}', encoding="utf-8")
            pj = pdir / "plugin.json"
            pj.write_text('{"name":"sym-plug","disabled":true}', encoding="utf-8")

            orig_is_link = inventory.is_link_or_junction

            def fake_is_link(p: Path) -> bool:
                return Path(p) in (cfg, pj) or orig_is_link(p)

            with patch.object(inventory, "is_link_or_junction", side_effect=fake_is_link):
                inv, _ = inventory.scan_inventory(home, [])
            plugins = [p for p in inv["plugins"] if p["name"] == "sym-plug"]
            self.assertEqual(len(plugins), 1)
            self.assertTrue(plugins[0]["enabled"])

    def test_harden_r5_collect_hashes_follow_root_links(self):
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "plug"
            (root / "skills" / "s1").mkdir(parents=True)
            (root / "skills" / "s1" / "SKILL.md").write_text("---\nname: s1\ndescription: x\n---\n", encoding="utf-8")
            orig = inventory.is_link_or_junction
            with patch.object(inventory, "is_link_or_junction", side_effect=lambda p: Path(p) == root or orig(p)):
                snap = inventory.collect_hashes([root], target_label="plugin:plug", follow_root_links=True)
            self.assertEqual(snap["file_count"], 1)

    def test_harden_cross_os_windows_diff_and_skills_case(self):
        import os
        from unittest.mock import patch

        # Windows snapshot diff must fold case and slashes even if simulated on a non-Windows host
        pre = {
            "os": "Windows",
            "target": "machine",
            "files": {"C:/Users/Demo/SKILL.md": "aaa"},
            "symlinks": {},
            "skipped_dirs": [],
        }
        post = {
            "os": "Windows",
            "target": "machine",
            "files": {"c:\\users\\demo\\skill.md": "aaa"},
            "symlinks": {},
            "skipped_dirs": [],
        }
        diff = inventory._diff_snapshots(pre, post)
        self.assertEqual(diff["added"], [])
        self.assertEqual(diff["deleted"], [])
        self.assertEqual(diff["modified"], [])

        # scan_inventory emits candidate_roots including non-existent harness roots
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            home.mkdir()
            inv, _ = inventory.scan_inventory(home, [])
            self.assertIn("candidate_roots", inv)
            self.assertGreaterEqual(len(inv["candidate_roots"]), len(inv["roots_scanned"]))

            # Follow symlinked skill dir even when parent dir differs in case on Windows normcase
            root = Path(tmp) / "plug"
            skills_dir = root / "Skills"
            target_skill = Path(tmp) / "ext_skill"
            target_skill.mkdir(parents=True)
            (target_skill / "SKILL.md").write_text("---\nname: ext\ndescription: x\n---\n", encoding="utf-8")
            link_path = skills_dir / "ext"
            link_path.mkdir(parents=True)
            orig_link = inventory.is_link_or_junction
            with (
                patch.object(inventory.os.path, "normcase", side_effect=lambda s: str(s).lower()),
                patch.object(inventory, "is_link_or_junction", side_effect=lambda p: Path(p) == link_path or orig_link(p)),
                patch.object(Path, "resolve", autospec=True, side_effect=lambda self, strict=False: target_skill if self == link_path else Path(os.path.abspath(str(self)))),
            ):
                snap = inventory.collect_hashes([root], target_label="plugin:plug")
            self.assertIn(str(target_skill / "SKILL.md"), snap["files"])

    def test_harden_r2_diff_snapshots_rejects_non_string_values(self):
        with self.assertRaises(ValueError):
            inventory._diff_snapshots(
                {"os": "Linux", "target": "machine", "files": {"a": None}, "symlinks": {}, "skipped_dirs": []},
                {"os": "Linux", "target": "machine", "files": {"a": "None"}, "symlinks": {}, "skipped_dirs": []},
            )


if __name__ == "__main__":
    unittest.main()
