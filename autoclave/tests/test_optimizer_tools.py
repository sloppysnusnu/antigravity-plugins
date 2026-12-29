import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "skills" / "skill-trigger-optimizer" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))


class TestTask1CoreLoaderAndPrepare(unittest.TestCase):
    def test_load_audit_tools_missing_fails_fast(self):
        import optimizer_tools

        with self.assertRaises(FileNotFoundError):
            optimizer_tools.load_audit_tools(Path(r"C:\nonexistent\audit_tools.py"))

    def test_resolve_owned_targets_refuses_non_owned(self):
        import optimizer_tools

        inv = {
            "skills": [
                {
                    "slug": "third-party-skill",
                    "name": "third-party-skill",
                    "ownership": "THIRD_PARTY_LOCAL",
                    "enabled": True,
                    "path": "/tmp/third-party-skill/SKILL.md",
                }
            ]
        }
        catalog = [
            {
                "slug": "third-party-skill",
                "name": "third-party-skill",
                "description": "Use when testing.",
                "ownership": "THIRD_PARTY_LOCAL",
                "enabled": True,
                "path": "/tmp/third-party-skill/SKILL.md",
            }
        ]
        with self.assertRaises(ValueError) as ctx:
            optimizer_tools.resolve_owned_targets("skill:third-party-skill", inv, catalog)
        self.assertIn("--owner", str(ctx.exception))

    def test_resolve_owned_targets_pairwise_accepts_two_owned_and_refuses_mixed(self):
        import optimizer_tools

        inv = {
            "skills": [
                {"slug": "a", "name": "a", "ownership": "OWNED", "enabled": True, "path": "/a"},
                {"slug": "b", "name": "b", "ownership": "OWNED", "enabled": True, "path": "/b"},
                {"slug": "c", "name": "c", "ownership": "BUILTIN", "enabled": True, "path": "/c"},
            ]
        }
        catalog = [
            {"slug": "a", "name": "a", "description": "Use when a.", "ownership": "OWNED", "enabled": True, "path": "/a"},
            {"slug": "b", "name": "b", "description": "Use when b.", "ownership": "OWNED", "enabled": True, "path": "/b"},
            {"slug": "c", "name": "c", "description": "Use when c.", "ownership": "BUILTIN", "enabled": True, "path": "/c"},
        ]
        mode, targets = optimizer_tools.resolve_owned_targets("pair:a,b", inv, catalog)
        self.assertEqual(mode, "pair")
        self.assertEqual([t["slug"] for t in targets], ["a", "b"])

        with self.assertRaises(ValueError):
            optimizer_tools.resolve_owned_targets("pair:a,c", inv, catalog)

    def test_load_catalog_excludes_disabled_by_default_and_sorts_alpha(self):
        import optimizer_tools

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for slug, name, desc in [
                ("z-skill", "Zeta", "Use when testing zeta."),
                ("a-skill", "alpha", "Use when testing alpha."),
                ("d-skill", "Disabled", "Use when disabled."),
            ]:
                p = root / slug / "SKILL.md"
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(f"---\nname: {name}\ndescription: {desc}\n---\n# Body\n", encoding="utf-8")

            inv_path = root / "inventory.json"
            inv_path.write_text(
                json.dumps(
                    {
                        "skills": [
                            {"slug": "z-skill", "name": "Zeta", "ownership": "OWNED", "enabled": True, "path": str(root / "z-skill" / "SKILL.md")},
                            {"slug": "a-skill", "name": "alpha", "ownership": "OWNED", "enabled": True, "path": str(root / "a-skill" / "SKILL.md")},
                            {"slug": "d-skill", "name": "Disabled", "ownership": "OWNED", "enabled": False, "path": str(root / "d-skill" / "SKILL.md")},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            _, cat_default = optimizer_tools.load_catalog(root, [], include_disabled=False, inventory_path=inv_path)
            self.assertEqual([c["name"] for c in cat_default], ["alpha", "Zeta"])

            _, cat_all = optimizer_tools.load_catalog(root, [], include_disabled=True, inventory_path=inv_path)
            self.assertEqual([c["name"] for c in cat_all], ["alpha", "Disabled", "Zeta"])

    def test_bm25_strips_negative_clauses_and_downweights_boilerplate(self):
        import optimizer_tools

        catalog = [
            {
                "slug": "target",
                "name": "target",
                "description": "Use when profiling Python CPU flamegraphs and memory leaks (not for Java profiling).",
            },
            {
                "slug": "true-comp",
                "name": "true-comp",
                "description": "Use when benchmarking Python memory leaks and slow functions.",
            },
            {
                "slug": "neg-only",
                "name": "neg-only",
                "description": "Use when editing Rust crates (not for Python CPU flamegraphs or memory leaks).",
            },
            {
                "slug": "unrelated",
                "name": "unrelated",
                "description": "Use when creating PowerShell scripts for Windows.",
            },
        ]
        ranked = optimizer_tools.rank_competitors_bm25({"target"}, catalog, top_k=3)
        self.assertEqual(ranked[0]["slug"], "true-comp")
        self.assertGreater(ranked[0]["score"], ranked[1]["score"])
        # neg-only should have 0 overlap on stripped Python/flamegraphs/memory tokens
        neg_entry = next(r for r in ranked if r["slug"] == "neg-only")
        self.assertLess(neg_entry["score"], ranked[0]["score"])

    def test_extract_tdd_misrouted_handles_strings_and_dicts(self):
        import optimizer_tools

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "tdd.json"
            p.write_text(
                json.dumps(
                    {
                        "trigger_eval": {
                            "misrouted": [
                                "plain prompt A",
                                {"prompt": "dict prompt B", "expected": "foo"},
                                {"query": "dict query C"},
                            ]
                        }
                    }
                ),
                encoding="utf-8",
            )
            res = optimizer_tools.extract_tdd_misrouted(p)
            self.assertEqual(res, ["plain prompt A", "dict prompt B", "dict query C"])


class TestTask2CandidatePreCheckAndUnslop(unittest.TestCase):
    def test_check_candidate_hard_length_boundaries(self):
        import optimizer_tools

        d500 = "Use when " + ("a" * 491)
        self.assertEqual(len(d500), 500)
        self.assertEqual(optimizer_tools.check_candidate_hard("my-skill", d500), [])

        d501 = d500 + "b"
        errs = optimizer_tools.check_candidate_hard("my-skill", d501)
        self.assertTrue(any(e["code"] == "DESC_TOO_LONG" for e in errs))

        # Combined boundary: len(name) + 2 + len(desc) > 1024
        long_name = "n" * 522
        self.assertEqual(len(long_name) + 2 + len(d500), 1024)
        self.assertEqual(optimizer_tools.check_candidate_hard(long_name, d500), [])
        errs2 = optimizer_tools.check_candidate_hard(long_name + "x", d500)
        self.assertTrue(any(e["code"] == "COMBINED_TOO_LONG" for e in errs2))

    def test_check_candidate_hard_use_when_and_workflow_leakage(self):
        import optimizer_tools

        errs = optimizer_tools.check_candidate_hard("s", "A helpful tool for things.")
        self.assertTrue(any(e["code"] == "MISSING_USE_WHEN" for e in errs))

        errs_wf = optimizer_tools.check_candidate_hard(
            "s",
            "Use when debugging builds. First runs lint, then compiles, finally deploys.",
        )
        self.assertTrue(any(e["code"] == "WORKFLOW_LEAKAGE" for e in errs_wf))

    def test_run_unslop_advisory_disabled_and_missing(self):
        import optimizer_tools

        res_off = optimizer_tools.run_unslop_advisory("Use when A.", "Use when B.", disabled=True)
        self.assertTrue(res_off["skipped"])

        # Built-in portable engine runs even if an external unslop_path does not exist
        res_portable = optimizer_tools.run_unslop_advisory(
            "Use when A.",
            "Use when B.",
            unslop_path=Path(r"C:\nonexistent\unslop.mjs"),
        )
        self.assertFalse(res_portable["skipped"])
        self.assertEqual(res_portable["engine"], "portable-python")

    def test_run_unslop_advisory_portable_slop_and_drift(self):
        import optimizer_tools

        base = "Use when auditing Python 3.15 scripts for memory leaks."
        # Padded + drops 3.15 + adds extra words
        cand = (
            "Use when seamlessly leveraging a comprehensive robust workflow for auditing "
            "Python scripts, flamegraphs, and memory leaks across your entire codebase."
        )
        res = optimizer_tools.run_unslop_advisory(base, cand)
        self.assertFalse(res["skipped"])
        self.assertIn("slop_findings", res)
        self.assertIn("check_warnings", res)
        self.assertTrue(len(res["slop_findings"]) >= 1)
        self.assertTrue(any(w.get("code") == "DROPPED_FACT" for w in res["check_warnings"]))


class TestTask3CatalogRenderTranscriptAndScoring(unittest.TestCase):
    def test_render_catalog_paired_shuffle_determinism(self):
        import optimizer_tools

        catalog = [
            {"slug": f"s{i}", "name": f"Skill-{i:02d}", "description": f"Use when {i}."}
            for i in range(10)
        ]
        rep1 = optimizer_tools.render_catalog_for_rep(catalog, {"s0": "Use when override."}, "q1", 1)
        self.assertEqual([c["name"] for c in rep1], sorted(c["name"] for c in catalog))
        self.assertEqual(rep1[0]["description"], "Use when override.")

        rep2_a = optimizer_tools.render_catalog_for_rep(catalog, {}, "q1", 2)
        rep2_b = optimizer_tools.render_catalog_for_rep(catalog, {"s0": "Use when override."}, "q1", 2)
        self.assertEqual([c["slug"] for c in rep2_a], [c["slug"] for c in rep2_b])
        self.assertNotEqual([c["slug"] for c in rep2_a], [c["slug"] for c in rep1])

    def test_verify_worker_transcript_flags_read_file(self):
        import optimizer_tools

        with tempfile.TemporaryDirectory() as td:
            clean = Path(td) / "clean.jsonl"
            clean.write_text('{"role": "assistant", "content": "skill-a"}\n', encoding="utf-8")
            self.assertEqual(optimizer_tools.verify_worker_transcript(clean), (True, 0))

            dirty = Path(td) / "dirty.jsonl"
            dirty.write_text('{"tool": "read_file", "args": {"Path": "SKILL.md"}}\n', encoding="utf-8")
            ok, cnt = optimizer_tools.verify_worker_transcript(dirty)
            self.assertFalse(ok)
            self.assertGreaterEqual(cnt, 1)

    def test_score_batch_never_coerces_error_to_negative_pass(self):
        import optimizer_tools

        queries = [
            {"id": "q1", "expected": "NONE", "should_trigger": False},
            {"id": "q2", "expected": "NONE", "should_trigger": False},
        ]
        results = [
            {"query_id": "q1", "rep": 1, "status": "ERROR", "routed_to": None},
            {"query_id": "q2", "rep": 1, "status": "ERROR", "routed_to": None},
        ]
        summary = optimizer_tools.score_batch("single", ["target"], queries, results)
        self.assertEqual(summary["error_count"], 2)
        self.assertEqual(summary["query_passed"], 0)
        self.assertTrue(summary["fail_fast"])

    def test_score_batch_pairwise_cross_steal_counts_as_fp_and_miss(self):
        import optimizer_tools

        queries = [
            {"id": "qa", "expected": "skill-a"},
            {"id": "qb", "expected": "skill-b"},
            {"id": "qn", "expected": "NONE"},
        ]
        results = [
            {"query_id": "qa", "rep": 1, "status": "OK", "routed_to": "skill-b"},  # cross-steal -> FP + miss
            {"query_id": "qb", "rep": 1, "status": "OK", "routed_to": "NONE"},     # FN only
            {"query_id": "qn", "rep": 1, "status": "OK", "routed_to": "skill-a"},  # external FP
        ]
        summary = optimizer_tools.score_batch("pair", ["skill-a", "skill-b"], queries, results)
        self.assertEqual(summary["query_passed"], 0)
        self.assertEqual(summary["fp_count"], 2)
        self.assertEqual(summary["fn_count"], 1)

    def test_select_train_finalist_prefers_zero_fp_then_passed_then_shorter(self):
        import optimizer_tools

        cands = [
            {"id": "c1", "train_fp_count": 1, "train_passed": 12, "total_desc_len": 100},
            {"id": "c2", "train_fp_count": 0, "train_passed": 11, "total_desc_len": 200},
            {"id": "c3", "train_fp_count": 0, "train_passed": 11, "total_desc_len": 150},
        ]
        winner = optimizer_tools.select_train_finalist(cands)
        self.assertEqual(winner["id"], "c3")

    def test_evaluate_holdout_gate_blocks_fp_regression_and_breaks_ties_by_continuous_then_length(self):
        import optimizer_tools

        base = {"query_passed": 6, "fp_count": 0, "run_correct": 18, "run_fp_count": 0, "total_desc_len": 200}

        # FP regression blocked even with higher query_passed
        fp_reg = {"query_passed": 7, "fp_count": 1, "run_correct": 21, "run_fp_count": 1, "total_desc_len": 180}
        self.assertFalse(optimizer_tools.evaluate_holdout_gate(base, fp_reg)["accepted"])

        # Tied binary pass, higher continuous run_correct -> accepted
        cont_better = {"query_passed": 6, "fp_count": 0, "run_correct": 20, "run_fp_count": 0, "total_desc_len": 220}
        self.assertTrue(optimizer_tools.evaluate_holdout_gate(base, cont_better)["accepted"])

        # Full tie -> shorter wins
        shorter = {"query_passed": 6, "fp_count": 0, "run_correct": 18, "run_fp_count": 0, "total_desc_len": 150}
        self.assertTrue(optimizer_tools.evaluate_holdout_gate(base, shorter)["accepted"])

        longer = {"query_passed": 6, "fp_count": 0, "run_correct": 18, "run_fp_count": 0, "total_desc_len": 250}
        self.assertFalse(optimizer_tools.evaluate_holdout_gate(base, longer)["accepted"])


class TestTask4YamlStateMachineDiffAndApply(unittest.TestCase):
    def test_replace_frontmatter_inline_quoted_and_block_scalars(self):
        import optimizer_tools

        audit_mod = optimizer_tools.load_audit_tools()
        new_desc = "Use when auditing YAML blocks: handles #tags and \"quotes\" cleanly."
        samples = [
            "---\nname: demo\ndescription: Old inline desc.\nextra: keep-me\n---\n# Body\nLine 2\n",
            '---\r\nname: demo\r\ndescription: "Old quoted: desc"\r\nextra: keep-me\r\n---\r\n# Body\r\nLine 2\r\n',
            "---\nname: demo\ndescription: >-\n  Old multiline\n  block scalar.\n\nextra: keep-me\n---\n# Body\nLine 2\n",
            "---\nname: demo\ndescription: |\n  Old pipe\n  block scalar.\nextra: keep-me\n---\n# Body\nLine 2\n",
        ]
        for raw in samples:
            updated = optimizer_tools.replace_frontmatter_description(raw, new_desc, audit_mod)
            is_crlf = "\r\n" in raw
            if is_crlf:
                self.assertIn("\r\n", updated)
                self.assertNotIn("\n", updated.replace("\r\n", ""))
            self.assertIn("extra: keep-me", updated)
            self.assertIn("# Body", updated)
            self.assertIn("Line 2", updated)
            parsed_name, parsed_desc, _ = audit_mod.parse_frontmatter(updated)
            self.assertEqual(parsed_name, "demo")
            self.assertEqual(parsed_desc, new_desc)

    def test_replace_frontmatter_round_trip_with_colons_and_hashes(self):
        import optimizer_tools

        audit_mod = optimizer_tools.load_audit_tools()
        raw = "---\nname: demo\ndescription: Use when old.\n---\n# Title\n"
        tricky = 'Use when fixing config: foo #bar and "baz" (not for Rust; use rust-skill instead).'
        updated = optimizer_tools.replace_frontmatter_description(raw, tricky, audit_mod)
        _, parsed_desc, _ = audit_mod.parse_frontmatter(updated)
        self.assertEqual(parsed_desc, tricky)

    def test_apply_description_and_lint_atomic_and_checks_fm_warnings(self):
        import optimizer_tools

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            skill_dir = root / ".agents" / "skills" / "demo-skill"
            skill_dir.mkdir(parents=True, exist_ok=True)
            skill_md = skill_dir / "SKILL.md"
            skill_md.write_text(
                "---\nname: demo-skill\ndescription: Use when testing old description.\n---\n\n# Demo\nShort body.\n",
                encoding="utf-8",
            )
            out_dir = root / "opt_out"
            out_dir.mkdir(parents=True, exist_ok=True)
            new_desc = "Use when testing optimized description (not for other tasks)."
            res = optimizer_tools.apply_description_and_lint(
                skill_path=skill_md,
                slug="demo-skill",
                new_desc=new_desc,
                out_dir=out_dir,
                home=root,
            )
            self.assertTrue(res["ok"])
            self.assertEqual(res["lint_error_count"], 0)
            self.assertEqual(res["fm_warnings"], [])
            self.assertIn(new_desc, skill_md.read_text(encoding="utf-8"))


class TestFinalReviewFixes(unittest.TestCase):
    def test_cmd_score_and_cmd_select_holdout_end_to_end_with_total_desc_len(self):
        import optimizer_tools

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            eval_path = root / "eval_set.json"
            eval_path.write_text(
                json.dumps(
                    {
                        "mode": "single",
                        "targets": [{"slug": "t", "name": "t", "baseline_description": "Use when old."}],
                        "queries": [
                            {"id": "q1", "split": "test", "expected": "t", "prompt": "p1"},
                            {"id": "q2", "split": "test", "expected": "NONE", "prompt": "p2"},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            base_res = root / "base_res.json"
            base_res.write_text(
                json.dumps(
                    [
                        {"query_id": "q1", "rep": 1, "status": "OK", "routed_to": "NONE"},
                        {"query_id": "q2", "rep": 1, "status": "OK", "routed_to": "NONE"},
                    ]
                ),
                encoding="utf-8",
            )
            fin_res = root / "fin_res.json"
            fin_res.write_text(
                json.dumps(
                    [
                        {"query_id": "q1", "rep": 1, "status": "OK", "routed_to": "t"},
                        {"query_id": "q2", "rep": 1, "status": "OK", "routed_to": "NONE"},
                    ]
                ),
                encoding="utf-8",
            )
            ov_path = root / "ov.json"
            ov_path.write_text(json.dumps({"t": "Use when improved."}), encoding="utf-8")

            base_score = root / "base_score.json"
            fin_score = root / "fin_score.json"
            self.assertEqual(
                optimizer_tools.main(["score", "--eval-set", str(eval_path), "--results", str(base_res), "--split", "test", "--out", str(base_score)]),
                0,
            )
            self.assertEqual(
                optimizer_tools.main(["score", "--eval-set", str(eval_path), "--results", str(fin_res), "--split", "test", "--overrides", str(ov_path), "--out", str(fin_score)]),
                0,
            )
            self.assertEqual(json.loads(base_score.read_text(encoding="utf-8"))["total_desc_len"], len("Use when old."))
            self.assertEqual(json.loads(fin_score.read_text(encoding="utf-8"))["total_desc_len"], len("Use when improved."))
            self.assertEqual(
                optimizer_tools.main(["select", "--mode", "holdout", "--baseline", str(base_score), "--finalist", str(fin_score)]),
                0,
            )
            # Missing required args for select should fail with exit 1 (ValueError), not TypeError
            self.assertEqual(optimizer_tools.main(["select", "--mode", "train"]), 1)

    def test_apply_preserves_lf_and_crlf_line_endings_on_disk(self):
        import optimizer_tools

        for label, eol in [("lf", b"\n"), ("crlf", b"\r\n")]:
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                skill_md = root / ".agents" / "skills" / f"demo-{label}" / "SKILL.md"
                skill_md.parent.mkdir(parents=True, exist_ok=True)
                content = (
                    b"---" + eol
                    + f"name: demo-{label}".encode() + eol
                    + b"description: Use when old." + eol
                    + b"---" + eol
                    + b"# Body" + eol
                )
                skill_md.write_bytes(content)
                res = optimizer_tools.apply_description_and_lint(
                    skill_path=skill_md,
                    slug=f"demo-{label}",
                    new_desc="Use when testing preserved line endings cleanly.",
                    out_dir=root / "out",
                    home=root,
                )
                self.assertTrue(res["ok"])
                raw_after = skill_md.read_bytes()
                self.assertNotIn(b"\r\r\n", raw_after)
                if eol == b"\n":
                    self.assertNotIn(b"\r\n", raw_after)
                else:
                    self.assertIn(b"\r\n", raw_after)
                    self.assertNotIn(b"\n", raw_after.replace(b"\r\n", b""))

    def test_verify_worker_transcript_ignores_prompt_text_and_cli_works(self):
        import optimizer_tools

        with tempfile.TemporaryDirectory() as td:
            prompt_mentions = Path(td) / "prompt_only.jsonl"
            prompt_mentions.write_text(
                json.dumps({"role": "user", "content": 'Do not call "read_file" on SKILL.md'}) + "\n",
                encoding="utf-8",
            )
            self.assertEqual(optimizer_tools.verify_worker_transcript(prompt_mentions), (True, 0))
            self.assertEqual(optimizer_tools.main(["verify-transcript", "--path", str(prompt_mentions)]), 0)

            real_call = Path(td) / "real_call.jsonl"
            real_call.write_text(
                json.dumps({"role": "assistant", "tool_calls": [{"name": "read_file", "arguments": {}}]}) + "\n",
                encoding="utf-8",
            )
            self.assertEqual(optimizer_tools.verify_worker_transcript(real_call), (False, 1))
            self.assertEqual(optimizer_tools.main(["verify-transcript", "--path", str(real_call)]), 1)

    def test_evaluate_holdout_gate_blocks_baseline_errors(self):
        import optimizer_tools

        base = {"query_passed": 5, "fp_count": 0, "run_correct": 15, "run_fp_count": 0, "total_desc_len": 200, "error_count": 1}
        fin = {"query_passed": 6, "fp_count": 0, "run_correct": 18, "run_fp_count": 0, "total_desc_len": 200, "error_count": 0}
        self.assertFalse(optimizer_tools.evaluate_holdout_gate(base, fin)["accepted"])

    def test_score_batch_missing_query_counts_as_error_and_partial_error_counts_fp(self):
        import optimizer_tools

        queries = [
            {"id": "q_missing", "expected": "NONE"},
            {"id": "q_partial_fp", "expected": "NONE"},
        ]
        results = [
            {"query_id": "q_partial_fp", "rep": 1, "status": "ERROR", "routed_to": None},
            {"query_id": "q_partial_fp", "rep": 2, "status": "OK", "routed_to": "target"},
            {"query_id": "q_partial_fp", "rep": 3, "status": "OK", "routed_to": "target"},
        ]
        summary = optimizer_tools.score_batch("single", ["target"], queries, results)
        self.assertEqual(summary["error_count"], 2)
        self.assertTrue(summary["fail_fast"])
        self.assertEqual(summary["fp_count"], 1)


class TestThreeAuditorHardeningFixes(unittest.TestCase):
    def test_apply_rolls_back_on_lint_failure_and_ignores_stale_lint_file(self):
        import optimizer_tools

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            skill_md = root / ".agents" / "skills" / "demo" / "SKILL.md"
            skill_md.parent.mkdir(parents=True, exist_ok=True)
            orig = "---\nname: demo\ndescription: Use when original.\n---\n# Body\n"
            skill_md.write_bytes(orig.encode("utf-8"))
            out_dir = root / "out"
            out_dir.mkdir(parents=True, exist_ok=True)
            # Plant a stale PASS lint file
            stale = out_dir / "post_lint_demo.json"
            stale.write_text(json.dumps({"error_count": 0, "warning_count": 0, "findings": []}), encoding="utf-8")

            # Apply a >500-char description so real lint emits FM_DESC_TOO_LONG -> must roll back!
            long_desc = "Use when " + ("x" * 510)
            res = optimizer_tools.apply_description_and_lint(
                skill_path=skill_md,
                slug="demo",
                new_desc=long_desc,
                out_dir=out_dir,
                home=root,
            )
            self.assertFalse(res["ok"])
            self.assertTrue(res["rolled_back"])
            self.assertEqual(skill_md.read_text(encoding="utf-8"), orig)

    def test_apply_sanitizes_slug_filename(self):
        import optimizer_tools

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            skill_md = root / ".agents" / "skills" / "demo" / "SKILL.md"
            skill_md.parent.mkdir(parents=True, exist_ok=True)
            skill_md.write_text("---\nname: demo\ndescription: Use when old.\n---\n# Body\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                optimizer_tools.apply_description_and_lint(
                    skill_path=skill_md,
                    slug="../escape",
                    new_desc="Use when new.",
                    out_dir=root / "out",
                    home=root,
                )

    def test_score_batch_rejects_duplicates_unmatched_and_empty(self):
        import optimizer_tools

        with self.assertRaises(ValueError):
            optimizer_tools.score_batch("single", ["t"], [], [])
        with self.assertRaises(ValueError):
            optimizer_tools.score_batch("single", [], [{"id": "q1", "should_trigger": True}], [])
        with self.assertRaises(ValueError):
            optimizer_tools.score_batch(
                "single",
                ["t"],
                [{"id": "q1", "expected": "t"}, {"id": "q1", "expected": "NONE"}],
                [],
            )
        with self.assertRaises(ValueError):
            optimizer_tools.score_batch(
                "single",
                ["t"],
                [{"id": "q1", "expected": "t"}],
                [{"query_id": "unknown", "rep": 1, "status": "OK", "routed_to": "t"}],
            )

    def test_select_train_finalist_accepts_score_batch_keys_directly(self):
        import optimizer_tools

        cands = [
            {"id": "c1", "fp_count": 0, "query_passed": 10, "total_desc_len": 120},
            {"id": "c2", "fp_count": 0, "query_passed": 11, "total_desc_len": 140},
        ]
        self.assertEqual(optimizer_tools.select_train_finalist(cands)["id"], "c2")

    def test_evaluate_holdout_gate_enforces_denominator_parity(self):
        import optimizer_tools

        base = {"query_passed": 6, "query_total": 8, "fp_count": 0, "run_correct": 18, "run_total": 24, "run_fp_count": 0, "total_desc_len": 200}
        fin = {"query_passed": 7, "query_total": 9, "fp_count": 0, "run_correct": 21, "run_total": 27, "run_fp_count": 0, "total_desc_len": 200}
        self.assertFalse(optimizer_tools.evaluate_holdout_gate(base, fin)["accepted"])

    def test_verify_worker_transcript_fails_on_corrupt_jsonl_and_nested_tool_use(self):
        import optimizer_tools

        with tempfile.TemporaryDirectory() as td:
            corrupt = Path(td) / "corrupt.jsonl"
            corrupt.write_text("{not valid json\n", encoding="utf-8")
            self.assertFalse(optimizer_tools.verify_worker_transcript(corrupt)[0])

            nested = Path(td) / "nested.jsonl"
            nested.write_text(
                json.dumps({"role": "assistant", "content": [{"type": "tool_use", "name": "read_file"}]}) + "\n",
                encoding="utf-8",
            )
            self.assertEqual(optimizer_tools.verify_worker_transcript(nested), (False, 1))

    def test_bom_prefixed_skill_md_and_trailing_colon_and_null_trigger_eval(self):
        import optimizer_tools

        audit_mod = optimizer_tools.load_audit_tools()
        bom_raw = "\ufeff---\nname: demo\ndescription: Use when old.\n---\n# Body\n"
        updated = optimizer_tools.replace_frontmatter_description(bom_raw, "Use when testing trailing colon:", audit_mod)
        _, parsed_desc, _ = audit_mod.parse_frontmatter(updated.lstrip("\ufeff"))
        self.assertEqual(parsed_desc, "Use when testing trailing colon:")

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "null_tdd.json"
            p.write_text(json.dumps({"trigger_eval": None}), encoding="utf-8")
            self.assertEqual(optimizer_tools.extract_tdd_misrouted(p), [])


class TestPortableDescHygiene(unittest.TestCase):
    def test_slop_tiers_and_proper_noun_guard(self):
        import desc_hygiene

        # Padded AI slop -> flagged with strong + medium + plain-word hints
        res = desc_hygiene.lint_description(
            "Use when seamlessly leveraging a comprehensive robust pipeline to streamline workflows."
        )
        words = {f["text"] for f in res["slop_findings"]}
        self.assertIn("seamlessly", words)
        self.assertIn("leveraging", words)
        self.assertIn("comprehensive", words)
        self.assertIn("robust", words)
        self.assertGreater(res["slop_score"], 0)

        # Clean technical description -> 0 slop
        clean = desc_hygiene.lint_description(
            "Use when auditing Minecraft 1.12.2 CraftTweaker .zs scripts (not for 1.21 Fabric mods)."
        )
        self.assertEqual(clean["slop_findings"], [])
        self.assertEqual(clean["slop_score"], 0.0)

        # Mid-sentence proper noun ("Pivotal Tracker") should not trigger 'pivotal'
        proper = desc_hygiene.lint_description(
            "Use when syncing tickets from Pivotal Tracker boards to local markdown."
        )
        self.assertEqual(proper["slop_findings"], [])

    def test_fact_preservation_and_opposite_modal_drift(self):
        import desc_hygiene

        base = "Use when auditing external MCP servers in Python 3.15 using audit_tools.py (must not edit files)."
        cand = "Use when auditing internal servers in Python (may edit files)."
        chk = desc_hygiene.check_description_drift(base, cand)
        codes = {w["code"] for w in chk["check_warnings"]}
        self.assertIn("DROPPED_FACT", codes)
        self.assertIn("OPPOSITE_WORD", codes)
        self.assertIn("MODAL_CHANGED", codes)
        dropped_tokens = set().union(*(set(w.get("tokens", [])) for w in chk["check_warnings"] if w["code"] == "DROPPED_FACT"))
        self.assertIn("3.15", dropped_tokens)
        self.assertIn("MCP", dropped_tokens)
        self.assertIn("audit_tools.py", dropped_tokens)

    def test_optimizer_tools_uses_portable_hygiene_with_zero_node_dependency(self):
        import optimizer_tools

        res = optimizer_tools.run_unslop_advisory(
            "Use when auditing Python 3.15 scripts.",
            "Use when seamlessly leveraging a comprehensive robust workflow for Python scripts.",
        )
        self.assertFalse(res["skipped"])
        self.assertEqual(res.get("engine"), "portable-python")
        self.assertTrue(len(res["slop_findings"]) >= 2)
        self.assertTrue(any(w["code"] == "DROPPED_FACT" for w in res["check_warnings"]))

        res_off = optimizer_tools.run_unslop_advisory("Use when A.", "Use when B.", disabled=True)
        self.assertTrue(res_off["skipped"])


class TestNineHeliumFixes(unittest.TestCase):
    def test_apply_rolls_back_on_corrupt_lint_json(self):
        import optimizer_tools

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            skill_path = root / "SKILL.md"
            original_bytes = b"---\nname: demo\ndescription: Old desc\n---\n\nBody\n"
            skill_path.write_bytes(original_bytes)
            out_dir = root / "out"
            lint_out = out_dir / "post_lint_demo.json"

            def fake_run(*args, **kwargs):
                lint_out.write_text("{not valid json", encoding="utf-8")
                return subprocess.CompletedProcess(args[0], 0, stdout="", stderr="")

            fake_audit = mock.Mock()
            fake_audit.scan_inventory.return_value = ({"skills": []}, [])
            fake_audit.resolve_target.return_value = {"skills": [{"path": str(skill_path), "ownership": "OWNED"}]}
            with (
                mock.patch.object(optimizer_tools, "load_audit_tools", return_value=fake_audit),
                mock.patch.object(
                    optimizer_tools,
                    "replace_frontmatter_description",
                    return_value="---\nname: demo\ndescription: New desc\n---\n\nBody\n",
                ),
                mock.patch.object(optimizer_tools.subprocess, "run", side_effect=fake_run),
            ):
                with self.assertRaisesRegex(RuntimeError, "rolled back"):
                    optimizer_tools.apply_description_and_lint(
                        skill_path=skill_path,
                        slug="demo",
                        new_desc="New desc",
                        out_dir=out_dir,
                    )
            self.assertEqual(skill_path.read_bytes(), original_bytes)

    def test_select_train_finalist_penalizes_errors_and_gate_rejects_partial_or_zero_denominators(self):
        import optimizer_tools

        cands = [
            {"id": "err", "error_count": 1, "fp_count": 0, "query_passed": 12, "total_desc_len": 100},
            {"id": "ok", "error_count": 0, "fp_count": 1, "query_passed": 10, "total_desc_len": 200},
        ]
        self.assertEqual(optimizer_tools.select_train_finalist(cands)["id"], "ok")

        base = {"query_passed": 6, "fp_count": 0, "run_correct": 18, "run_fp_count": 0, "total_desc_len": 200}
        fin = {"query_passed": 7, "fp_count": 0, "run_correct": 21, "run_fp_count": 0, "total_desc_len": 200}
        self.assertFalse(optimizer_tools.evaluate_holdout_gate({**base, "query_total": 8}, fin)["accepted"])
        self.assertFalse(optimizer_tools.evaluate_holdout_gate(base, {**fin, "run_total": 24})["accepted"])
        self.assertFalse(optimizer_tools.evaluate_holdout_gate({**base, "query_total": 0}, {**fin, "query_total": 0})["accepted"])
        self.assertFalse(optimizer_tools.evaluate_holdout_gate({**base, "run_total": 0}, {**fin, "run_total": 0})["accepted"])
        self.assertTrue(optimizer_tools.evaluate_holdout_gate(base, fin)["accepted"])

    def test_replace_frontmatter_description_preserves_trailing_blank_lines(self):
        import optimizer_tools

        raw = (
            "---\n"
            "name: demo-skill\n"
            "description: >-\n"
            "  First paragraph.\n"
            "\n"
            "  Second paragraph.\n"
            "\n"
            "license: MIT\n"
            "\n"
            "---\n"
            "# Body\n"
        )
        updated = optimizer_tools.replace_frontmatter_description(raw, "Updated description.")
        self.assertEqual(
            updated,
            "---\n"
            "name: demo-skill\n"
            "description: Updated description.\n"
            "\n"
            "license: MIT\n"
            "\n"
            "---\n"
            "# Body\n",
        )

    def test_contraction_negators_straight_and_curly(self):
        import desc_hygiene

        baseline = "Do not write files."
        for candidate in ("Don't write files.", "Don\u2019t write files."):
            with self.subTest(candidate=candidate):
                warnings = desc_hygiene.check_description_drift(baseline, candidate)["check_warnings"]
                self.assertEqual([w for w in warnings if w["code"] == "OPPOSITE_WORD"], [])

    def test_modal_negation_and_dropped_modal_drift(self):
        import desc_hygiene

        self.assertEqual(desc_hygiene._modals_of("Not required to restart."), {"discouraged"})
        self.assertEqual(desc_hygiene._modals_of("Not allowed to edit files."), {"forbidden"})
        self.assertEqual(desc_hygiene._modals_of("Not permitted to write."), {"forbidden"})
        self.assertEqual(desc_hygiene._modals_of("Does not touch disk."), {"discouraged"})
        self.assertEqual(desc_hygiene._modals_of("Doesn't touch disk."), {"discouraged"})

        dropped_all = desc_hygiene.check_description_drift("Must not edit files.", "Edits files.")["check_warnings"]
        self.assertTrue(any(w["code"] == "MODAL_CHANGED" and w["was"] == ["forbidden"] and w["now"] == [] for w in dropped_all))

        dropped_partial = desc_hygiene.check_description_drift("Must read and must not write.", "Must read.")["check_warnings"]
        self.assertTrue(any(w["code"] == "MODAL_CHANGED" and w["was"] == ["forbidden"] and w["now"] == ["required"] for w in dropped_partial))

    def test_extract_facts_tokens(self):
        import desc_hygiene

        facts = desc_hygiene._extract_facts("Use UTF-8, PS5.1, main.c, 1.12.2, 3.15, --strict, and audit_tools.py.")
        for expected in ("UTF-8", "PS5.1", "main.c", "1.12.2", "3.15", "--strict", "audit_tools.py"):
            self.assertIn(expected, facts)
        for noise in ("UTF", "8", "PS5", ".15"):
            self.assertNotIn(noise, facts)

    def test_proper_noun_guard_all_caps_and_delimiters(self):
        import desc_hygiene

        flagged = desc_hygiene.lint_description("Use when building a SEAMLESS pipeline.")
        self.assertEqual([f["text"] for f in flagged["slop_findings"]], ["seamless"])
        self.assertEqual(desc_hygiene.lint_description("Use when syncing AWS Pivotal Tracker boards.")["slop_findings"], [])
        self.assertEqual(desc_hygiene.lint_description("Use when building (Pivotal Tracker) sync.")["slop_findings"], [])

    def test_plain_swap_inflections(self):
        import desc_hygiene

        res = desc_hygiene.lint_description("Pipeline leveraged caches while utilising workers.")
        suggests = {f["text"]: f.get("suggest") for f in res["slop_findings"]}
        self.assertEqual(suggests.get("leveraged"), "used")
        self.assertEqual(suggests.get("utilising"), "using")

    def test_round19_optimizer_regressions(self):
        import optimizer_tools

        # 1. verify_worker_transcript: rejects non-dict JSON, invalid UTF-8, any tool call, non-dict function
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "t.jsonl"
            p.write_text('null\n[]\n123\n', encoding="utf-8")
            self.assertEqual(optimizer_tools.verify_worker_transcript(p), (False, 0))
            p.write_bytes(b'{"role": "assistant", "content": "\xff\xfe"}\n')
            self.assertEqual(optimizer_tools.verify_worker_transcript(p), (False, 0))
            p.write_text('{"tool_calls": [{"function": "read_file"}]}\n', encoding="utf-8")
            ok_fn, cnt_fn = optimizer_tools.verify_worker_transcript(p)
            self.assertFalse(ok_fn)
            self.assertEqual(cnt_fn, 1)
            p.write_text('{"type": "tool_use", "name": "default_api:read_file"}\n', encoding="utf-8")
            self.assertFalse(optimizer_tools.verify_worker_transcript(p)[0])
            p.write_text('{"tool_calls": [{"name": "run_command"}]}\n', encoding="utf-8")
            self.assertFalse(optimizer_tools.verify_worker_transcript(p)[0])

        # 2. score_batch: OK with null/missing routed_to counts as error (not NONE)
        summary = optimizer_tools.score_batch(
            "single",
            ["demo"],
            [{"id": "q1", "expected": "NONE"}],
            [{"query_id": "q1", "rep": 1, "status": "OK", "routed_to": None}],
        )
        self.assertEqual(summary["error_count"], 1)
        self.assertEqual(summary["query_passed"], 0)

        # 3. strip_negative_clauses: dots in versions/filenames, curly apostrophe, nested parens
        stripped = optimizer_tools.strip_negative_clauses(
            "Use when editing Rust crates; not for Minecraft 1.12.2 Forge mods or audit_tools.py."
        )
        self.assertNotIn("12.2", stripped)
        self.assertNotIn("audit_tools", stripped)
        self.assertNotIn("profiling", optimizer_tools.strip_negative_clauses("Use for Rust (not for Python (3.12) profiling or flamegraphs)."))
        self.assertNotIn("legacy", optimizer_tools.strip_negative_clauses("Use for Rust; don\u2019t use for legacy code."))

        # 4. resolve_owned_targets: rejects pair:<slug>,<name> pointing to same skill
        with tempfile.TemporaryDirectory() as tmp:
            sp = Path(tmp) / "SKILL.md"
            sp.write_text("---\nname: my-name\ndescription: Use when testing.\n---\n", encoding="utf-8")
            cat = [{"slug": "my-slug", "name": "my-name", "description": "Use when testing.", "path": str(sp), "ownership": "OWNED", "enabled": True}]
            inv = {"skills": cat}
            with self.assertRaises(ValueError):
                optimizer_tools.resolve_owned_targets("pair:my-slug,my-name", inv, cat)

        # 5. replace_frontmatter_description: rejects empty desc and duplicate description keys
        with self.assertRaises(ValueError):
            optimizer_tools.replace_frontmatter_description("---\nname: demo\ndescription: old\n---\n", "")
        with self.assertRaises(ValueError):
            optimizer_tools.replace_frontmatter_description("---\nname: demo\ndescription: a\ndescription: b\n---\n", "Use when testing.")

        # 6. check_candidate_hard: rejects Unicode line separator U+2028
        errs = optimizer_tools.check_candidate_hard("demo", "Use when testing\u2028line break.")
        self.assertTrue(any(e["code"] == "INVALID_YAML_SCALAR" for e in errs))

    def test_round20_optimizer_regressions(self):
        import optimizer_tools

        audit_mod = optimizer_tools.load_audit_tools()

        # 1. HIGH: replace_frontmatter_description consumes column-0 multiline quoted desc & checks parse errors
        raw_mq = '---\nname: demo\ndescription: "Line one\nline two"\nextra: keep\n---\n# Body\n'
        updated_mq = optimizer_tools.replace_frontmatter_description(raw_mq, "Use when testing.", audit_mod)
        m_mq, _, errs_mq = audit_mod.parse_frontmatter_mapping(updated_mq)
        self.assertEqual(errs_mq, [])
        self.assertEqual(m_mq["description"], "Use when testing.")
        self.assertEqual(m_mq["extra"], "keep")

        # 2. HIGH: verify_worker_transcript catches nested message.content, Gemini functionCall, tool_result, role=tool, non-list tool_calls
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "t.jsonl"
            for payload in (
                {"type": "assistant", "message": {"role": "assistant", "content": [{"type": "tool_use", "name": "read_file"}]}},
                {"candidates": [{"content": {"parts": [{"functionCall": {"name": "read_file", "args": {}}}]}}]},
                {"type": "function_call", "name": "read_file", "arguments": "{}"},
                {"type": "tool_result", "tool_use_id": "1", "content": "SKILL.md contents"},
                {"role": "tool", "content": "SKILL.md contents"},
                {"role": "assistant", "tool_calls": [{"id": "call_1"}]},
                {"role": "assistant", "tool_calls": {"name": "read_file"}},
            ):
                p.write_text(json.dumps(payload) + "\n", encoding="utf-8")
                self.assertFalse(optimizer_tools.verify_worker_transcript(p)[0], f"missed: {payload}")

        # 4. MEDIUM: score_batch rejects duplicate (query_id, rep)
        dup_sum = optimizer_tools.score_batch(
            "single",
            ["demo"],
            [{"id": "q1", "expected": "demo"}],
            [
                {"query_id": "q1", "rep": 1, "status": "OK", "routed_to": "NONE"},
                {"query_id": "q1", "rep": 1, "status": "OK", "routed_to": "demo"},
            ],
        )
        self.assertEqual(dup_sum["error_count"], 1)
        self.assertEqual(dup_sum["query_passed"], 0)

        # 5. MEDIUM: select_train_finalist raises when all errored and penalizes run_fp_count
        with self.assertRaises(ValueError):
            optimizer_tools.select_train_finalist([
                {"id": "e1", "error_count": 2, "fp_count": 0, "query_passed": 5, "total_desc_len": 100},
                {"id": "e2", "error_count": 1, "fp_count": 0, "query_passed": 5, "total_desc_len": 100},
            ])
        win = optimizer_tools.select_train_finalist([
            {"id": "steal", "error_count": 0, "fp_count": 0, "run_fp_count": 2, "query_passed": 5, "total_desc_len": 110},
            {"id": "clean", "error_count": 0, "fp_count": 0, "run_fp_count": 0, "query_passed": 5, "total_desc_len": 120},
        ])
        self.assertEqual(win["id"], "clean")

        # 6. MEDIUM: replace_frontmatter_description rejects embedded newlines
        with self.assertRaises(ValueError):
            optimizer_tools.replace_frontmatter_description("---\nname: demo\ndescription: old\n---\n", "Use when A.\nInjected: yes", audit_mod)

        # 8. LOW: strip_negative_clauses handles ", not for" and leading "Not for"
        self.assertNotIn("profiling", optimizer_tools.strip_negative_clauses("Use when editing Rust crates, not for Python profiling."))
        s_lead = optimizer_tools.strip_negative_clauses("Not for Python profiling; use when editing Rust crates.")
        self.assertNotIn("profiling", s_lead)
        self.assertIn("Rust", s_lead)

        # 9. LOW: check_candidate_hard rejects multiline/injected name
        self.assertTrue(len(optimizer_tools.check_candidate_hard("foo\ninjected: bar", "Use when testing.")) >= 1)

    def test_round21_optimizer_regressions(self):
        import optimizer_tools

        audit_mod = optimizer_tools.load_audit_tools()

        # 1 & 3 & 5. verify_worker_transcript: new tool event shapes, null tool/tool_name no FP, \u2028 in JSON string
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "t.jsonl"
            for bad in (
                {"type": "tool_call", "name": "read_file", "args": {}},
                {"role": "assistant", "tool_call": {"name": "read_file", "args": {}}},
                {"role": "assistant", "function_calls": [{"name": "read_file"}]},
                {"role": "function", "name": "read_file", "content": "file contents"},
                {"type": "mcp_tool_use", "name": "read_file"},
            ):
                p.write_text(json.dumps(bad) + "\n", encoding="utf-8")
                self.assertFalse(optimizer_tools.verify_worker_transcript(p)[0], f"missed: {bad}")
            p.write_text('{"role": "assistant", "content": "skill-a", "tool": null, "tool_name": null}\n', encoding="utf-8")
            self.assertEqual(optimizer_tools.verify_worker_transcript(p), (True, 0))
            p.write_text('{"role": "assistant", "content": "skill-a\u2028"}\n', encoding="utf-8")
            self.assertEqual(optimizer_tools.verify_worker_transcript(p), (True, 0))

        # 2. replace_frontmatter_description preserves body when quoted desc contains column-0 ---
        raw_dash = '---\nname: demo\ndescription: "line1\n---\nline2"\nextra: keep\n---\n# Body\n'
        upd_dash = optimizer_tools.replace_frontmatter_description(raw_dash, "Use when testing.", audit_mod)
        m_d, _, e_d = audit_mod.parse_frontmatter_mapping(upd_dash)
        self.assertEqual(e_d, [])
        self.assertEqual(m_d["description"], "Use when testing.")
        self.assertEqual(m_d["extra"], "keep")
        self.assertTrue(upd_dash.endswith("---\n# Body\n"))

        # 4. score_batch rejects duplicate missing rep & unhashable rep
        s_dup = optimizer_tools.score_batch(
            "single",
            ["demo"],
            [{"id": "q1", "expected": "demo"}],
            [
                {"query_id": "q1", "status": "OK", "routed_to": "demo"},
                {"query_id": "q1", "status": "OK", "routed_to": "demo"},
            ],
        )
        self.assertEqual(s_dup["error_count"], 1)
        s_unh = optimizer_tools.score_batch(
            "single",
            ["demo"],
            [{"id": "q1", "expected": "demo"}],
            [{"query_id": "q1", "rep": [1], "status": "OK", "routed_to": "demo"}],
        )
        self.assertEqual(s_unh["error_count"], 1)

        # 6. check_candidate_hard rejects empty name and trailing newline in desc
        self.assertTrue(any(e["code"] == "NAME_EMPTY" for e in optimizer_tools.check_candidate_hard("", "Use when testing.")))
        self.assertTrue(any(e["code"] == "INVALID_YAML_SCALAR" for e in optimizer_tools.check_candidate_hard("demo", "Use when testing.\n")))

        # 8. strip_negative_clauses preserves positive clause inside mixed parenthetical
        s_mix = optimizer_tools.strip_negative_clauses("Use when editing code (use when foo; not for bar).")
        self.assertIn("foo", s_mix)
        self.assertNotIn("bar", s_mix)

    def test_round22_optimizer_regressions(self):
        import optimizer_tools

        # 1. verify_worker_transcript catches camelCase, dict tool, server_tool_use, toolUse, toolResult
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "t.jsonl"
            for bad in (
                {"role": "assistant", "toolCalls": [{"name": "read_file"}]},
                {"role": "assistant", "functionCalls": [{"name": "read_file"}]},
                {"role": "assistant", "tool": {"name": "read_file"}},
                {"role": "assistant", "content": [{"type": "server_tool_use", "name": "read_file"}]},
                {"role": "assistant", "toolUse": {"name": "read_file"}},
                {"role": "user", "toolResult": {"content": "secret"}},
            ):
                p.write_text(json.dumps(bad) + "\n", encoding="utf-8")
                self.assertFalse(optimizer_tools.verify_worker_transcript(p)[0], f"missed: {bad}")

        # 2. score_batch rejects typoed expected value
        with self.assertRaises(ValueError):
            optimizer_tools.score_batch(
                "single",
                ["my-skill"],
                [{"id": "q1", "expected": "my-skil"}],
                [{"query_id": "q1", "rep": 1, "status": "OK", "routed_to": "NONE"}],
            )

        # 3 & 4. score_batch catches int/str rep duplicate and omitted status
        s_rep = optimizer_tools.score_batch(
            "single",
            ["my-skill"],
            [{"id": "q1", "expected": "my-skill"}],
            [
                {"query_id": "q1", "rep": 1, "status": "OK", "routed_to": "my-skill"},
                {"query_id": "q1", "rep": "1", "status": "OK", "routed_to": "NONE"},
            ],
        )
        self.assertEqual(s_rep["error_count"], 1)
        s_nost = optimizer_tools.score_batch(
            "single",
            ["my-skill"],
            [{"id": "q1", "expected": "my-skill"}],
            [{"query_id": "q1", "rep": 1, "routed_to": "my-skill"}],
        )
        self.assertEqual(s_nost["error_count"], 1)

    def test_round23_optimizer_regressions(self):
        import optimizer_tools

        audit_mod = optimizer_tools.load_audit_tools()

        # 1. replace_frontmatter_description ignores description: inside earlier multiline quoted or flow values
        raw1 = '---\nname: demo\nnotes: "first line\ndescription: fake\nlast line"\ndescription: real desc\n---\n# Body\n'
        upd1 = optimizer_tools.replace_frontmatter_description(raw1, "Use when testing.", audit_mod)
        m1, _, e1 = audit_mod.parse_frontmatter_mapping(upd1)
        self.assertEqual(e1, [])
        self.assertEqual(m1["description"], "Use when testing.")

        raw3 = "---\nname: demo\nmeta: {\ndescription: nested\n}\ndescription: real desc\n---\n# Body\n"
        upd3 = optimizer_tools.replace_frontmatter_description(raw3, "Use when testing.", audit_mod)
        m3, _, e3 = audit_mod.parse_frontmatter_mapping(upd3)
        self.assertEqual(e3, [])
        self.assertEqual(m3["description"], "Use when testing.")

        # 2. verify_worker_transcript catches OpenAI Responses API & event: tool_call shapes
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "t.jsonl"
            for bad in (
                {"type": "function_call_output", "call_id": "call_1", "output": "SKILL.md content"},
                {"type": "mcp_call", "name": "read_file", "arguments": "{}"},
                {"type": "mcp_tool_call", "name": "read_file", "arguments": "{}"},
                {"type": "server_tool_call", "name": "read_file"},
                {"type": "tool_invocation", "name": "read_file"},
                {"event": "tool_call", "name": "read_file"},
            ):
                p.write_text(json.dumps(bad) + "\n", encoding="utf-8")
                self.assertFalse(optimizer_tools.verify_worker_transcript(p)[0], f"missed: {bad}")

        # 3 & 4. LF frontmatter preserved with CRLF body; YAML special literals wrapped in block scalar
        raw_mix = "---\nname: demo\ndescription: old\n---\n# Body\r\nLine 2\r\n"
        upd_mix = optimizer_tools.replace_frontmatter_description(raw_mix, "Use when testing.", audit_mod)
        self.assertIn("description: Use when testing.\n---\n", upd_mix)
        self.assertTrue(optimizer_tools._format_yaml_description_lines("null", "\n")[0].startswith("description: >-"))

        # 5. score_batch collides rep="" with rep=None
        s_empty_rep = optimizer_tools.score_batch(
            "single",
            ["t"],
            [{"id": "q1", "expected": "t"}],
            [
                {"query_id": "q1", "rep": "", "status": "OK", "routed_to": "t"},
                {"query_id": "q1", "rep": None, "status": "OK", "routed_to": "t"},
            ],
        )
        self.assertEqual(s_empty_rep["error_count"], 1)

    def test_round24_optimizer_regressions(self):
        import optimizer_tools

        # 1. verify_worker_transcript catches camelCase event labels, toolName, kind, tool_output, tool_use_id
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "t.jsonl"
            for bad in (
                {"role": "assistant", "content": [{"type": "toolUse", "name": "read_file"}]},
                {"role": "assistant", "content": [{"type": "toolCall", "name": "read_file"}]},
                {"role": "user", "content": [{"type": "toolResult", "toolUseId": "1", "content": "ok"}]},
                {"role": "assistant", "content": [{"type": "functionCall", "name": "read_file"}]},
                {"role": "user", "content": [{"type": "functionResponse", "name": "read_file"}]},
                {"role": "assistant", "toolName": "read_file", "args": {}},
                {"kind": "tool_call", "name": "read_file"},
                {"type": "tool_output", "output": "SKILL.md"},
                {"tool_use_id": "toolu_123", "content": "SKILL.md"},
            ):
                p.write_text(json.dumps(bad) + "\n", encoding="utf-8")
                self.assertFalse(optimizer_tools.verify_worker_transcript(p)[0], f"missed: {bad}")

        # 2. rank_competitors_bm25 rejects negative top_k
        cat = [
            {"slug": "t", "name": "t", "description": "Use when python"},
            {"slug": "a", "name": "a", "description": "Use when python"},
        ]
        with self.assertRaises(ValueError):
            optimizer_tools.rank_competitors_bm25({"t"}, cat, top_k=-1)

        # 3. strip_negative_clauses preserves positive clause in negation-leading paren & strips 'use X instead'
        s1 = optimizer_tools.strip_negative_clauses("Use for Python (not for Java; also handles Go).")
        self.assertIn("Go", s1)
        self.assertNotIn("Java", s1)
        s2 = optimizer_tools.strip_negative_clauses("Use for Python, not for Rust; use rust-skill instead.")
        self.assertNotIn("rust", s2.lower())

    def test_round25_optimizer_regressions(self):
        import optimizer_tools

        # 1. verify_worker_transcript: exact tool/function labels, tool_request/response, container & scalar keys, list tool
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "t.jsonl"
            for bad in (
                {"type": "tool", "name": "read_file"},
                {"event": "function", "name": "read_file"},
                {"kind": "tool_request", "name": "read_file"},
                {"type": "tool_response", "content": "ok"},
                {"type": "function_result", "content": "ok"},
                {"type": "mcp_result", "content": "ok"},
                {"tool_results": [{"content": "ok"}]},
                {"tool_outputs": [{"content": "ok"}]},
                {"function_responses": [{"content": "ok"}]},
                {"tool_uses": [{"name": "read_file"}]},
                {"tool_output": "ok"},
                {"tool_response": "ok"},
                {"call_id": "call_123"},
                {"tool": ["read_file"]},
            ):
                p.write_text(json.dumps(bad) + "\n", encoding="utf-8")
                self.assertFalse(optimizer_tools.verify_worker_transcript(p)[0], f"missed: {bad}")

        # 2. score_batch validates mode
        with self.assertRaises(ValueError):
            optimizer_tools.score_batch(
                "Pair",
                ["a", "b"],
                [{"id": "q1", "expected": "a"}],
                [{"query_id": "q1", "rep": 1, "status": "OK", "routed_to": "b"}],
            )

        # 3. render_catalog_for_rep rejects unknown override keys
        with self.assertRaises(ValueError):
            optimizer_tools.render_catalog_for_rep(
                [{"slug": "demo", "name": "demo", "description": "Use when testing."}],
                {"demoo": "Typo override"},
                "q1",
                1,
            )

        # 4. select_train_finalist & evaluate_holdout_gate reject negative error_count and mismatched mode
        with self.assertRaises(ValueError):
            optimizer_tools.select_train_finalist([
                {"id": "c1", "error_count": -1, "fp_count": 0, "query_passed": 5, "total_desc_len": 50},
            ])
        with self.assertRaises(ValueError):
            optimizer_tools.select_train_finalist([
                {"id": "c1", "mode": "single", "error_count": 0, "fp_count": 0, "query_passed": 5, "total_desc_len": 50},
                {"id": "c2", "mode": "pair", "error_count": 0, "fp_count": 0, "query_passed": 5, "total_desc_len": 50},
            ])
        gate_neg = optimizer_tools.evaluate_holdout_gate(
            {"error_count": 0, "fp_count": 0, "run_fp_count": 0, "query_passed": 5, "run_correct": 15, "total_desc_len": 100},
            {"error_count": -1, "fp_count": 0, "run_fp_count": 0, "query_passed": 6, "run_correct": 18, "total_desc_len": 100},
        )
        self.assertFalse(gate_neg["accepted"])
        gate_mode = optimizer_tools.evaluate_holdout_gate(
            {"mode": "single", "error_count": 0, "fp_count": 0, "run_fp_count": 0, "query_passed": 5, "run_correct": 15, "total_desc_len": 100},
            {"mode": "pair", "error_count": 0, "fp_count": 0, "run_fp_count": 0, "query_passed": 6, "run_correct": 18, "total_desc_len": 100},
        )
        self.assertFalse(gate_mode["accepted"])

        # 5. check_candidate_hard rejects NUL, BOM, and leading/trailing whitespace in name
        for bad_name in (" demo", "demo ", "\ufeffdemo", "de\x00mo"):
            errs = optimizer_tools.check_candidate_hard(bad_name, "Use when testing.")
            self.assertTrue(any(e["code"] == "INVALID_YAML_SCALAR" for e in errs), repr(bad_name))

        # 6. score_batch normalizes rep 1 vs "01" and requires bool should_trigger
        s_rep01 = optimizer_tools.score_batch(
            "single",
            ["demo"],
            [{"id": "q1", "expected": "demo"}],
            [
                {"query_id": "q1", "rep": 1, "status": "OK", "routed_to": "demo"},
                {"query_id": "q1", "rep": "01", "status": "OK", "routed_to": "demo"},
            ],
        )
        self.assertEqual(s_rep01["error_count"], 1)
        with self.assertRaises(ValueError):
            optimizer_tools.score_batch(
                "single",
                ["demo"],
                [{"id": "q1", "should_trigger": "false"}],
                [{"query_id": "q1", "rep": 1, "status": "OK", "routed_to": "demo"}],
            )


class TestMultiStepTrajectoryMetrics(unittest.TestCase):
    def test_single_turn_backwards_compatibility_and_no_trajectory_off_switch(self):
        import optimizer_tools

        queries = [
            {"id": "q1", "expected": "skill-a"},
            {"id": "q2", "expected": "NONE"},
        ]
        single_results = [
            {"query_id": "q1", "rep": 1, "status": "OK", "routed_to": "skill-a"},
            {"query_id": "q2", "rep": 1, "status": "OK", "routed_to": "NONE"},
        ]
        s_single = optimizer_tools.score_batch("single", ["skill-a"], queries, single_results)
        self.assertNotIn("entrypoint_accuracy", s_single)
        self.assertNotIn("trajectory_reachability", s_single)
        self.assertNotIn("step_mrr", s_single)
        self.assertNotIn("skill_redundancy", s_single)

        # Explicit off switch suppresses trajectory metrics even when trajectory field is present
        traj_results = [
            {"query_id": "q1", "rep": 1, "status": "OK", "routed_to": "skill-a", "trajectory": ["skill-a"]},
            {"query_id": "q2", "rep": 1, "status": "OK", "routed_to": "NONE", "trajectory": []},
        ]
        s_off = optimizer_tools.score_batch(
            "single", ["skill-a"], queries, traj_results, trajectory_enabled=False
        )
        self.assertNotIn("trajectory_reachability", s_off)
        self.assertEqual(s_off["query_passed"], 2)

    def test_trajectory_metrics_acceptable_skills_max_turns_mrr_and_none_redundancy(self):
        import optimizer_tools

        queries = [
            {"id": "q_turn1", "expected": "skill-a"},      # helper stripped -> hit at step 1 (MRR 1.0, red 0)
            {"id": "q_turn2", "expected": "skill-a"},      # hit at step 2 (MRR 0.5, red 1)
            {"id": "q_bound", "expected": "skill-a"},      # hit at turn 4 > max_turns=3 -> miss (MRR 0.0)
            {"id": "q_none_clean", "expected": "NONE"},    # helper stripped -> filtered [] (red 0)
            {"id": "q_none_noisy", "expected": "NONE"},    # 2 non-target skills -> filtered len 2 (red 2)
        ]
        results = [
            {"query_id": "q_turn1", "rep": 1, "status": "OK", "routed_to": "skill-a", "trajectory": ["router-helper", "skill-a"]},
            {"query_id": "q_turn2", "rep": 1, "status": "OK", "routed_to": "other-x", "trajectory": ["other-x", "skill-a"]},
            {"query_id": "q_bound", "rep": 1, "status": "OK", "routed_to": "other-1", "trajectory": ["other-1", "other-2", "other-3", "skill-a"]},
            {"query_id": "q_none_clean", "rep": 1, "status": "OK", "routed_to": "NONE", "trajectory": ["router-helper"]},
            {"query_id": "q_none_noisy", "rep": 1, "status": "OK", "routed_to": "other-1", "trajectory": ["other-1", "other-2"]},
        ]
        s = optimizer_tools.score_batch(
            "single",
            ["skill-a"],
            queries,
            results,
            max_turns=3,
            acceptable_skills=["router-helper"],
        )
        by_q = {pq["query_id"]: pq for pq in s["per_query"]}
        # q_turn1: acceptable skill stripped -> step 1 exact match
        self.assertEqual(by_q["q_turn1"]["entrypoint_accuracy"], 1.0)
        self.assertEqual(by_q["q_turn1"]["trajectory_reachability"], 1.0)
        self.assertEqual(by_q["q_turn1"]["step_mrr"], 1.0)
        self.assertEqual(by_q["q_turn1"]["skill_redundancy"], 0.0)
        # q_turn2: off-by-one check -> step_index=2 -> step_mrr=0.5, redundancy=1
        self.assertEqual(by_q["q_turn2"]["entrypoint_accuracy"], 0.0)
        self.assertEqual(by_q["q_turn2"]["trajectory_reachability"], 1.0)
        self.assertEqual(by_q["q_turn2"]["step_mrr"], 0.5)
        self.assertEqual(by_q["q_turn2"]["skill_redundancy"], 1.0)
        # q_bound: skill-a at turn 4 exceeds max_turns=3 -> miss
        self.assertEqual(by_q["q_bound"]["trajectory_reachability"], 0.0)
        self.assertEqual(by_q["q_bound"]["step_mrr"], 0.0)
        self.assertEqual(by_q["q_bound"]["skill_redundancy"], 2.0)
        # q_none_clean vs q_none_noisy: NONE redundancy = len(filtered_seq)
        self.assertIsNone(by_q["q_none_clean"]["step_mrr"])
        self.assertEqual(by_q["q_none_clean"]["skill_redundancy"], 0.0)
        self.assertEqual(by_q["q_none_noisy"]["skill_redundancy"], 2.0)
        self.assertEqual(by_q["q_none_noisy"]["trajectory_reachability"], 1.0)

        # Aggregate checks: step_mrr averaged over 3 positive runs = (1.0 + 0.5 + 0.0) / 3 = 0.5
        self.assertEqual(s["step_mrr"], 0.5)
        self.assertEqual(s["trajectory_reachability"], 0.8)  # 4/5
        self.assertEqual(s["entrypoint_accuracy"], 0.6)      # 3/5 (q_turn1 + 2 clean NONEs)
        self.assertEqual(s["skill_redundancy"], 1.0)         # (0 + 1 + 2 + 0 + 2) / 5

        # Increasing max_turns to 4 reaches q_bound at step 4 (step_mrr = 0.25)
        s4 = optimizer_tools.score_batch(
            "single", ["skill-a"], queries, results, max_turns=4, acceptable_skills=["router-helper"]
        )
        by_q4 = {pq["query_id"]: pq for pq in s4["per_query"]}
        self.assertEqual(by_q4["q_bound"]["trajectory_reachability"], 1.0)
        self.assertEqual(by_q4["q_bound"]["step_mrr"], 0.25)

        # Fail-fast on invalid max_turns and malformed trajectory
        with self.assertRaises(ValueError):
            optimizer_tools.score_batch("single", ["skill-a"], queries[:1], results[:1], max_turns=0)
        bad_traj = [{"query_id": "q_turn1", "rep": 1, "status": "OK", "routed_to": "skill-a", "trajectory": "not-a-list"}]
        s_bad = optimizer_tools.score_batch("single", ["skill-a"], queries[:1], bad_traj)
        self.assertEqual(s_bad["error_count"], 1)

    def test_select_train_and_holdout_trajectory_tie_breakers_preserve_fp_gate(self):
        import optimizer_tools

        # Train: 0 FP beats higher reachability; on FP + passed tie, reachability then step_mrr beats shorter len
        cands = [
            {"id": "c_fp", "fp_count": 1, "run_fp_count": 1, "query_passed": 12, "trajectory_reachability": 1.0, "step_mrr": 1.0, "total_desc_len": 50},
            {"id": "c_low_reach", "fp_count": 0, "run_fp_count": 0, "query_passed": 10, "trajectory_reachability": 0.7, "step_mrr": 0.9, "total_desc_len": 80},
            {"id": "c_hi_reach_lo_mrr", "fp_count": 0, "run_fp_count": 0, "query_passed": 10, "trajectory_reachability": 0.9, "step_mrr": 0.6, "total_desc_len": 90},
            {"id": "c_hi_reach_hi_mrr", "fp_count": 0, "run_fp_count": 0, "query_passed": 10, "trajectory_reachability": 0.9, "step_mrr": 0.85, "total_desc_len": 120},
        ]
        # Without --trajectory: shorter description wins among 0-FP tied candidates
        self.assertEqual(optimizer_tools.select_train_finalist(cands, use_trajectory=False)["id"], "c_low_reach")
        # With --trajectory: 0-FP gate preserved, then higher reachability + higher step_mrr wins
        self.assertEqual(optimizer_tools.select_train_finalist(cands, use_trajectory=True)["id"], "c_hi_reach_hi_mrr")

        # Holdout: FP regression still blocked even when trajectory_reachability improves
        base = {
            "error_count": 0, "fp_count": 0, "run_fp_count": 0,
            "query_passed": 6, "query_total": 8, "run_correct": 18, "run_total": 24,
            "trajectory_reachability": 0.75, "step_mrr": 0.6, "total_desc_len": 100,
        }
        fp_reg = dict(base, fp_count=1, run_fp_count=1, trajectory_reachability=1.0, step_mrr=1.0)
        self.assertFalse(optimizer_tools.evaluate_holdout_gate(base, fp_reg, use_trajectory=True)["accepted"])

        # Holdout: tied accuracy -> higher trajectory_reachability wins when use_trajectory=True
        fin_reach = dict(base, trajectory_reachability=0.9, total_desc_len=120)
        self.assertFalse(optimizer_tools.evaluate_holdout_gate(base, fin_reach, use_trajectory=False)["accepted"])
        self.assertTrue(optimizer_tools.evaluate_holdout_gate(base, fin_reach, use_trajectory=True)["accepted"])

        # Holdout: tied accuracy & reachability -> higher step_mrr wins when use_trajectory=True
        fin_mrr = dict(base, step_mrr=0.85, total_desc_len=120)
        self.assertTrue(optimizer_tools.evaluate_holdout_gate(base, fin_mrr, use_trajectory=True)["accepted"])

        # CLI smoke test for score --max-turns --acceptable-skills and select --trajectory
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ev = root / "eval.json"
            ev.write_text(json.dumps({
                "mode": "single",
                "max_turns": 3,
                "acceptable_skills": ["helper"],
                "targets": [{"slug": "s", "name": "s", "baseline_description": "Use when testing."}],
                "queries": [{"id": "q1", "split": "test", "expected": "s"}],
            }), encoding="utf-8")
            res = root / "res.json"
            res.write_text(json.dumps([
                {"query_id": "q1", "rep": 1, "status": "OK", "trajectory": ["helper", "s"]},
            ]), encoding="utf-8")
            out = root / "score.json"
            rc = optimizer_tools.main(["score", "--eval-set", str(ev), "--results", str(res), "--split", "test", "--out", str(out)])
            self.assertEqual(rc, 0)
            scored = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(scored["entrypoint_accuracy"], 1.0)
            self.assertEqual(scored["step_mrr"], 1.0)

    def test_harden_r1_optimizer_regressions(self):
        import optimizer_tools

        # 1. _count_transcript_tool_events catches tool_invocations, tool_invocation, mcp_calls, mcp_results
        for payload in (
            {"tool_invocations": [{"name": "read_file"}]},
            {"tool_invocation": {"name": "read_file"}},
            {"mcp_calls": [{"name": "read_file"}]},
            {"mcp_results": [{"content": "ok"}]},
        ):
            self.assertGreater(optimizer_tools._count_transcript_tool_events(payload), 0, payload)

        # 2. select_train_finalist & evaluate_holdout_gate reject float error_count and negative fp_count
        with self.assertRaises(ValueError):
            optimizer_tools.select_train_finalist([
                {"id": "a", "error_count": 0.5, "fp_count": 0, "query_passed": 12, "total_desc_len": 100},
                {"id": "b", "error_count": 0, "fp_count": 0, "query_passed": 10, "total_desc_len": 100},
            ])
        base = {"error_count": 0, "fp_count": 0, "run_fp_count": 0, "query_passed": 5, "run_correct": 15, "total_desc_len": 100}
        self.assertFalse(optimizer_tools.evaluate_holdout_gate(base, dict(base, error_count=0.9, query_passed=7, run_correct=21))["accepted"])
        self.assertFalse(optimizer_tools.evaluate_holdout_gate(base, dict(base, fp_count=-1, query_passed=7, run_correct=21))["accepted"])

        # 3. score_batch rejects omitted expected with should_trigger=True in pair mode
        with self.assertRaises(ValueError):
            optimizer_tools.score_batch(
                "pair",
                ["skill-a", "skill-b"],
                [{"id": "q1", "split": "train", "should_trigger": True}],
                [{"query_id": "q1", "rep": 1, "status": "OK", "routed_to": "skill-a"}],
            )

    def test_harden_r2_optimizer_regressions(self):
        import desc_hygiene
        import optimizer_tools

        # 1. evaluate_holdout_gate requires trajectory key parity when use_trajectory=True
        base_no_traj = {"error_count": 0, "fp_count": 0, "run_fp_count": 0, "query_passed": 5, "run_correct": 15, "total_desc_len": 100}
        fin_with_traj = dict(base_no_traj, trajectory_reachability=0.5, step_mrr=0.5, total_desc_len=150)
        self.assertFalse(optimizer_tools.evaluate_holdout_gate(base_no_traj, fin_with_traj, use_trajectory=True)["accepted"])

        # 2. desc_hygiene flags isolated Title Case slop words
        slop = desc_hygiene.lint_description("Use when building Robust, Seamless, Vibrant tools.")
        self.assertEqual(len(slop["slop_findings"]), 3)

        # 3. select_train_finalist & evaluate_holdout_gate reject bool in numeric count fields
        with self.assertRaises(ValueError):
            optimizer_tools.select_train_finalist([
                {"id": "a", "error_count": 0, "fp_count": 0, "run_fp_count": 0, "query_passed": True, "total_desc_len": 50},
            ])
        self.assertFalse(
            optimizer_tools.evaluate_holdout_gate(
                dict(base_no_traj, query_total=True, run_total=True),
                dict(base_no_traj, query_total=1, run_total=1, total_desc_len=50),
            )["accepted"]
        )

        # 4. replace_frontmatter_description rejects trailing newline like check_candidate_hard
        with self.assertRaises(ValueError):
            optimizer_tools.replace_frontmatter_description("---\nname: demo\ndescription: old\n---\n", "Use when testing.\n")

    def test_harden_r3_optimizer_regressions(self):
        import optimizer_tools

        # 1. select_train_finalist raises ValueError (not KeyError) when fp_count or query_passed is omitted
        with self.assertRaises(ValueError):
            optimizer_tools.select_train_finalist([{"query_passed": 10, "total_desc_len": 100}])
        with self.assertRaises(ValueError):
            optimizer_tools.select_train_finalist([{"fp_count": 0, "total_desc_len": 100}])

        # 2. render_catalog_for_rep rejects non-string override values
        with self.assertRaises(ValueError):
            optimizer_tools.render_catalog_for_rep(
                [{"slug": "s1", "name": "s1", "description": "Use when foo."}],
                {"s1": None},
                "q1",
                1,
            )

        # 3. select_train_finalist(..., use_trajectory=True) rejects missing trajectory metrics
        with self.assertRaises(ValueError):
            optimizer_tools.select_train_finalist(
                [{"id": "a", "fp_count": 0, "query_passed": 10, "total_desc_len": 100}],
                use_trajectory=True,
            )

        # 4. evaluate_holdout_gate credits strict run_fp_count reduction on tied accuracy
        base = {"mode": "pair", "query_total": 9, "run_total": 27, "error_count": 0, "fp_count": 1, "run_fp_count": 2, "query_passed": 6, "run_correct": 18, "total_desc_len": 200}
        fin = dict(base, run_fp_count=0)
        self.assertTrue(optimizer_tools.evaluate_holdout_gate(base, fin)["accepted"])

    def test_harden_r4_optimizer_regressions(self):
        import optimizer_tools

        # 1. replace_frontmatter_description rejects NUL byte
        with self.assertRaises(ValueError):
            optimizer_tools.replace_frontmatter_description(
                "---\nname: foo\ndescription: Use when old.\n---\nBody\n",
                "Use when testing\x00bad.",
            )

        # 2. score_batch handles Unicode superscript digit in rep without crashing
        res = optimizer_tools.score_batch(
            "single",
            ["foo"],
            [{"id": "q1", "expected": "foo"}],
            [{"query_id": "q1", "rep": "\u00b2", "status": "OK", "routed_to": "foo"}],
        )
        self.assertEqual(res["query_passed"], 1)

        # 3. cmd_score rejects negative --desc-len
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ev = root / "eval.json"
            ev.write_text(json.dumps({
                "mode": "single",
                "targets": [{"slug": "s", "name": "s", "baseline_description": "Use when testing."}],
                "queries": [{"id": "q1", "split": "test", "expected": "s"}],
            }), encoding="utf-8")
            rf = root / "res.json"
            rf.write_text(json.dumps([{"query_id": "q1", "rep": 1, "status": "OK", "routed_to": "s"}]), encoding="utf-8")
            rc_neg = optimizer_tools.main(["score", "--eval-set", str(ev), "--results", str(rf), "--desc-len", "-5"])
            self.assertEqual(rc_neg, 1)

    def test_harden_r5_optimizer_regressions(self):
        import desc_hygiene
        import optimizer_tools

        # 1. score_batch with trajectory_enabled=False does NOT infer routed_to from trajectory
        res = optimizer_tools.score_batch(
            "single",
            ["a"],
            [{"id": "q1", "expected": "a"}],
            [{"query_id": "q1", "rep": 1, "status": "OK", "routed_to": None, "trajectory": ["a"]}],
            trajectory_enabled=False,
        )
        self.assertEqual(res["error_count"], 1)
        self.assertEqual(res["query_passed"], 0)

        # 2. score_batch rejects non-list or non-dict results with ValueError
        with self.assertRaises(ValueError):
            optimizer_tools.score_batch("single", ["a"], [{"id": "q1", "expected": "a"}], [None])
        with self.assertRaises(ValueError):
            optimizer_tools.score_batch("single", ["a"], [{"id": "q1", "expected": "a"}], {"query_id": "q1"})

        # 3. select_train_finalist rejects mixed tagged/untagged mode
        with self.assertRaises(ValueError):
            optimizer_tools.select_train_finalist([
                {"id": "a", "mode": "single", "fp_count": 0, "query_passed": 10, "total_desc_len": 100},
                {"id": "b", "fp_count": 0, "query_passed": 11, "total_desc_len": 100},
            ])

        # 4. desc_hygiene flags Title Case slop before acronyms like APIs
        hy = desc_hygiene.check_description_hygiene("Use when building Seamless APIs.", "Use when building Seamless APIs.")
        self.assertGreater(hy["slop_score"], 0)

    def test_harden_r6_optimizer_regressions(self):
        import desc_hygiene
        import optimizer_tools

        # 1. replace_frontmatter_description handles bare-CR (\r) line endings
        upd = optimizer_tools.replace_frontmatter_description(
            "---\rname: foo\rdescription: old\r---\r# Body\r",
            "Use when testing bare CR.",
        )
        self.assertIn("description: Use when testing bare CR.\r", upd)

        # 2. desc_hygiene flags Title Case slop after sentence-start words and acronyms
        self.assertGreater(desc_hygiene.lint_description("Use Seamless editing for YAML files.")["slop_score"], 0)
        self.assertGreater(desc_hygiene.lint_description("Use when editing JSON APIs Seamless mode.")["slop_score"], 0)

    def test_harden_r8_optimizer_regressions(self):
        import desc_hygiene
        import optimizer_tools

        # 1. _format_yaml_description_lines wraps leading ], }, , in block scalar
        for ch in ("]", "}", ","):
            lines = optimizer_tools._format_yaml_description_lines(f"{ch} Use when x", "\n")
            self.assertTrue(lines[0].startswith("description: >-"), ch)

        # 2. desc_hygiene detects -ing verb polarity flips
        hy = desc_hygiene.check_description_hygiene("Use when adding files.", "Use when removing files.")
        self.assertTrue(any(w["code"] == "OPPOSITE_WORD" for w in hy["check_warnings"]))

        # 3. strip_negative_clauses strips 'not for ...' inside unclosed paren
        stripped = optimizer_tools.strip_negative_clauses("Use when debugging Python (unclosed paren not for JS; use js-debug instead")
        self.assertNotIn("JS", stripped)

        # 4. _count_transcript_tool_events counts boolean tool: True
        self.assertGreater(optimizer_tools._count_transcript_tool_events({"tool": True}), 0)

    def test_harden_r9_optimizer_regressions(self):
        import optimizer_tools

        # 1. falsy non-dict overrides raises ValueError (not AttributeError)
        for bad_ov in ([], "", 0, False):
            with self.assertRaises(ValueError):
                optimizer_tools.render_catalog_for_rep(
                    [{"slug": "a", "name": "a", "description": "Use when A."}],
                    bad_ov,
                    "q1",
                    1,
                )

        # 2. score_batch rejects target skill in acceptable_skills & contradictory routed_to vs trajectory
        with self.assertRaises(ValueError):
            optimizer_tools.score_batch(
                "single",
                ["a"],
                [{"id": "q1", "expected": "a"}],
                [{"query_id": "q1", "rep": 1, "status": "OK", "routed_to": "a", "trajectory": ["a"]}],
                acceptable_skills=["a"],
            )
        s_contra = optimizer_tools.score_batch(
            "single",
            ["a"],
            [{"id": "q1", "expected": "NONE"}],
            [{"query_id": "q1", "rep": 1, "status": "OK", "routed_to": "NONE", "trajectory": ["a"]}],
        )
        self.assertEqual(s_contra["error_count"], 1)
        self.assertEqual(s_contra["query_passed"], 0)

        # 3. select_train_finalist rejects mismatched query_total
        with self.assertRaises(ValueError):
            optimizer_tools.select_train_finalist([
                {"id": "a", "query_total": 12, "fp_count": 0, "query_passed": 10, "total_desc_len": 100},
                {"id": "b", "query_total": 10, "fp_count": 0, "query_passed": 10, "total_desc_len": 90},
            ])


if __name__ == "__main__":
    unittest.main()
