"""Feature-grouped unit tests for skill-plugin-audit (YAML frontmatter, parsers, and token estimation)."""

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


class TestYamlFrontmatter(unittest.TestCase):
    def test_parse_frontmatter_variants(self):
        # Inline, double-quoted with escapes, single-quoted, block folded scalar
        t1 = '---\nname: "my-skill"\ndescription: "Use when \\"quoting\\" # not comment"\n---\nBody'
        n1, d1, l1 = audit_tools.parse_frontmatter(t1)
        self.assertEqual(n1, "my-skill")
        self.assertEqual(d1, 'Use when "quoting" # not comment')
        self.assertGreater(l1, 0)

        t2 = "---\nname: 'single-skill'\ndescription: 'It''s valid'\n---\nBody"
        n2, d2, _ = audit_tools.parse_frontmatter(t2)
        self.assertEqual(n2, "single-skill")
        self.assertEqual(d2, "It's valid")

        t3 = "---\nname: block-skill # trailing comment\ndescription: >-\n  Use when folding\n  across lines.\n---\nBody"
        n3, d3, _ = audit_tools.parse_frontmatter(t3)
        self.assertEqual(n3, "block-skill")
        self.assertEqual(d3, "Use when folding across lines.")

        # Missing frontmatter returns empty
        self.assertEqual(audit_tools.parse_frontmatter("# No frontmatter\n"), ("", "", 0))

    def test_parse_target_spec_validation(self):
        self.assertEqual(audit_tools.parse_target_spec("skill:my-skill"), ("skill", "my-skill"))
        self.assertEqual(audit_tools.parse_target_spec("PLUGIN:autoclave"), ("plugin", "autoclave"))
        for bad in ("", "my-skill", "file:foo", "skill:", "skill:a/b", "plugin:a\\b", "C:\\foo"):
            with self.assertRaises(ValueError):
                audit_tools.parse_target_spec(bad)

    def test_is_valid_cid_rejects_traversal_and_reserved_names(self):
        self.assertTrue(verify._is_valid_cid("abc-123_4.5"))
        for bad in ("", " ", "../evil", "a/b", "a\\b", "a:b", "CON", "nul.txt", "COM1", "bad id"):
            self.assertFalse(verify._is_valid_cid(bad), f"expected invalid cid: {bad!r}")

    def test_yaml12_block_scalars_multiline_quotes_flow_and_errors(self):
        # Literal | preserves newlines vs folded > folds single newlines and keeps paragraph breaks
        lit = "---\nname: lit-skill\ndescription: |\n  line1\n  line2\n---\nBody\n"
        m_lit, _, errs_lit = audit_tools.parse_frontmatter_mapping(lit)
        self.assertEqual(errs_lit, [])
        self.assertEqual(m_lit["description"], "line1\nline2")

        folded = "---\nname: fold-skill\ndescription: >-\n  para1a\n  para1b\n\n  para2\n...\nBody\n"
        m_fold, _, errs_fold = audit_tools.parse_frontmatter_mapping(folded)
        self.assertEqual(errs_fold, [])
        self.assertEqual(m_fold["description"], "para1a para1b\npara2")

        # Multiline double-quoted scalar with line continuation
        mq = '---\nname: mq-skill\ndescription: "hello \\\n  world\n  again"\n---\n'
        m_mq, _, errs_mq = audit_tools.parse_frontmatter_mapping(mq)
        self.assertEqual(errs_mq, [])
        self.assertEqual(m_mq["description"], "hello world again")

        # Flow mapping + YAML 1.2 string-first (no Norway coercion)
        flow = '---\n{name: "flow-skill", description: "Use when flowing.", trigger: no}\n---\n'
        m_flow, _, errs_flow = audit_tools.parse_frontmatter_mapping(flow)
        self.assertEqual(errs_flow, [])
        self.assertEqual(m_flow["name"], "flow-skill")
        self.assertEqual(m_flow["trigger"], "no")

        # Empty frontmatter
        m_empty, fm_len, errs_empty = audit_tools.parse_frontmatter_mapping("---\n---\nBody")
        self.assertEqual(m_empty, {})
        self.assertGreater(fm_len, 0)
        self.assertEqual(errs_empty, [])

        # Errors: tab indent, duplicate key, trailing junk after closing quote
        bad_yaml = '---\nname: "a" junk\nname: b\n\tdescription: tabbed\n---\n'
        _, _, errs_bad = audit_tools.parse_frontmatter_mapping(bad_yaml)
        joined = "\n".join(errs_bad)
        self.assertIn("Trailing characters", joined)
        self.assertIn("Duplicate frontmatter key", joined)
        self.assertIn("Tab indentation", joined)

        # Regression: `...` or `---` inside values or indented in block scalars must NOT truncate frontmatter
        ellip = "---\nname: ellip\ndescription: Use when fixing stuff...\n---\nBody\n"
        m_el, _, e_el = audit_tools.parse_frontmatter_mapping(ellip)
        self.assertEqual(e_el, [])
        self.assertEqual(m_el["description"], "Use when fixing stuff...")

        blk_dash = "---\nname: blk\ndescription: |\n  line1\n  ---\n  line2\n---\nBody\n"
        m_bd, _, e_bd = audit_tools.parse_frontmatter_mapping(blk_dash)
        self.assertEqual(e_bd, [])
        self.assertEqual(m_bd["description"], "line1\n---\nline2")

        # Regression: nested flow collections, indentless sequences, inline comment after colon, unclosed frontmatter
        flow_nested = '---\n{name: foo, description: bar, tags: [a, b]} # trailing\n---\n'
        m_fn, _, e_fn = audit_tools.parse_frontmatter_mapping(flow_nested)
        self.assertEqual(e_fn, [])
        self.assertEqual(m_fn["tags"], "[a, b]")

        ind_seq = "---\nname: seq\ndescription: # comment only\ntags:\n- a\n- b\n---\n"
        m_is, _, e_is = audit_tools.parse_frontmatter_mapping(ind_seq)
        self.assertEqual(e_is, [])
        self.assertEqual(m_is["description"], "")
        self.assertIn("- a", m_is["tags"])

        _, _, e_unc = audit_tools.parse_frontmatter_mapping("---\nname: unclosed\n")
        self.assertTrue(any("Unclosed YAML frontmatter" in e for e in e_unc))

    def test_content_aware_token_estimator_and_simple_off_switch(self):
        self.assertEqual(audit_tools.estimate_tokens(""), 0)
        with self.assertRaises(ValueError):
            audit_tools.estimate_tokens("", "unknown_mode")
        # CRLF equals LF (no 2x CRLF penalty) and no float ceil drift on 100 dots
        self.assertEqual(audit_tools.estimate_tokens("a\r\nb\r\n"), audit_tools.estimate_tokens("a\nb\n"))
        self.assertEqual(audit_tools.estimate_tokens("." * 100, "content_aware"), 45)
        prose = "Use this skill when auditing plugins and validating schemas for correctness."
        self.assertGreater(audit_tools.estimate_tokens(prose, "content_aware"), 0)

        # Dense JSON punctuation and CJK should exceed flat chars/4
        dense_json = '{"a":{"b":[1,2,3],"c":{"d":"e","f":"g"}},"x":[{},{},{}]}'
        self.assertGreater(
            audit_tools.estimate_tokens(dense_json, "content_aware"),
            audit_tools.estimate_tokens(dense_json, "simple"),
        )
        cjk = "\u4f60\u597d\u4e16\u754c" * 10
        self.assertGreater(
            audit_tools.estimate_tokens(cjk, "content_aware"),
            audit_tools.estimate_tokens(cjk, "simple"),
        )
        with self.assertRaises(ValueError):
            audit_tools.estimate_tokens("abc", "unknown_mode")

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            _make_skill(home / ".agents" / "skills", "tok-skill", desc="Use when testing tokens.")
            out_inv = home / "inv.json"
            out_bud = home / "bud.json"
            rc, _, _ = _run_cli(
                ["inventory", "--home", str(home), "--out", str(out_inv), "--budget-out", str(out_bud), "--token-mode", "simple"]
            )
            self.assertEqual(rc, 0)
            bud = json.loads(out_bud.read_text(encoding="utf-8"))
            self.assertEqual(bud["token_mode"], "simple")
            self.assertEqual(bud["formula"], "est_tokens = ceil(chars / 4)")

    def test_yaml_seq_item_mapping_multiline_and_disabled_agents_plugin_and_missing_plugin_path(self):
        fm = '---\nname: test\nitems:\n  - body: "line1\n---\nline2"\ndescription: real\n---\nbody\n'
        m, _, errs = audit_tools.parse_frontmatter_mapping(fm)
        self.assertEqual(errs, [])
        self.assertEqual(m.get("description"), "real")

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            dp = home / ".agents" / "plugins" / "disabled-plug"
            dp.mkdir(parents=True)
            (dp / "plugin.json").write_text(json.dumps({"name": "disabled-plug", "disabled": True}), encoding="utf-8")
            (dp / "broken.json").write_text("{bad json", encoding="utf-8")
            inv_p = home / "inv.json"
            rc_i, _, _ = _run_cli(["inventory", "--home", str(home), "--out", str(inv_p)])
            self.assertEqual(rc_i, 0)
            rc_l, out_l, _ = _run_cli(["lint", "--inventory", str(inv_p)])
            self.assertEqual(rc_l, 0, out_l)

            bad_inv = home / "bad_inv.json"
            bad_inv.write_text(json.dumps({"target": "machine", "skills": [], "plugins": [{"name": "foo"}], "plugin_errors": [], "roots_scanned": []}), encoding="utf-8")
            rc_b, _, _ = _run_cli(["lint", "--inventory", str(bad_inv)])
            self.assertEqual(rc_b, 2)

    def test_wave1_regressions_flow_perf_apostrophe_and_colon_keys(self):
        import time

        # 1. Linear-time _is_flow_quote_start on LF-only multiline flow collections
        s_lf = "[\n" + ("  # " + "x" * 100 + "\n") * 2000 + '  "a"\n]'
        t0 = time.perf_counter()
        self.assertEqual(yaml_frontmatter._validate_flow_sequence(s_lf), [])
        self.assertLess(time.perf_counter() - t0, 0.25)

        # 2. Apostrophe in plain scalar before inline # comment inside flow sequence
        m_ap, _, e_ap = audit_tools.parse_frontmatter_mapping(
            '---\ntags: [\n  it\'s, # comment\n  "a]b"\n]\n---\nbody\n'
        )
        self.assertEqual(e_ap, [])
        self.assertIn("a]b", m_ap["tags"])

        # 3. Valid YAML 1.2 unquoted block mapping keys containing ':' not followed by whitespace
        m_col, _, e_col = audit_tools.parse_frontmatter_mapping(
            "---\nfoo:bar: baz\nhttp://example.com: val\n---\n"
        )
        self.assertEqual(e_col, [])
        self.assertEqual(m_col["foo:bar"], "baz")
        self.assertEqual(m_col["http://example.com"], "val")

    def test_wave2_key_line_redos_and_closing_quote_comment(self):
        import time

        # 1. Quadratic ReDoS fixed in _YAML_KEY_LINE_RE
        t0 = time.perf_counter()
        self.assertIsNone(yaml_frontmatter.YAML_KEY_LINE_RE.match("a" + " " * 30000 + "b"))
        self.assertLess(time.perf_counter() - t0, 0.25)

        # 2. Closing quote followed by inline # comment ending in ':' / ',' inside flow sequence
        _, _, e_qc = audit_tools.parse_frontmatter_mapping(
            '---\ntags: [\n  "hello\n  " # note:\n  "a, b]\n---\nbody\n'
        )
        self.assertTrue(any("trailing" in e.lower() or "unclosed" in e.lower() for e in e_qc), e_qc)

    def test_wave3_pending_empty_val_inline_hash_and_colon_quotes(self):
        # 1. Blank line & col-0 comment between empty key and multiline quoted/flow value
        m1, _, e1 = audit_tools.parse_frontmatter_mapping('---\ndescription:\n\n  "foo\n---\nbar"\n---\nbody\n')
        self.assertEqual(e1, [])
        self.assertEqual(m1["description"], "foo --- bar")
        m2, _, e2 = audit_tools.parse_frontmatter_mapping('---\ndescription:\n# note\n  "foo\n---\nbar"\n---\nbody\n')
        self.assertEqual(e2, [])
        self.assertEqual(m2["description"], "foo --- bar")
        m3, _, e3 = audit_tools.parse_frontmatter_mapping('---\ntags:\n\n  [\n  "a",\n---\n  "b"]\n---\nbody\n')
        self.assertEqual(e3, [])
        self.assertIn("b", m3["tags"])
        # Bare sequence dash followed by multiline quoted scalar
        m4, _, e4 = audit_tools.parse_frontmatter_mapping(
            '---\nname: demo\nitems:\n  -\n    "line1\ndescription: fake\n    line2"\ndescription: real\n---\n# Body\n'
        )
        self.assertEqual(e4, [])
        self.assertEqual(m4["description"], "real")

        # 2. Inline # comment with ': ' not matched as unquoted key
        self.assertIsNone(yaml_frontmatter.YAML_KEY_LINE_RE.match("foo # comment: bar"))

        # 3. Plain scalar containing ':' followed immediately by quote inside flow collection
        for raw in (
            "---\ntags: [foo:'s, ok]\n---\n",
            '---\ntags: [foo:"bar, ok]\n---\n',
            "---\n{a: foo:'s}\n---\n",
        ):
            _, _, errs = audit_tools.parse_frontmatter_mapping(raw)
            self.assertEqual(errs, [], raw)

        # 4. Trailing non-comment text on line after `# comment` in flow sequence
        self.assertTrue(yaml_frontmatter._validate_flow_sequence("[a, b] # comment\njunk"))

        # 5. Quoted key followed by newline and `:value` (no space)
        m5, _, e5 = audit_tools.parse_frontmatter_mapping('---\n{"a"\n:1}\n---\n')
        self.assertEqual(e5, [])
        self.assertEqual(m5["a"], "1")

    def test_wave4_seq_comments_dash_hash_and_json_style_quotes(self):
        # 1. Sequence items with empty-value keys, trailing whitespace, or inline `# comment`
        for raw in (
            '---\nitems:\n- key:\n    "line1\n---\nline2"\ndescription: real\n---\nbody\n',
            '---\nitems:\n- key: # c\n    "line1\n---\nline2"\ndescription: real\n---\nbody\n',
            '---\nitems:\n- \n  "line1\n---\nline2"\ndescription: real\n---\nbody\n',
            '---\nitems:\n-\t\n  "line1\n---\nline2"\ndescription: real\n---\nbody\n',
            '---\nitems:\n- # note\n  "line1\n---\nline2"\ndescription: real\n---\nbody\n',
            '---\nitems:\n  - \n    "line1\n---\nline2"\ndescription: real\n---\nbody\n',
            '---\nitems:\n  - # note\n    "line1\n---\nline2"\ndescription: real\n---\nbody\n',
        ):
            m, _, errs = audit_tools.parse_frontmatter_mapping(raw)
            self.assertEqual(errs, [], raw)
            self.assertEqual(m.get("description"), "real", raw)

        # 2. `-#note` is a plain scalar (not a sequence entry with comment); splitter & parser agree
        m_dh, fm_len_dh, e_dh = audit_tools.parse_frontmatter_mapping(
            '---\nitems:\n  -#note\n    "line1\n---\nline2"\ndescription: real\n---\nbody\n'
        )
        self.assertEqual(e_dh, [])
        self.assertEqual(fm_len_dh, 35)
        self.assertEqual(m_dh, {"items": '-#note "line1'})

        # 3. JSON-style `"key":"value"` (no space after ':') inside flow mappings/sequences
        m_j1, _, e_j1 = audit_tools.parse_frontmatter_mapping('---\ntags: [{"a":"b]c"}]\n---\nbody\n')
        self.assertEqual(e_j1, [])
        m_j2, _, e_j2 = audit_tools.parse_frontmatter_mapping('---\n{"a":"b,c", "d": "e"}\n---\nbody\n')
        self.assertEqual(e_j2, [])
        self.assertEqual(m_j2["a"], "b,c")
        m_j3, _, e_j3 = audit_tools.parse_frontmatter_mapping('---\n{"a":"b}c"}\n---\nbody\n')
        self.assertEqual(e_j3, [])
        self.assertEqual(m_j3["a"], "b}c")
        m_j4, _, e_j4 = audit_tools.parse_frontmatter_mapping('---\n{"a"\n:"b]c"}\n---\nbody\n')
        self.assertEqual(e_j4, [])
        self.assertEqual(m_j4["a"], "b]c")

    def test_harden_r1_flow_hash_and_nested_sequence_peeling(self):
        # JSON-style quoted value containing ` #` must not truncate
        m1, _, e1 = audit_tools.parse_frontmatter_mapping('---\ntags: [{"a":"b # not comment"}]\n---\nbody\n')
        self.assertEqual(e1, [])
        self.assertEqual(m1["tags"], '[{"a":"b # not comment"}]')
        m2, _, e2 = audit_tools.parse_frontmatter_mapping('---\nmeta: {"k":"v # keep"}\n---\nbody\n')
        self.assertEqual(e2, [])
        self.assertEqual(m2["meta"], '{"k":"v # keep"}')
        m3, _, e3 = audit_tools.parse_frontmatter_mapping("---\ntags: [{'a':'b # keep'}]\n---\nbody\n")
        self.assertEqual(e3, [])
        self.assertEqual(m3["tags"], "[{'a':'b # keep'}]")

        # Nested block sequence indicators (`- - ...`) preserve multiline quote/flow state
        m4, _, e4 = audit_tools.parse_frontmatter_mapping(
            '---\nname: x\nitems:\n  - - "line1\n---\nline2"\ndescription: real\n---\nbody\n'
        )
        self.assertEqual(e4, [])
        self.assertEqual(m4["description"], "real")
        m5, _, e5 = audit_tools.parse_frontmatter_mapping(
            '---\nname: x\nitems:\n- - "line1\n---\nline2"\ndescription: real\n---\nbody\n'
        )
        self.assertEqual(e5, [])
        self.assertEqual(m5["description"], "real")
        m6, _, e6 = audit_tools.parse_frontmatter_mapping(
            '---\nname: x\nitems:\n  - - {\n    a: 1,\n---\n    b: 2\n  }\ndescription: real\n---\nbody\n'
        )
        self.assertEqual(e6, [])
        self.assertEqual(m6["description"], "real")
        m7, _, e7 = audit_tools.parse_frontmatter_mapping(
            '---\nitems:\n  - - "a\nnot_a_key\n  b"\ndescription: real\n---\nbody\n'
        )
        self.assertEqual(e7, [])
        self.assertEqual(m7["description"], "real")

    def test_harden_r2_seq_block_indent_and_double_colon(self):
        # 1. Sequence-nested block scalar indent uses content column, not `-` column
        fm_s1, end1, _ = audit_tools.split_frontmatter_block(
            '---\nitems:\n  - a: |\n      hello\n    b: "still\n---\nnot closed"\n---\n'
        )
        self.assertIn('not closed"', fm_s1 or "")
        self.assertGreater(end1, 50)
        m_s2, _, e_s2 = audit_tools.parse_frontmatter_mapping(
            '---\nitems:\n  - - a: |\n        hello\n    - b: "still\n---\nnot closed"\n---\n'
        )
        self.assertEqual(e_s2, [])
        self.assertIn("not closed", m_s2.get("items", ""))
        fm_s3, end3, _ = audit_tools.split_frontmatter_block(
            '---\n- - a: |\n      hello\n  - b: "still\n---\nnot closed"\n---\n'
        )
        self.assertIn('not closed"', fm_s3 or "")
        self.assertGreater(end3, 43)

        # 2. Consecutive colons after quoted key must stop `colon_after_closed_q` (comment still strips to EOL)
        from lib.yaml_frontmatter.scalars import _advance_yaml_flow_and_quote_state

        self.assertEqual(
            _advance_yaml_flow_and_quote_state('{"a"::"b # comment"}', None, 0, 0, True),
            (None, 1, False),
        )
        self.assertEqual(
            _advance_yaml_flow_and_quote_state('{"a":"b # comment"}', None, 0, 0, True),
            (None, 0, False),
        )
        _, _, e_cc1 = audit_tools.parse_frontmatter_mapping('---\nx: {"a"::"b # comment"}\n---\n')
        self.assertTrue(any("Unclosed YAML frontmatter" in e for e in e_cc1), e_cc1)
        _, _, e_cc2 = audit_tools.parse_frontmatter_mapping('---\nx: {"a": :"b # not comment"}\n---\n')
        self.assertTrue(any("Unclosed YAML frontmatter" in e for e in e_cc2), e_cc2)
        m_cc3, _, e_cc3 = audit_tools.parse_frontmatter_mapping('---\nx: {"a":"b # keep"}\n---\n')
        self.assertEqual(e_cc3, [])
        self.assertEqual(m_cc3["x"], '{"a":"b # keep"}')

    def test_harden_r3_bare_block_headers_and_multiline_colon(self):
        # 1. Bare `- |`, `- - |`, and next-line `  |` preserve content aligned with header
        for raw in (
            '---\nitems:\n  - |\n    note: "unclosed quote\n---\nbody\n',
            '---\nitems:\n  - |\n    - "unclosed quote\n---\nbody\n',
            '---\nitems:\n- |\n  note: "unclosed quote\n---\nbody\n',
            '---\ndesc:\n  |\n  note: "unclosed quote\n---\nbody\n',
            '---\nitems:\n  - - |\n      - "unclosed quote\n---\nbody\n',
        ):
            _, _, unclosed = audit_tools.split_frontmatter_block(raw)
            self.assertFalse(unclosed, raw)

        # 2. JSON-style quoted key ending a line followed by `:"value}\n---\n"}` on next line
        t2 = '---\n{"a"\n:"b}\n---\n"}\n---\nbody\n'
        fm2, end2, unclosed2 = audit_tools.split_frontmatter_block(t2)
        self.assertFalse(unclosed2)
        self.assertGreater(end2, 18)
        self.assertIn("---", fm2 or "")

        # 3. strip_jsonc must NOT strip leading/lone commas in `[,]`
        from lib import constants

        self.assertEqual(constants.strip_jsonc("[,]"), "[,]")

    def test_harden_r4_multiline_flow_ex_comment_and_nested_bare_dash(self):
        # 1. Multiline JSON-style `"key"\n:"val } more"` in parse_frontmatter_mapping
        for raw, exp_key in (
            ('---\ndata: {"a"\n:"b } c"\n}\n---\nbody\n', "data"),
            ('---\ndata: {"a"\n  :"b } c"\n}\n---\nbody\n', "data"),
        ):
            m, _, errs = audit_tools.parse_frontmatter_mapping(raw)
            self.assertEqual(errs, [], raw)
            self.assertIn("b } c", m.get(exp_key, ""), raw)

        m_nest, _, e_nest = audit_tools.parse_frontmatter_mapping(
            '---\nmeta:\n  data: {"a"\n  :"b } c"\nother_inside_flow: 1\n}\n---\nbody\n'
        )
        self.assertEqual(e_nest, [], m_nest)
        self.assertNotIn("other_inside_flow", m_nest)

        # 2. Comment between closed quoted key and next-line `:"val # ..."`
        m_cmt, _, e_cmt = audit_tools.parse_frontmatter_mapping('---\ndata: {"a" # comment\n:"b # c"}\n---\nbody\n')
        self.assertEqual(e_cmt, [])
        self.assertIn("b # c", m_cmt.get("data", ""))

        # 3. Nested bare dash `- -` tracks innermost `-` column
        for raw_bd in (
            '---\nitems:\n  - -\n    |\n    - "unclosed\n---\nbody\n',
            '---\nitems:\n- -\n  |\n  - "unclosed\n---\nbody\n',
        ):
            _, _, unclosed = audit_tools.split_frontmatter_block(raw_bd)
            self.assertTrue(unclosed, raw_bd)

    def test_harden_r5_next_line_flow_with_quoted_colon_bracket(self):
        _, _, e1 = audit_tools.parse_frontmatter_mapping('---\ntags:\n  ["[foo]: bar", , "baz"]\n---\nbody\n')
        self.assertTrue(e1)
        _, _, e2 = audit_tools.parse_frontmatter_mapping('---\ntags:\n  ["[foo]: bar"] junk\n---\nbody\n')
        self.assertTrue(e2)

    def test_harden_r6_quoted_scalar_tail_validation(self):
        from lib.yaml_frontmatter import scalars

        self.assertEqual(scalars._parse_yaml_double_quoted('"a"\n'), ("a", None))
        self.assertEqual(scalars._parse_yaml_single_quoted("'a'\n"), ("a", None))
        self.assertEqual(scalars._parse_yaml_double_quoted('"a" # ok\n  # ok2\n'), ("a", None))
        self.assertIsNotNone(scalars._parse_yaml_double_quoted('"a" # comment\njunk')[1])
        self.assertIsNotNone(scalars._parse_yaml_single_quoted("'a' # comment\njunk")[1])
        # R2: `#` immediately after closing quote without whitespace is invalid YAML 1.2
        for raw in (
            '---\nname: "foo"#notcomment\n---\n',
            "---\nname: 'foo'#notcomment\n---\n",
            '---\ntags: ["a"#notcomment]\n---\n',
            '---\nmeta: {"a": "b"#notcomment}\n---\n',
        ):
            _, _, errs = audit_tools.parse_frontmatter_mapping(raw)
            self.assertTrue(errs, raw)

    def test_harden_flow_mapping_depth_cap(self):
        from lib.yaml_frontmatter import flow

        for sample in ("[[[[[[[[{a: 1}]]]]]]]]", "[[[[[[[[{}]]]]]]]]"):
            errs = flow._validate_flow_sequence(sample)
            self.assertTrue(any("depth" in e.lower() for e in errs), (sample, errs))


if __name__ == "__main__":
    unittest.main()
