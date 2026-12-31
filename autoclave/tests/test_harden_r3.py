"""Regression tests for post-R35 Harden Round 3 fixes across autoclave."""

from __future__ import annotations

import ast
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

from _helpers import (  # noqa: E402
    adherence,
    constants,
    lint_python_ast,
    verify,
)


class TestHardenR3Fixes(unittest.TestCase):
    # --- Domain 1 / 4: _split_raw_scheme multi-encoded scheme letters ---
    def test_split_raw_scheme_multi_encoded_letters(self) -> None:
        self.assertEqual(
            constants._split_raw_scheme("%2566ile:///C:/audit/foo%252523bar/SKILL.md"),
            ("file", "///C:/audit/foo%252523bar/SKILL.md"),
        )
        self.assertEqual(
            constants._split_raw_scheme("f%2569le:///C:/skills/my-skill/dir%23/../../.agents/SKILL.md"),
            ("file", "///C:/skills/my-skill/dir%23/../../.agents/SKILL.md"),
        )
        self.assertEqual(
            adherence._unwrap_uri_or_ext_path("%2566ile:///C:/audit/foo%252523bar/SKILL.md"),
            "C:/audit/foo#bar/SKILL.md",
        )
        parsed = verify._parse_finding_target("%2566ile:///C:/audit/foo%252523bar/SKILL.md")
        self.assertEqual(parsed.kind, "file")
        self.assertEqual(parsed.head, "C:/audit/foo#bar/SKILL.md")
        parsed_path = verify._parse_finding_target("p%2561th:C:/skills/my-skill/foo%23bar.py")
        self.assertEqual(parsed_path.kind, "path")
        self.assertEqual(parsed_path.head, "C:/skills/my-skill/foo#bar.py")
        self.assertTrue(
            adherence._is_red_forbidden_path(
                "f%2569le:///C:/skills/my-skill/dir%23/../../.agents/SKILL.md",
                Path("C:/audit"),
            )
        )

    # --- Domain 7: Python AST ---
    def test_py_ast_globals_update_merges_mutually_exclusive_branches(self) -> None:
        cases = [
            'from yaml import SafeLoader\nSL = SafeLoader\nglobals().update({"SafeLoader": None} if cond else {"SafeLoader": SL})\nimport yaml\nyaml.load("a", Loader=SafeLoader)\n',
            'from yaml import SafeLoader\nSL = SafeLoader\nglobals().update({"SafeLoader": None} or {"SafeLoader": SL})\nimport yaml\nyaml.load("a", Loader=SafeLoader)\n',
            'from yaml import SafeLoader\nSL = SafeLoader\nglobals().update([{"SafeLoader": None}, {"SafeLoader": SL}][i])\nimport yaml\nyaml.load("a", Loader=SafeLoader)\n',
            'import os\nglobals().update({"f": os.system} if cond else {"f": print})\nf("id")\n',
            'import os\nglobals().update({"f": os.system} or {"f": print})\nf("id")\n',
            'import os\nglobals().update([{"f": os.system}, {"f": print}][i])\nf("id")\n',
            'globals().update({"eval": eval} if cond else {"eval": print})\neval("id")\n',
        ]
        for code in cases:
            hits = lint_python_ast._find_python_ast_sinks(ast.parse(code))
            self.assertTrue(bool(hits), msg=f"Missed sink for {code!r}")

    def test_py_ast_globals_setdefault_updates_eval_exec_shadowed(self) -> None:
        hits = lint_python_ast._find_python_ast_sinks(
            ast.parse('import os\nglobals().setdefault("eval", os.system)\neval("id")\n')
        )
        self.assertTrue(hits and all("bare eval" not in h for h in hits), msg=f"Got: {hits!r}")


if __name__ == "__main__":
    unittest.main()
