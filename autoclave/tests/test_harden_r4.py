"""Regression tests for post-R35 Harden Round 4 fixes across autoclave."""

from __future__ import annotations

import ast
import sys
import time
import unittest

sys.dont_write_bytecode = True

from _helpers import (  # noqa: E402
    constants,
    lint_python_ast,
)


class TestHardenR4Fixes(unittest.TestCase):
    # --- Domain 1: Lib Core ---
    def test_split_raw_scheme_no_redos_on_pct25aa(self) -> None:
        t0 = time.perf_counter()
        self.assertIsNone(constants._split_raw_scheme("%25aa" * 2000 + "!"))
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self.assertLess(elapsed_ms, 100.0, msg=f"_split_raw_scheme took {elapsed_ms:.2f}ms")

    # --- Domain 7: Python AST ---
    def test_py_ast_globals_update_shared_dict_across_branches(self) -> None:
        cases = [
            "import yaml\nbase = {'y': yaml, 'L': yaml.SafeLoader}\nglobals().update((base | {'a': 1}) if cond else (base | {'b': 2}))\ny.load('k: v', Loader=L)\n",
            "import yaml\nbase = {'y': yaml, 'L': yaml.SafeLoader}\nglobals().update({'a': 1, **base} if cond else {'b': 2, **base})\ny.load('k: v', Loader=L)\n",
            "import yaml\nbase = {'y': yaml, 'L': yaml.SafeLoader}\nglobals().update((base | {'a': 1}) or (base | {'b': 2}))\ny.load('k: v', Loader=L)\n",
            "import yaml\nbase = {'y': yaml, 'L': yaml.SafeLoader}\nglobals().update([base | {'a': 1}, base | {'b': 2}][0])\ny.load('k: v', Loader=L)\n",
        ]
        for code in cases:
            hits = lint_python_ast._find_python_ast_sinks(ast.parse(code))
            self.assertEqual(hits, [], msg=f"False positive for {code!r}: {hits!r}")


if __name__ == "__main__":
    unittest.main()
