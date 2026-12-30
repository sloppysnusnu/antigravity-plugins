#!/usr/bin/env python3
"""Python AST static sink analyzer for skill-plugin-audit."""

from __future__ import annotations

import ast
import sys
from dataclasses import dataclass, field
from typing import Any, Iterator

sys.dont_write_bytecode = True


_DANGER_MODS = frozenset(
    {
        "os",
        "subprocess",
        "builtins",
        "yaml",
        "pickle",
        "cpickle",
        "_pickle",
        "marshal",
        "shelve",
        "importlib",
        "asyncio",
        "ssl",
    }
)
_OS_EXEC_SPAWN_FUNCS = (
    "execl",
    "execle",
    "execlp",
    "execlpe",
    "execv",
    "execve",
    "execvp",
    "execvpe",
    "spawnl",
    "spawnle",
    "spawnlp",
    "spawnlpe",
    "spawnv",
    "spawnve",
    "spawnvp",
    "spawnvpe",
)
_PY_UNSAFE_DESER_MODS = frozenset({"pickle", "cpickle", "_pickle", "marshal"})
_PY_SAFE_YAML_LOADERS = frozenset({"SafeLoader", "CSafeLoader", "BaseLoader"})
_PY_HTTP_CALL_HINTS = frozenset(
    {"requests", "httpx", "urllib", "session", "client", "get", "post", "put", "delete", "patch", "head", "request"}
)
_BUILTIN_SINK_NAMES = frozenset({"eval", "exec", "getattr", "__import__"})
_KNOWN_MOD_NAMES = frozenset(
    {"os", "subprocess", "builtins", "__builtins__", "yaml", "pickle", "cpickle", "_pickle", "marshal", "shelve", "importlib"}
)
_DANGER_ATTRS = frozenset(
    {
        "system",
        "popen",
        "eval",
        "exec",
        "run",
        "Popen",
        "call",
        "check_call",
        "check_output",
        "getoutput",
        "getstatusoutput",
        "load",
        "loads",
        "load_all",
        "unsafe_load",
        "unsafe_load_all",
        "open",
        "Unpickler",
        "__import__",
        "import_module",
        "getattr",
        "create_subprocess_shell",
        "_create_unverified_context",
    } | frozenset(_OS_EXEC_SPAWN_FUNCS)
)
_STAR_EXPORTS: dict[str, tuple[str, ...]] = {
    "os": ("system", "popen") + _OS_EXEC_SPAWN_FUNCS,
    "subprocess": ("run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput"),
    "asyncio": ("create_subprocess_shell",),
    "ssl": ("_create_unverified_context", "CERT_NONE"),
    "yaml": ("load", "load_all", "unsafe_load", "unsafe_load_all"),
    "pickle": ("load", "loads", "Unpickler"),
    "_pickle": ("load", "loads", "Unpickler"),
    "cPickle": ("load", "loads", "Unpickler"),
    "marshal": ("load", "loads"),
    "shelve": ("open",),
    "builtins": ("eval", "exec", "getattr"),
    "importlib": ("import_module", "__import__"),
}
_SUBPROCESS_SHELL_POSITIONAL_FUNCS = frozenset({"Popen", "call", "check_call", "check_output", "run"})
_TRY_STAR_CLS = getattr(ast, "TryStar", None)
_MATCH_CLS = getattr(ast, "Match", None)

_Binding = tuple[list[Any] | None, list[ast.AST] | None, tuple[str, str] | None, str | None]


# ---------------------------------------------------------------------------
# Scope state
# ---------------------------------------------------------------------------


@dataclass
class _ScopeState:
    mods: dict[str, str] = field(default_factory=dict)
    syms: dict[str, tuple[str, str]] = field(default_factory=dict)
    consts: dict[str, list[Any]] = field(default_factory=dict)
    dicts: dict[str, list[ast.AST]] = field(default_factory=dict)
    shadowed: set[str] = field(default_factory=set)

    def copy(self) -> "_ScopeState":
        return _ScopeState(
            mods=dict(self.mods),
            syms=dict(self.syms),
            consts={k: list(v) for k, v in self.consts.items()},
            dicts={k: list(v) for k, v in self.dicts.items()},
            shadowed=set(self.shadowed),
        )

    def restore(self, snap: "_ScopeState") -> None:
        self.mods.clear()
        self.mods.update(snap.mods)
        self.syms.clear()
        self.syms.update(snap.syms)
        self.consts.clear()
        self.consts.update({k: list(v) for k, v in snap.consts.items()})
        self.dicts.clear()
        self.dicts.update({k: list(v) for k, v in snap.dicts.items()})
        self.shadowed.clear()
        self.shadowed.update(snap.shadowed)

    def merge_deferred_from(self, final_state: "_ScopeState") -> "_ScopeState":
        merged = self.copy()
        # Intentionally preserves `self.shadowed` so later reassignments (e.g. `eval = print`)
        # do not silence earlier bare `eval()`/`exec()` calls in nested functions, while
        # preventing deferred enclosing bindings from leaking past shadowed names/params.
        for k, m in final_state.mods.items():
            if k in merged.shadowed:
                continue
            if k not in merged.mods or m.lower() in _DANGER_MODS:
                merged.mods[k] = m
        for k, sym in final_state.syms.items():
            if k in merged.shadowed:
                continue
            if k not in merged.syms or sym[0].lower() in _DANGER_MODS:
                merged.syms[k] = sym
        for k, vals in final_state.consts.items():
            if k in merged.shadowed:
                continue
            merged.consts.setdefault(k, []).extend(vals)
        for k, nodes in final_state.dicts.items():
            if k in merged.shadowed:
                continue
            merged.dicts.setdefault(k, []).extend(nodes)
        return merged


def _merge_branch_states(
    target: _ScopeState,
    pre_shadowed: set[str],
    branch_states: list[_ScopeState],
) -> None:
    out_c: dict[str, list[Any]] = {}
    out_c_seen: dict[str, set[tuple[type, Any]]] = {}
    out_d: dict[str, list[ast.AST]] = {}
    out_d_seen: dict[str, set[int]] = {}
    out_s: dict[str, tuple[str, str]] = {}
    out_m: dict[str, str] = {}
    for b_state in branch_states:
        for k, vals in b_state.consts.items():
            seen = out_c_seen.setdefault(k, set())
            lst = out_c.setdefault(k, [])
            for v in vals:
                sig = (type(v), v)
                if sig not in seen:
                    seen.add(sig)
                    lst.append(v)
        for k, nodes in b_state.dicts.items():
            seen_d = out_d_seen.setdefault(k, set())
            lst_d = out_d.setdefault(k, [])
            for dn in nodes:
                if id(dn) not in seen_d:
                    seen_d.add(id(dn))
                    lst_d.append(dn)
        for k, sym in b_state.syms.items():
            is_safe_y = sym[0] == "yaml" and sym[1] in _PY_SAFE_YAML_LOADERS
            if k not in out_s:
                out_s[k] = sym
            elif out_s[k][0] == "yaml" and out_s[k][1] in _PY_SAFE_YAML_LOADERS and not is_safe_y:
                out_s[k] = sym
            elif sym[0].lower() in _DANGER_MODS and not is_safe_y:
                out_s[k] = sym
        for k, mod in b_state.mods.items():
            if k not in out_m or mod.lower() in _DANGER_MODS:
                out_m[k] = mod
    target.consts.clear()
    target.consts.update(out_c)
    target.dicts.clear()
    target.dicts.update(out_d)
    target.syms.clear()
    target.syms.update(out_s)
    target.mods.clear()
    target.mods.update(out_m)
    target.shadowed.clear()
    target.shadowed.update(pre_shadowed)


def _iter_scope_stmts(stmts: list[ast.AST]) -> Iterator[ast.AST]:
    """Yield statements in a scope without descending into nested defs/classes."""
    for st in stmts:
        yield st
        if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        for field_name in ("body", "orelse", "finalbody"):
            sub = getattr(st, field_name, None)
            if isinstance(sub, list):
                yield from _iter_scope_stmts(sub)
        handlers = getattr(st, "handlers", None)
        if isinstance(handlers, list):
            for h in handlers:
                yield from _iter_scope_stmts(h.body)
        cases = getattr(st, "cases", None)
        if isinstance(cases, list):
            for c in cases:
                yield from _iter_scope_stmts(c.body)


def _collect_scope_imports(body_nodes: list[ast.AST], state: _ScopeState) -> None:
    for st in _iter_scope_stmts(body_nodes):
        if isinstance(st, ast.Import):
            for alias in st.names:
                local = alias.asname or alias.name.split(".", 1)[0]
                mod_root = alias.name.split(".", 1)[0]
                if (
                    local not in state.mods
                    or state.mods[local].lower() not in _DANGER_MODS
                    or mod_root.lower() in _DANGER_MODS
                ):
                    state.mods[local] = mod_root
        elif isinstance(st, ast.ImportFrom) and st.level == 0 and st.module:
            root_mod = st.module.split(".", 1)[0]
            for alias in st.names:
                if alias.name == "*":
                    for exp in _STAR_EXPORTS.get(root_mod, ()):
                        if (
                            exp not in state.syms
                            or state.syms[exp][0].lower() not in _DANGER_MODS
                            or root_mod.lower() in _DANGER_MODS
                        ):
                            state.syms[exp] = (root_mod, exp)
                else:
                    local = alias.asname or alias.name
                    if (
                        local not in state.syms
                        or state.syms[local][0].lower() not in _DANGER_MODS
                        or root_mod.lower() in _DANGER_MODS
                    ):
                        state.syms[local] = (root_mod, alias.name)


# ---------------------------------------------------------------------------
# Expression evaluation & target resolution helpers
# ---------------------------------------------------------------------------


def _eval_bool_const(state: _ScopeState, val_node: ast.AST, _depth: int = 0) -> set[bool]:
    if _depth > 8:
        return set()
    if isinstance(val_node, ast.Constant):
        return {bool(val_node.value)}
    if isinstance(val_node, ast.Name) and val_node.id in state.consts:
        return {bool(v) for v in state.consts[val_node.id]}
    if isinstance(val_node, ast.NamedExpr):
        return _eval_bool_const(state, val_node.value, _depth + 1)
    if isinstance(val_node, ast.UnaryOp) and isinstance(val_node.op, ast.Not):
        return {not b for b in _eval_bool_const(state, val_node.operand, _depth + 1)}
    if isinstance(val_node, ast.BoolOp):
        sets = [_eval_bool_const(state, v, _depth + 1) for v in val_node.values]
        if not sets or any(not s for s in sets):
            if isinstance(val_node.op, ast.Or) and any(True in s for s in sets):
                return {True}
            if isinstance(val_node.op, ast.And) and any(False in s for s in sets):
                return {False}
            return set()
        if isinstance(val_node.op, ast.Or):
            out_b: set[bool] = set()
            if any(True in s for s in sets):
                out_b.add(True)
            if all(False in s for s in sets):
                out_b.add(False)
            return out_b
        if isinstance(val_node.op, ast.And):
            out_b = set()
            if all(True in s for s in sets):
                out_b.add(True)
            if any(False in s for s in sets):
                out_b.add(False)
            return out_b
    if (
        isinstance(val_node, ast.Call)
        and isinstance(val_node.func, ast.Name)
        and val_node.func.id == "bool"
        and len(val_node.args) == 1
    ):
        return _eval_bool_const(state, val_node.args[0], _depth + 1)
    return set()


def _is_truthy_const(state: _ScopeState, val_node: ast.AST) -> bool:
    return True in _eval_bool_const(state, val_node)


def _is_falsy_verify(state: _ScopeState, val_node: ast.AST) -> bool:
    if isinstance(val_node, ast.Constant):
        return isinstance(val_node.value, (bool, int, float)) and not val_node.value
    if isinstance(val_node, ast.Name) and val_node.id in state.consts:
        return any(isinstance(v, (bool, int, float)) and not v for v in state.consts[val_node.id])
    if isinstance(val_node, ast.NamedExpr):
        return _is_falsy_verify(state, val_node.value)
    if isinstance(val_node, ast.UnaryOp) and isinstance(val_node.op, ast.Not):
        return _is_truthy_const(state, val_node.operand)
    if isinstance(val_node, ast.BoolOp):
        if isinstance(val_node.op, ast.And):
            return any(_is_falsy_verify(state, v) for v in val_node.values)
        if isinstance(val_node.op, ast.Or):
            return all(_is_falsy_verify(state, v) for v in val_node.values)
    if (
        isinstance(val_node, ast.Call)
        and isinstance(val_node.func, ast.Name)
        and val_node.func.id == "bool"
        and len(val_node.args) == 1
    ):
        return _is_falsy_verify(state, val_node.args[0])
    return False


def _is_ssl_cert_none(state: _ScopeState, val_node: ast.AST) -> bool:
    if isinstance(val_node, ast.Attribute):
        return (
            isinstance(val_node.value, ast.Name)
            and state.mods.get(val_node.value.id, val_node.value.id) == "ssl"
            and val_node.attr == "CERT_NONE"
        )
    if isinstance(val_node, ast.Name):
        return state.syms.get(val_node.id) == ("ssl", "CERT_NONE")
    return False


def _loader_is_safe(state: _ScopeState, lv: ast.AST) -> bool:
    if isinstance(lv, ast.Attribute):
        return (
            isinstance(lv.value, ast.Name)
            and state.mods.get(lv.value.id, lv.value.id) == "yaml"
            and lv.attr in _PY_SAFE_YAML_LOADERS
        )
    if isinstance(lv, ast.Name):
        sym = state.syms.get(lv.id)
        return sym is not None and sym[0] == "yaml" and sym[1] in _PY_SAFE_YAML_LOADERS
    return False


def _eval_str_exprs(state: _ScopeState, expr: ast.AST, _depth: int = 0) -> list[str]:
    if _depth > 8:
        return []
    if isinstance(expr, ast.NamedExpr):
        return _eval_str_exprs(state, expr.value, _depth + 1)
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return [expr.value]
    if isinstance(expr, ast.Name) and expr.id in state.consts:
        out_s: list[str] = []
        for v in state.consts[expr.id]:
            if isinstance(v, str) and v and v not in out_s:
                out_s.append(v)
        return out_s[:16]
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
        ls = _eval_str_exprs(state, expr.left, _depth + 1)
        rs = _eval_str_exprs(state, expr.right, _depth + 1)
        if ls and rs:
            out_c: list[str] = []
            for l_s in ls:
                for r_s in rs:
                    comb = l_s + r_s
                    if comb not in out_c:
                        out_c.append(comb)
                        if len(out_c) >= 16:
                            return out_c
            return out_c
    if isinstance(expr, ast.JoinedStr):
        acc = [""]
        for v in expr.values:
            if isinstance(v, ast.Constant) and isinstance(v.value, str):
                acc = [p + v.value for p in acc]
            elif isinstance(v, ast.FormattedValue) and v.conversion in (-1, ord("s")) and (
                v.format_spec is None
                or (
                    isinstance(v.format_spec, ast.JoinedStr)
                    and len(v.format_spec.values) == 1
                    and isinstance(v.format_spec.values[0], ast.Constant)
                    and v.format_spec.values[0].value == "s"
                )
            ):
                subs = _eval_str_exprs(state, v.value, _depth + 1)
                if not subs:
                    return []
                acc = [p + sub for p in acc for sub in subs][:16]
            else:
                return []
        return acc
    return []


def _pick_attr_name(state: _ScopeState, expr: ast.AST) -> str | None:
    cands = _eval_str_exprs(state, expr)
    for c in cands:
        if c in _DANGER_ATTRS:
            return c
    return cands[0] if cands else None


def _pick_danger_mod_root(cands: list[str]) -> str:
    for s in cands:
        root = s.split(".", 1)[0]
        if root.lower() in _DANGER_MODS:
            return root
    return cands[0].split(".", 1)[0] if cands else ""


def _is_globals_call(node: ast.AST, state: _ScopeState | None = None) -> bool:
    if not (isinstance(node, ast.Call) and not node.args):
        return False
    if isinstance(node.func, ast.Name):
        if node.func.id == "globals":
            return True
        if state is not None and state.syms.get(node.func.id) == ("builtins", "globals"):
            return True
    if (
        isinstance(node.func, ast.Attribute)
        and node.func.attr == "globals"
        and isinstance(node.func.value, ast.Name)
    ):
        mod = state.mods.get(node.func.value.id, node.func.value.id) if state is not None else node.func.value.id
        return mod in ("builtins", "__builtins__")
    return False


def _is_vars_call(node: ast.AST, state: _ScopeState | None = None) -> bool:
    if not isinstance(node, ast.Call):
        return False
    if (
        isinstance(node.func, ast.Name)
        and (
            node.func.id in ("vars", "locals")
            or (state is not None and state.syms.get(node.func.id) in (("builtins", "vars"), ("builtins", "locals")))
        )
    ):
        return True
    if (
        isinstance(node.func, ast.Attribute)
        and node.func.attr in ("vars", "locals")
        and isinstance(node.func.value, ast.Name)
    ):
        mod = state.mods.get(node.func.value.id, node.func.value.id) if state is not None else node.func.value.id
        return mod in ("builtins", "__builtins__")
    return False


def _is_sys_modules_attr(state: _ScopeState, node: ast.AST) -> bool:
    if isinstance(node, ast.Name):
        if state.mods.get(node.id) == "__sys_modules__":
            return True
        if state.syms.get(node.id) == ("sys", "modules"):
            return True
    return (
        isinstance(node, ast.Attribute)
        and node.attr == "modules"
        and isinstance(node.value, ast.Name)
        and state.mods.get(node.value.id, node.value.id) == "sys"
    )


def _collect_dict_key_values(
    state: _ScopeState,
    expr: ast.AST,
    target_key: str,
    _depth: int = 0,
    _seen_vars: frozenset[str] = frozenset(),
) -> list[ast.AST]:
    if _depth > 6:
        return []
    while isinstance(expr, ast.NamedExpr):
        expr = expr.value
    if isinstance(expr, ast.Name) and expr.id in state.dicts:
        if expr.id in _seen_vars:
            return []
        next_seen = _seen_vars | {expr.id}
        vals_from_var: list[ast.AST] = []
        for d_node in state.dicts[expr.id]:
            vals_from_var.extend(_collect_dict_key_values(state, d_node, target_key, _depth + 1, next_seen))
        return vals_from_var
    vals: list[ast.AST] = []
    if isinstance(expr, ast.Dict):
        for dk, dv in zip(expr.keys, expr.values):
            if dk is None:
                vals.extend(_collect_dict_key_values(state, dv, target_key, _depth + 1, _seen_vars))
            elif target_key in _eval_str_exprs(state, dk):
                vals.append(dv)
    elif isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.BitOr):
        vals.extend(_collect_dict_key_values(state, expr.left, target_key, _depth + 1, _seen_vars))
        vals.extend(_collect_dict_key_values(state, expr.right, target_key, _depth + 1, _seen_vars))
    elif isinstance(expr, ast.Subscript) and isinstance(expr.value, (ast.List, ast.Tuple)) and isinstance(expr.slice, ast.Constant) and isinstance(expr.slice.value, int) and not isinstance(expr.slice.value, bool):
        idx = expr.slice.value
        if -len(expr.value.elts) <= idx < len(expr.value.elts):
            vals.extend(_collect_dict_key_values(state, expr.value.elts[idx], target_key, _depth + 1, _seen_vars))
    elif isinstance(expr, ast.BoolOp):
        for bv in expr.values:
            vals.extend(_collect_dict_key_values(state, bv, target_key, _depth + 1, _seen_vars))
    elif isinstance(expr, ast.IfExp):
        vals.extend(_collect_dict_key_values(state, expr.body, target_key, _depth + 1, _seen_vars))
        vals.extend(_collect_dict_key_values(state, expr.orelse, target_key, _depth + 1, _seen_vars))
    elif isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr == "copy" and not expr.args:
        vals.extend(_collect_dict_key_values(state, expr.func.value, target_key, _depth + 1, _seen_vars))
    elif isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name) and expr.func.id == "dict":
        if expr.args:
            a0 = expr.args[0]
            if isinstance(a0, ast.Call) and isinstance(a0.func, ast.Attribute) and a0.func.attr == "items" and not a0.args:
                vals.extend(_collect_dict_key_values(state, a0.func.value, target_key, _depth + 1, _seen_vars))
            elif isinstance(a0, (ast.List, ast.Tuple)):
                for elt in a0.elts:
                    if (
                        isinstance(elt, (ast.List, ast.Tuple))
                        and len(elt.elts) == 2
                        and target_key in _eval_str_exprs(state, elt.elts[0])
                    ):
                        vals.append(elt.elts[1])
            else:
                vals.extend(_collect_dict_key_values(state, a0, target_key, _depth + 1, _seen_vars))
        for kw in expr.keywords:
            if kw.arg == target_key:
                vals.append(kw.value)
            elif kw.arg is None:
                vals.extend(_collect_dict_key_values(state, kw.value, target_key, _depth + 1, _seen_vars))
    return vals


def _extract_call_kw_values(state: _ScopeState, call_node: ast.Call, target_key: str) -> list[ast.AST]:
    vals: list[ast.AST] = []
    for kw in call_node.keywords:
        if kw.arg == target_key:
            vals.append(kw.value)
        elif kw.arg is None:
            vals.extend(_collect_dict_key_values(state, kw.value, target_key))
    return vals


def _resolve_dict_mod_name(state: _ScopeState, dict_node: ast.AST, key: str) -> str:
    """Resolve `d[key]` when `d` is a tracked or inline dict storing a module object."""
    if isinstance(dict_node, ast.Name) and dict_node.id not in state.dicts:
        return ""
    if not isinstance(dict_node, (ast.Name, ast.Dict, ast.BinOp, ast.Subscript, ast.BoolOp, ast.IfExp, ast.Call)):
        return ""
    fallback = ""
    for val in _collect_dict_key_values(state, dict_node, key):
        while isinstance(val, ast.NamedExpr):
            val = val.value
        cand = ""
        if isinstance(val, _BoundSym) and val.sym[0] == "__mod__":
            cand = val.sym[1]
        elif isinstance(val, ast.Name):
            if val.id in state.mods:
                cand = state.mods[val.id]
            elif val.id == "__builtins__":
                cand = "builtins"
            elif val.id in ("builtins", "importlib", "os", "subprocess", "asyncio", "sys") and val.id not in state.shadowed:
                cand = val.id
        elif isinstance(val, ast.Call):
            if (
                isinstance(val.func, ast.Attribute)
                and val.func.attr in ("get", "setdefault", "pop")
                and (_is_globals_call(val.func.value, state) or _resolve_dict_container_mod(state, val.func.value) == "__globals__")
                and val.args
            ):
                gk = _pick_attr_name(state, val.args[0])
                if gk:
                    cand = state.mods.get(gk, gk if gk not in state.shadowed else "")
                    if cand == "__builtins__":
                        cand = "builtins"
            else:
                cand = _resolve_dyn_import_mod(state, val)
        elif isinstance(val, ast.Subscript):
            if _is_sys_modules_attr(state, val.value):
                sm_keys = _eval_str_exprs(state, val.slice)
                for sk in sm_keys:
                    if sk in state.mods:
                        cand = state.mods[sk]
                        break
                if not cand:
                    cand = _pick_danger_mod_root(sm_keys)
            elif _resolve_dict_container_mod(state, val.value) == "__globals__":
                gk = _pick_attr_name(state, val.slice)
                if gk:
                    cand = state.mods.get(gk, gk if gk not in state.shadowed else "")
                    if cand == "__builtins__":
                        cand = "builtins"
        elif isinstance(val, ast.Attribute) and val.attr == "subprocess" and isinstance(val.value, ast.Name):
            root_m = state.mods.get(val.value.id, val.value.id if val.value.id not in state.shadowed else "")
            if root_m == "asyncio":
                cand = "asyncio"
        if cand:
            if cand.lower() in _DANGER_MODS or cand in ("builtins", "importlib"):
                return cand
            if not fallback:
                fallback = cand
    return fallback


def _resolve_dyn_import_mod(state: _ScopeState, call_node: ast.Call, _depth: int = 0) -> str:
    if _depth > 6:
        return ""
    inner_fn = call_node.func
    is_dyn = False
    _DYN_IMPORT_SYMS = (
        ("importlib", "import_module"),
        ("importlib", "__import__"),
        ("builtins", "__import__"),
    )
    if isinstance(inner_fn, ast.Name):
        is_dyn = inner_fn.id == "__import__" or state.syms.get(inner_fn.id) in _DYN_IMPORT_SYMS
    elif isinstance(inner_fn, ast.Attribute):
        if inner_fn.attr in ("import_module", "__import__"):
            recv_mod = ""
            rv = inner_fn.value
            while isinstance(rv, ast.NamedExpr):
                rv = rv.value
            if isinstance(rv, ast.Name):
                recv_mod = state.mods.get(rv.id, rv.id)
            elif isinstance(rv, ast.Subscript):
                if _is_sys_modules_attr(state, rv.value) or (
                    isinstance(rv.value, ast.Call)
                    and _resolve_getattr_target(state, rv.value, _depth + 1) == ("sys", "modules")
                ):
                    for sk in _eval_str_exprs(state, rv.slice):
                        if sk in ("importlib", "builtins", "__builtins__"):
                            recv_mod = sk
                            break
                elif _resolve_dict_container_mod(state, rv.value) == "__globals__":
                    gk = _pick_attr_name(state, rv.slice)
                    if gk:
                        recv_mod = state.mods.get(gk, gk)
                else:
                    dk = _pick_attr_name(state, rv.slice)
                    if dk:
                        recv_mod = _resolve_dict_mod_name(state, rv.value, dk)
            elif isinstance(rv, ast.Call):
                if (
                    isinstance(rv.func, ast.Attribute)
                    and rv.func.attr in ("get", "setdefault", "pop")
                    and (
                        _is_globals_call(rv.func.value, state)
                        or _resolve_dict_container_mod(state, rv.func.value) == "__globals__"
                    )
                    and rv.args
                ):
                    gk = _pick_attr_name(state, rv.args[0])
                    if gk:
                        recv_mod = state.mods.get(gk, gk)
                else:
                    recv_mod = _resolve_dyn_import_mod(state, rv, _depth + 1)
            if inner_fn.attr == "import_module":
                is_dyn = recv_mod == "importlib"
            else:
                is_dyn = recv_mod in ("builtins", "__builtins__", "importlib")
        elif inner_fn.attr in ("get", "setdefault", "pop") and (
            _is_sys_modules_attr(state, inner_fn.value)
            or (
                isinstance(inner_fn.value, ast.Call)
                and _resolve_getattr_target(state, inner_fn.value, _depth + 1) == ("sys", "modules")
            )
        ):
            is_dyn = True
            if call_node.args:
                sm_keys = _eval_str_exprs(state, call_node.args[0])
                for sk in sm_keys:
                    if sk in state.mods:
                        return state.mods[sk]
            if inner_fn.attr == "setdefault" and len(call_node.args) >= 2:
                _, _, _, def_mod = _compute_name_binding(state, "", call_node.args[1])
                if def_mod:
                    return def_mod
    elif isinstance(inner_fn, ast.Subscript):
        cont_m = _resolve_dict_container_mod(state, inner_fn.value)
        sk = _pick_attr_name(state, inner_fn.slice)
        if cont_m == "__globals__":
            is_dyn = sk == "__import__" or (sk is not None and state.syms.get(sk) in _DYN_IMPORT_SYMS)
        elif cont_m == "builtins":
            is_dyn = sk == "__import__"
        elif cont_m == "importlib":
            is_dyn = sk in ("import_module", "__import__")
        elif sk is not None:
            ds = _resolve_dict_callable_sym(state, inner_fn.value, sk, _depth + 1)
            is_dyn = ds in _DYN_IMPORT_SYMS
    elif isinstance(inner_fn, ast.Call):
        ga_dyn = _resolve_getattr_target(state, inner_fn, _depth + 1) or _resolve_dict_get_target(state, inner_fn)
        if ga_dyn is not None and ga_dyn[0] == "__globals__":
            unw = _unwrap_globals_sym(state, ga_dyn[1])
            if unw is not None and unw[:2] in _DYN_IMPORT_SYMS:
                is_dyn = True
            elif ga_dyn[1] == "__import__":
                is_dyn = True
        elif ga_dyn in (
            ("builtins", "__import__"),
            ("importlib", "import_module"),
            ("importlib", "__import__"),
            ("__globals__", "__import__"),
        ):
            is_dyn = True
        elif isinstance(inner_fn.func, ast.Attribute) and inner_fn.func.attr in ("get", "setdefault", "pop") and inner_fn.args:
            gk2 = _pick_attr_name(state, inner_fn.args[0])
            if gk2 is not None:
                ds2 = _resolve_dict_callable_sym(state, inner_fn.func.value, gk2, _depth + 1)
                is_dyn = ds2 in _DYN_IMPORT_SYMS
    if not is_dyn:
        return ""
    if call_node.args:
        mod0 = _pick_danger_mod_root(_eval_str_exprs(state, call_node.args[0]))
        if mod0:
            return mod0
    for kw in call_node.keywords:
        if kw.arg == "name":
            modk = _pick_danger_mod_root(_eval_str_exprs(state, kw.value))
            if modk:
                return modk
    return ""


def _resolve_getattr_target(state: _ScopeState, call_node: ast.Call, _depth: int = 0) -> tuple[str, str] | None:
    if _depth > 6 or len(call_node.args) < 2:
        return None
    is_ga = False
    if isinstance(call_node.func, ast.Name):
        fn_sym = state.syms.get(call_node.func.id)
        if call_node.func.id == "getattr" or fn_sym == ("builtins", "getattr"):
            is_ga = True
        elif fn_sym is not None and fn_sym[0] == "__globals__":
            unw = _unwrap_globals_sym(state, fn_sym[1])
            is_ga = (unw is not None and unw[:2] == ("builtins", "getattr")) or (
                fn_sym[1] == "getattr" and "getattr" not in state.shadowed
            )
    elif (
        isinstance(call_node.func, ast.Attribute)
        and call_node.func.attr == "getattr"
        and isinstance(call_node.func.value, ast.Name)
        and state.mods.get(call_node.func.value.id, call_node.func.value.id) in ("builtins", "__builtins__")
    ):
        is_ga = True
    elif isinstance(call_node.func, ast.Subscript):
        sub_m, sub_a, _ = _resolve_call_target(state, call_node.func)
        if (sub_m, sub_a) == ("builtins", "getattr"):
            is_ga = True
        elif _is_globals_call(call_node.func.value, state) or _resolve_dict_container_mod(state, call_node.func.value) == "__globals__":
            g_k = _pick_attr_name(state, call_node.func.slice)
            is_ga = g_k == "getattr" and "getattr" not in state.shadowed
    elif isinstance(call_node.func, ast.Call):
        if _resolve_getattr_target(state, call_node.func, _depth + 1) == ("builtins", "getattr"):
            is_ga = True
        else:
            dg = _resolve_dict_get_target(state, call_node.func)
            if dg is not None:
                m_c, g_a = dg
                if m_c == "__globals__":
                    unwrapped = _unwrap_globals_sym(state, g_a)
                    is_ga = (unwrapped is not None and unwrapped[:2] == ("builtins", "getattr")) or (
                        g_a == "getattr" and "getattr" not in state.shadowed
                    )
                elif (m_c, g_a) == ("builtins", "getattr"):
                    is_ga = True
    if not is_ga:
        return None
    attr_name = _pick_attr_name(state, call_node.args[1])
    if not attr_name:
        return None
    target_obj = call_node.args[0]
    while isinstance(target_obj, ast.NamedExpr):
        target_obj = target_obj.value
    mod_name = ""
    if isinstance(target_obj, ast.Name):
        if target_obj.id in state.mods:
            mod_name = state.mods[target_obj.id]
        elif state.syms.get(target_obj.id) == ("asyncio", "subprocess"):
            mod_name = "asyncio"
        elif target_obj.id not in state.shadowed:
            mod_name = target_obj.id
    elif isinstance(target_obj, ast.Attribute) and target_obj.attr == "subprocess" and isinstance(target_obj.value, ast.Name):
        root_m = state.mods.get(target_obj.value.id, target_obj.value.id if target_obj.value.id not in state.shadowed else "")
        if root_m == "asyncio":
            mod_name = "asyncio"
    elif isinstance(target_obj, ast.Call):
        mod_name = _resolve_dyn_import_mod(state, target_obj, _depth + 1)
        if not mod_name:
            dg_obj = _resolve_dict_get_target(state, target_obj)
            if dg_obj is not None and dg_obj[0] == "__globals__":
                mod_name = state.mods.get(dg_obj[1], dg_obj[1])
    elif isinstance(target_obj, ast.Subscript):
        if _is_sys_modules_attr(state, target_obj.value) or (
            isinstance(target_obj.value, ast.Call)
            and _resolve_getattr_target(state, target_obj.value, _depth + 1) == ("sys", "modules")
        ):
            sm_keys = _eval_str_exprs(state, target_obj.slice)
            for sk in sm_keys:
                if sk in state.mods:
                    mod_name = state.mods[sk]
                    break
            if not mod_name:
                mod_name = _pick_danger_mod_root(sm_keys)
        elif _is_globals_call(target_obj.value, state) or _resolve_dict_container_mod(state, target_obj.value) == "__globals__":
            g_key = _pick_attr_name(state, target_obj.slice)
            if g_key:
                mod_name = state.mods.get(g_key, g_key)
    if mod_name == "__builtins__":
        mod_name = "builtins"
    return (mod_name, attr_name) if mod_name else None


def _resolve_dict_container_mod(state: _ScopeState, target_d: ast.AST, _depth: int = 0) -> str:
    if _depth > 16:
        return ""
    while isinstance(target_d, ast.NamedExpr):
        target_d = target_d.value
    if isinstance(target_d, ast.Name):
        if target_d.id in ("__builtins__", "builtins"):
            return "builtins"
        if target_d.id in state.mods:
            return state.mods[target_d.id]
        sym = state.syms.get(target_d.id)
        if sym is not None and sym[1] == "__dict__":
            return "builtins" if sym[0] == "__builtins__" else sym[0]
    elif isinstance(target_d, ast.Attribute) and target_d.attr == "__dict__":
        dv = target_d.value
        while isinstance(dv, ast.NamedExpr):
            dv = dv.value
        if isinstance(dv, ast.Name):
            m_sub = state.mods.get(dv.id, dv.id if dv.id not in state.shadowed else "")
            return "builtins" if m_sub == "__builtins__" else m_sub
        if isinstance(dv, ast.Attribute) and dv.attr == "subprocess" and isinstance(dv.value, ast.Name):
            root_m = state.mods.get(dv.value.id, dv.value.id if dv.value.id not in state.shadowed else "")
            if root_m == "asyncio":
                return "asyncio"
        if isinstance(dv, ast.Call):
            if (
                isinstance(dv.func, ast.Attribute)
                and dv.func.attr in ("get", "setdefault", "pop")
                and (_is_globals_call(dv.func.value, state) or _resolve_dict_container_mod(state, dv.func.value, _depth + 1) == "__globals__")
                and dv.args
            ):
                gk = _pick_attr_name(state, dv.args[0])
                if gk:
                    m_sub = state.mods.get(gk, gk)
                    return "builtins" if m_sub == "__builtins__" else m_sub
            return _resolve_dyn_import_mod(state, dv)
        if isinstance(dv, ast.Subscript):
            if _is_sys_modules_attr(state, dv.value):
                sm_k = _eval_str_exprs(state, dv.slice)
                for sk in sm_k:
                    if sk in state.mods:
                        return state.mods[sk]
                return _pick_danger_mod_root(sm_k)
            if _resolve_dict_container_mod(state, dv.value, _depth + 1) == "__globals__":
                gk = _pick_attr_name(state, dv.slice)
                if gk:
                    m_sub = state.mods.get(gk, gk)
                    return "builtins" if m_sub == "__builtins__" else m_sub
            dk = _pick_attr_name(state, dv.slice)
            if dk:
                dm = _resolve_dict_mod_name(state, dv.value, dk)
                if dm:
                    return dm
    elif _is_vars_call(target_d, state) and len(target_d.args) in (0, 1):
        if len(target_d.args) == 0:
            return "__globals__"
        arg0 = target_d.args[0]
        while isinstance(arg0, ast.NamedExpr):
            arg0 = arg0.value
        if isinstance(arg0, ast.Name):
            m_sub = state.mods.get(arg0.id, arg0.id)
            return "builtins" if m_sub == "__builtins__" else m_sub
        if isinstance(arg0, ast.Attribute) and arg0.attr == "subprocess" and isinstance(arg0.value, ast.Name):
            if state.mods.get(arg0.value.id, arg0.value.id) == "asyncio":
                return "asyncio"
        if isinstance(arg0, ast.Call):
            return _resolve_dyn_import_mod(state, arg0)
        if isinstance(arg0, ast.Subscript) and _is_sys_modules_attr(state, arg0.value):
            sm_k = _eval_str_exprs(state, arg0.slice)
            for sk in sm_k:
                if sk in state.mods:
                    return state.mods[sk]
            return _pick_danger_mod_root(sm_k)
    elif _is_globals_call(target_d, state):
        return "__globals__"
    elif (
        isinstance(target_d, ast.Call)
        and isinstance(target_d.func, ast.Attribute)
        and target_d.func.attr in ("get", "setdefault", "pop")
        and (_is_globals_call(target_d.func.value, state) or _resolve_dict_container_mod(state, target_d.func.value, _depth + 1) == "__globals__")
        and target_d.args
        and "__builtins__" in _eval_str_exprs(state, target_d.args[0])
    ):
        return "builtins"
    elif (
        isinstance(target_d, ast.Subscript)
        and (_is_globals_call(target_d.value, state) or _resolve_dict_container_mod(state, target_d.value, _depth + 1) == "__globals__")
        and "__builtins__" in _eval_str_exprs(state, target_d.slice)
    ):
        return "builtins"
    return ""


def _resolve_dict_get_target(state: _ScopeState, call_node: ast.Call) -> tuple[str, str] | None:
    if not (isinstance(call_node.func, ast.Attribute) and call_node.func.attr in ("get", "setdefault", "pop") and call_node.args):
        return None
    get_attr = _pick_attr_name(state, call_node.args[0])
    if not get_attr:
        return None
    m_cont = _resolve_dict_container_mod(state, call_node.func.value)
    return (m_cont, get_attr) if m_cont else None


def _unwrap_globals_sym(state: _ScopeState, key: str) -> tuple[str, str, str | None] | None:
    if key in ("eval", "exec", "__import__") and key not in state.shadowed:
        return "builtins", key, None
    if key in state.syms:
        mod, attr = state.syms[key]
        return mod, attr, None
    return None


class _BoundSym(ast.AST):
    """Synthetic AST leaf holding a snapshotted `(module, attr)` symbol binding."""

    _fields = ()

    def __init__(self, sym: tuple[str, str]) -> None:
        super().__init__()
        self.sym = sym


def _shadow_names(state: _ScopeState, names: list[str]) -> None:
    """Clear enclosing bindings and mark `names` as shadowed in `state`."""
    for name in names:
        state.consts.pop(name, None)
        state.dicts.pop(name, None)
        state.syms.pop(name, None)
        state.mods.pop(name, None)
        state.shadowed.add(name)


def _iter_target_names(node: ast.AST) -> list[str]:
    """Collect bound variable names from an assignment/comprehension target AST."""
    if isinstance(node, ast.Name):
        return [node.id]
    if isinstance(node, (ast.Tuple, ast.List)):
        out: list[str] = []
        for elt in node.elts:
            out.extend(_iter_target_names(elt))
        return out
    if isinstance(node, ast.Starred):
        return _iter_target_names(node.value)
    return []


def _snapshot_dict_value_node(state: _ScopeState, val_node: ast.AST) -> ast.AST:
    """Snapshot a Name/Attribute/Call RHS so later rebinding cannot erase tracked dict entries."""
    v = val_node
    while isinstance(v, ast.NamedExpr):
        v = v.value
    if isinstance(v, (ast.Name, ast.Attribute)):
        _, _, rhs_sym, rhs_mod = _compute_name_binding(state, "", v)
        if rhs_sym is not None:
            return _BoundSym(rhs_sym)
        if rhs_mod:
            return _BoundSym(("__mod__", rhs_mod))
    elif isinstance(v, ast.Call):
        rm, ra, bare = _resolve_call_target(state, v)
        if bare:
            return _BoundSym(("builtins", bare))
        if rm and ra:
            return _BoundSym((rm, ra))
    if isinstance(v, ast.Name) and v.id in state.consts and len(state.consts[v.id]) == 1:
        return ast.Constant(value=state.consts[v.id][0])
    return val_node


def _collect_comp_walrus_targets(node: ast.AST) -> set[str]:
    """Collect PEP 572 NamedExpr target names that leak out of a comprehension scope."""
    out: set[str] = set()
    stack = list(ast.iter_child_nodes(node))
    while stack:
        cur = stack.pop()
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        if isinstance(cur, ast.NamedExpr) and isinstance(cur.target, ast.Name):
            out.add(cur.target.id)
        stack.extend(ast.iter_child_nodes(cur))
    return out


def _resolve_dict_callable_sym(
    state: _ScopeState, dict_node: ast.AST, key: str, _depth: int = 0
) -> tuple[str, str] | None:
    """Resolve `d[key]` or `d.get(key)` when `d` is a tracked or inline dict storing function/method references."""
    if _depth > 8:
        return None
    if isinstance(dict_node, ast.Name):
        if dict_node.id not in state.dicts:
            return None
    elif not isinstance(dict_node, (ast.Dict, ast.BinOp, ast.Subscript, ast.BoolOp, ast.IfExp, ast.Call)):
        return None
    fallback: tuple[str, str] | None = None
    for val in _collect_dict_key_values(state, dict_node, key):
        while isinstance(val, ast.NamedExpr):
            val = val.value
        cand: tuple[str, str] | None = None
        if isinstance(val, _BoundSym):
            cand = val.sym
        elif isinstance(val, ast.Attribute) and isinstance(val.value, ast.Name):
            m_name = state.mods.get(val.value.id, val.value.id)
            if m_name == "__builtins__":
                m_name = "builtins"
            cand = (m_name, val.attr)
        elif isinstance(val, ast.Name):
            if val.id in _BUILTIN_SINK_NAMES and val.id not in state.shadowed:
                cand = ("builtins", val.id)
            elif val.id in state.syms:
                cand = state.syms[val.id]
        elif isinstance(val, (ast.Call, ast.Subscript, ast.Attribute)):
            rm, ra, bare = _resolve_call_target(state, val, _depth + 1)
            if bare:
                cand = ("builtins", bare)
            elif rm and ra:
                cand = (rm, ra)
        if cand is not None:
            if cand[0].lower() in _DANGER_MODS or cand[1] in _DANGER_ATTRS:
                return cand
            if fallback is None:
                fallback = cand
    return fallback


def _resolve_call_target(state: _ScopeState, fn: ast.AST, _depth: int = 0) -> tuple[str, str, str | None]:
    """Return `(resolved_mod, resolved_attr, bare_sink_name)` for a call's callee node."""
    if _depth > 8:
        return "", "", None
    ga_resolved = (
        (_resolve_getattr_target(state, fn) or _resolve_dict_get_target(state, fn))
        if isinstance(fn, ast.Call)
        else None
    )
    def _is_getattr_call_node(n: ast.Call) -> bool:
        if isinstance(n.func, ast.Name):
            return n.func.id == "getattr" or state.syms.get(n.func.id) == ("builtins", "getattr")
        if isinstance(n.func, ast.Attribute) and n.func.attr == "getattr" and isinstance(n.func.value, ast.Name):
            return state.mods.get(n.func.value.id, n.func.value.id) in ("builtins", "__builtins__")
        if isinstance(n.func, ast.Subscript):
            cm_g = _resolve_dict_container_mod(state, n.func.value)
            sk_g = _pick_attr_name(state, n.func.slice)
            if cm_g == "__globals__":
                return sk_g == "getattr" and "getattr" not in state.shadowed
            if cm_g == "builtins":
                return sk_g == "getattr"
        if isinstance(n.func, ast.Call):
            dg_f = _resolve_dict_get_target(state, n.func)
            if dg_f is not None:
                if dg_f[0] == "__globals__":
                    return dg_f[1] == "getattr" and "getattr" not in state.shadowed
                if dg_f == ("builtins", "getattr"):
                    return True
        return False

    if ga_resolved is not None:
        m_cont, g_attr = ga_resolved
        if m_cont == "__globals__":
            unwrapped = _unwrap_globals_sym(state, g_attr)
            if unwrapped is not None:
                return unwrapped
            if not (isinstance(fn, ast.Call) and isinstance(fn.func, ast.Attribute) and fn.func.attr in ("get", "setdefault", "pop") and len(fn.args) >= 2):
                return "", "", None
        elif g_attr in _DANGER_ATTRS or (m_cont, g_attr) in (
            ("builtins", "eval"),
            ("builtins", "exec"),
            ("builtins", "__import__"),
            ("builtins", "getattr"),
            ("importlib", "import_module"),
        ):
            return m_cont, g_attr, None
        elif not (isinstance(fn, ast.Call) and (
            (len(fn.args) >= 3 and _is_getattr_call_node(fn))
            or (isinstance(fn.func, ast.Attribute) and fn.func.attr in ("get", "setdefault", "pop") and len(fn.args) >= 2)
        )):
            return m_cont, g_attr, None
    # Check tracked dict entry before falling back to `.get()`/`.setdefault()`/`.pop()` default argument
    if isinstance(fn, ast.Call) and isinstance(fn.func, ast.Attribute) and fn.func.attr in ("get", "setdefault", "pop") and fn.args:
        g_key = _pick_attr_name(state, fn.args[0])
        if g_key:
            dict_sym = _resolve_dict_callable_sym(state, fn.func.value, g_key, _depth + 1)
            if dict_sym is not None:
                return dict_sym[0], dict_sym[1], None
    if isinstance(fn, ast.Call) and isinstance(fn.func, ast.Attribute) and fn.func.attr in ("get", "setdefault", "pop") and len(fn.args) >= 2:
        def_arg = fn.args[1]
        while isinstance(def_arg, ast.NamedExpr):
            def_arg = def_arg.value
        if isinstance(def_arg, ast.Attribute) and isinstance(def_arg.value, ast.Name):
            m_d = state.mods.get(def_arg.value.id, def_arg.value.id)
            return ("builtins" if m_d == "__builtins__" else m_d), def_arg.attr, None
        if isinstance(def_arg, ast.Name):
            if def_arg.id in _BUILTIN_SINK_NAMES and def_arg.id not in state.shadowed:
                return "builtins", def_arg.id, None
            if def_arg.id in state.syms:
                return state.syms[def_arg.id][0], state.syms[def_arg.id][1], None
    if isinstance(fn, ast.Call) and len(fn.args) >= 3 and _is_getattr_call_node(fn):
        def_ga = fn.args[2]
        while isinstance(def_ga, ast.NamedExpr):
            def_ga = def_ga.value
        if isinstance(def_ga, ast.Attribute) and isinstance(def_ga.value, ast.Name):
            m_ga = state.mods.get(def_ga.value.id, def_ga.value.id)
            return ("builtins" if m_ga == "__builtins__" else m_ga), def_ga.attr, None
        if isinstance(def_ga, ast.Name):
            if def_ga.id in _BUILTIN_SINK_NAMES and def_ga.id not in state.shadowed:
                return "builtins", def_ga.id, None
            if def_ga.id in state.syms:
                return state.syms[def_ga.id][0], state.syms[def_ga.id][1], None
    if isinstance(fn, ast.Name):
        if fn.id in ("eval", "exec") and fn.id not in state.shadowed:
            return "", "", fn.id
        if fn.id in state.syms:
            mod, attr = state.syms[fn.id]
            return mod, attr, None
        return "", "", None
    if isinstance(fn, ast.Subscript):
        sub_key = _pick_attr_name(state, fn.slice)
        if sub_key:
            m_cont = _resolve_dict_container_mod(state, fn.value)
            if m_cont == "__globals__":
                unwrapped = _unwrap_globals_sym(state, sub_key)
                if unwrapped is not None:
                    return unwrapped
            elif m_cont:
                return m_cont, sub_key, None
            dict_sym = _resolve_dict_callable_sym(state, fn.value, sub_key, _depth + 1)
            if dict_sym is not None:
                return dict_sym[0], dict_sym[1], None
        return "", "", None
    if isinstance(fn, ast.Attribute):
        resolved_attr = fn.attr
        fn_val = fn.value
        while isinstance(fn_val, ast.NamedExpr):
            fn_val = fn_val.value
        resolved_mod = ""
        if isinstance(fn_val, ast.Name):
            if fn_val.id in state.mods:
                resolved_mod = state.mods[fn_val.id]
            elif state.syms.get(fn_val.id) == ("asyncio", "subprocess"):
                resolved_mod = "asyncio"
            elif fn_val.id not in state.shadowed:
                resolved_mod = fn_val.id
            if resolved_mod == "__builtins__":
                resolved_mod = "builtins"
        elif isinstance(fn_val, ast.Attribute) and fn_val.attr == "subprocess":
            inner_v = fn_val.value
            while isinstance(inner_v, ast.NamedExpr):
                inner_v = inner_v.value
            if isinstance(inner_v, ast.Name):
                root_m = state.mods.get(inner_v.id, inner_v.id if inner_v.id not in state.shadowed else "")
                if root_m == "asyncio":
                    resolved_mod = "asyncio"
            elif isinstance(inner_v, ast.Subscript) and _is_sys_modules_attr(state, inner_v.value):
                if "asyncio" in _eval_str_exprs(state, inner_v.slice):
                    resolved_mod = "asyncio"
            elif isinstance(inner_v, ast.Call):
                if _resolve_dyn_import_mod(state, inner_v) == "asyncio":
                    resolved_mod = "asyncio"
        elif isinstance(fn_val, ast.Subscript):
            if _resolve_dict_container_mod(state, fn_val.value) == "__globals__":
                g_key = _pick_attr_name(state, fn_val.slice)
                if g_key:
                    resolved_mod = state.mods.get(g_key, g_key)
                    if resolved_mod == "__builtins__":
                        resolved_mod = "builtins"
            elif _resolve_dict_container_mod(state, fn_val.value) == "asyncio":
                if _pick_attr_name(state, fn_val.slice) == "subprocess":
                    resolved_mod = "asyncio"
            elif _is_sys_modules_attr(state, fn_val.value) or (
                isinstance(fn_val.value, ast.Call)
                and _resolve_getattr_target(state, fn_val.value) == ("sys", "modules")
            ):
                sm_keys = _eval_str_exprs(state, fn_val.slice)
                resolved_mod = ""
                for sk in sm_keys:
                    if sk in state.mods:
                        resolved_mod = state.mods[sk]
                        break
                if not resolved_mod:
                    resolved_mod = _pick_danger_mod_root(sm_keys)
            else:
                dk = _pick_attr_name(state, fn_val.slice)
                if dk:
                    resolved_mod = _resolve_dict_mod_name(state, fn_val.value, dk)
        elif isinstance(fn_val, ast.Call):
            if (
                isinstance(fn_val.func, ast.Attribute)
                and fn_val.func.attr in ("get", "setdefault", "pop")
                and (_is_globals_call(fn_val.func.value, state) or _resolve_dict_container_mod(state, fn_val.func.value) == "__globals__")
                and fn_val.args
            ):
                g_key = _pick_attr_name(state, fn_val.args[0])
                if g_key:
                    resolved_mod = state.mods.get(g_key, g_key)
                    if resolved_mod == "__builtins__":
                        resolved_mod = "builtins"
            else:
                resolved_mod = _resolve_dyn_import_mod(state, fn_val)
                if not resolved_mod and (
                    _resolve_getattr_target(state, fn_val) == ("asyncio", "subprocess")
                    or _resolve_dict_get_target(state, fn_val) == ("asyncio", "subprocess")
                ):
                    resolved_mod = "asyncio"
                if (
                    not resolved_mod
                    and isinstance(fn_val.func, ast.Attribute)
                    and fn_val.func.attr in ("get", "setdefault", "pop")
                    and fn_val.args
                ):
                    dk_c = _pick_attr_name(state, fn_val.args[0])
                    if dk_c:
                        resolved_mod = _resolve_dict_mod_name(state, fn_val.func.value, dk_c)
                    if not resolved_mod and len(fn_val.args) >= 2:
                        def_m = fn_val.args[1]
                        while isinstance(def_m, ast.NamedExpr):
                            def_m = def_m.value
                        if isinstance(def_m, ast.Name):
                            resolved_mod = state.mods.get(
                                def_m.id,
                                def_m.id if def_m.id not in state.shadowed else "",
                            )
                            if resolved_mod == "__builtins__":
                                resolved_mod = "builtins"
        return resolved_mod, resolved_attr, None
    return "", "", None


# ---------------------------------------------------------------------------
# Assignment & dict mutation helpers
# ---------------------------------------------------------------------------


def _snapshot_dict_expr(state: _ScopeState, node: ast.AST, _depth: int = 0) -> ast.AST:
    """Snapshot RHS symbols/modules inside dict literals, `|` merges, `dict(...)`, and dict-yielding expressions."""
    if _depth > 8:
        return node
    if isinstance(node, ast.Dict):
        return ast.Dict(
            keys=list(node.keys),
            values=[_snapshot_dict_value_node(state, v) for v in node.values],
        )
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        return ast.BinOp(
            left=_snapshot_dict_expr(state, node.left, _depth + 1),
            op=ast.BitOr(),
            right=_snapshot_dict_expr(state, node.right, _depth + 1),
        )
    if isinstance(node, ast.IfExp):
        return ast.IfExp(
            test=node.test,
            body=_snapshot_dict_expr(state, node.body, _depth + 1),
            orelse=_snapshot_dict_expr(state, node.orelse, _depth + 1),
        )
    if isinstance(node, ast.BoolOp):
        return ast.BoolOp(
            op=node.op,
            values=[_snapshot_dict_expr(state, v, _depth + 1) for v in node.values],
        )
    if isinstance(node, ast.Subscript) and isinstance(node.value, (ast.List, ast.Tuple)):
        elts = [_snapshot_dict_expr(state, e, _depth + 1) for e in node.value.elts]
        seq = ast.List(elts=elts, ctx=ast.Load()) if isinstance(node.value, ast.List) else ast.Tuple(elts=elts, ctx=ast.Load())
        return ast.Subscript(value=seq, slice=node.slice, ctx=ast.Load())
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "dict":
        snap_args: list[ast.expr] = []
        for a in node.args:
            if isinstance(a, (ast.List, ast.Tuple)):
                ks: list[ast.expr | None] = []
                vs: list[ast.expr] = []
                for elt in a.elts:
                    if isinstance(elt, (ast.Tuple, ast.List)) and len(elt.elts) == 2:
                        sv = _snapshot_dict_value_node(state, elt.elts[1])
                        for kc in _eval_str_exprs(state, elt.elts[0]):
                            ks.append(ast.Constant(value=kc))
                            vs.append(sv)
                snap_args.append(ast.Dict(keys=ks, values=vs) if ks else a)
            else:
                snap_args.append(_snapshot_dict_expr(state, a, _depth + 1))
        snap_kws = [
            ast.keyword(
                arg=kw.arg,
                value=(
                    _snapshot_dict_value_node(state, kw.value)
                    if kw.arg is not None
                    else _snapshot_dict_expr(state, kw.value, _depth + 1)
                ),
            )
            for kw in node.keywords
        ]
        return ast.Call(func=node.func, args=snap_args, keywords=snap_kws)
    return node


def _compute_name_binding(state: _ScopeState, tgt_id: str, val_node: ast.AST) -> _Binding:
    while isinstance(val_node, ast.NamedExpr):
        val_node = val_node.value
    prev_dicts = state.dicts.get(tgt_id)
    new_const: list[Any] | None = None
    new_dict: list[ast.AST] | None = None
    new_sym: tuple[str, str] | None = None
    new_mod: str | None = None
    if isinstance(val_node, ast.Constant):
        new_const = [val_node.value]
    elif isinstance(val_node, (ast.BinOp, ast.JoinedStr)) and (
        isinstance(val_node, ast.JoinedStr) or isinstance(val_node.op, ast.Add)
    ):
        folded_list = _eval_str_exprs(state, val_node)
        if folded_list:
            new_const = list(folded_list)
    elif isinstance(val_node, (ast.BoolOp, ast.UnaryOp)) or (
        isinstance(val_node, ast.Call)
        and isinstance(val_node.func, ast.Name)
        and val_node.func.id == "bool"
        and len(val_node.args) == 1
    ):
        b_vals = _eval_bool_const(state, val_node)
        if b_vals:
            new_const = list(b_vals)
        if isinstance(val_node, ast.BoolOp):
            refs_self = prev_dicts and any(isinstance(n, ast.Name) and n.id == tgt_id for n in ast.walk(val_node))
            snap_node = _snapshot_dict_expr(state, val_node)
            new_dict = (list(prev_dicts) + [snap_node]) if refs_self else [snap_node]
    elif (
        isinstance(val_node, (ast.Dict, ast.BinOp, ast.IfExp, ast.BoolOp))
        and (not isinstance(val_node, ast.BinOp) or isinstance(val_node.op, ast.BitOr))
    ) or (
        isinstance(val_node, ast.Subscript)
        and isinstance(val_node.value, (ast.List, ast.Tuple))
        and isinstance(val_node.slice, ast.Constant)
        and isinstance(val_node.slice.value, int)
        and not isinstance(val_node.slice.value, bool)
    ):
        refs_self = prev_dicts and any(isinstance(n, ast.Name) and n.id == tgt_id for n in ast.walk(val_node))
        snap_node = _snapshot_dict_expr(state, val_node)
        new_dict = (list(prev_dicts) + [snap_node]) if refs_self else [snap_node]
    elif isinstance(val_node, ast.Call):
        if (
            isinstance(val_node.func, ast.Attribute)
            and val_node.func.attr == "copy"
            and not val_node.args
            and isinstance(val_node.func.value, ast.Name)
            and val_node.func.value.id in state.dicts
        ):
            new_dict = list(state.dicts[val_node.func.value.id])
        else:
            ga_res = _resolve_getattr_target(state, val_node) or _resolve_dict_get_target(state, val_node)
            if ga_res is not None:
                if ga_res[0] == "__globals__":
                    unwrapped_g = _unwrap_globals_sym(state, ga_res[1])
                    if unwrapped_g is not None:
                        new_sym = (unwrapped_g[0], unwrapped_g[1])
                    else:
                        g_key = ga_res[1]
                        if g_key == "__builtins__":
                            new_mod = "builtins"
                        elif g_key in state.mods:
                            new_mod = state.mods[g_key]
                        elif g_key in _KNOWN_MOD_NAMES and g_key not in state.shadowed:
                            new_mod = g_key
                        elif (
                            isinstance(val_node.func, ast.Attribute)
                            and val_node.func.attr in ("get", "setdefault", "pop")
                            and len(val_node.args) >= 2
                        ):
                            def_a = val_node.args[1]
                            while isinstance(def_a, ast.NamedExpr):
                                def_a = def_a.value
                            if isinstance(def_a, ast.Name):
                                if def_a.id in _BUILTIN_SINK_NAMES and def_a.id not in state.shadowed:
                                    new_sym = ("builtins", def_a.id)
                                elif def_a.id in state.syms:
                                    new_sym = state.syms[def_a.id]
                                elif def_a.id in state.mods:
                                    new_mod = state.mods[def_a.id]
                            elif isinstance(def_a, ast.Attribute) and isinstance(def_a.value, ast.Name):
                                m_da = state.mods.get(def_a.value.id, def_a.value.id)
                                new_sym = ("builtins" if m_da == "__builtins__" else m_da, def_a.attr)
                        if new_sym is None and new_mod is None:
                            new_sym = ga_res
                else:
                    new_sym = ga_res
            else:
                dyn_mod = _resolve_dyn_import_mod(state, val_node)
                if dyn_mod:
                    new_mod = dyn_mod
                elif (
                    isinstance(val_node.func, ast.Attribute)
                    and val_node.func.attr in ("get", "setdefault", "pop")
                    and val_node.args
                ):
                    dk_b = _pick_attr_name(state, val_node.args[0])
                    dm_b = _resolve_dict_mod_name(state, val_node.func.value, dk_b) if dk_b else ""
                    if dm_b:
                        new_mod = dm_b
                    elif len(val_node.args) >= 2:
                        def_b = val_node.args[1]
                        while isinstance(def_b, ast.NamedExpr):
                            def_b = def_b.value
                        if isinstance(def_b, ast.Name) and def_b.id in state.mods:
                            new_mod = state.mods[def_b.id]
                if new_mod is None:
                    refs_self = prev_dicts and any(
                        isinstance(n, ast.Name) and n.id == tgt_id for n in ast.walk(val_node)
                    )
                    snap_node = _snapshot_dict_expr(state, val_node)
                    new_dict = (list(prev_dicts) + [snap_node]) if refs_self else [snap_node]
    elif isinstance(val_node, ast.Attribute):
        if isinstance(val_node.value, ast.Name):
            if val_node.value.id in state.shadowed and val_node.value.id not in state.mods:
                m_name = ""
            else:
                m_name = state.mods.get(val_node.value.id, val_node.value.id)
            if m_name:
                if m_name == "__builtins__":
                    m_name = "builtins"
                if val_node.attr == "__dict__":
                    new_mod = m_name
                elif m_name == "asyncio" and val_node.attr == "subprocess":
                    new_mod = "asyncio"
                else:
                    new_sym = (m_name, val_node.attr)
        elif (
            isinstance(val_node.value, ast.Attribute)
            and val_node.value.attr == "subprocess"
            and isinstance(val_node.value.value, ast.Name)
        ):
            root_m = state.mods.get(val_node.value.value.id, val_node.value.value.id)
            if root_m == "asyncio":
                new_sym = ("asyncio", val_node.attr)
        elif isinstance(val_node.value, ast.Call):
            if (
                isinstance(val_node.value.func, ast.Attribute)
                and val_node.value.func.attr in ("get", "setdefault", "pop")
                and (
                    _is_globals_call(val_node.value.func.value, state)
                    or _resolve_dict_container_mod(state, val_node.value.func.value) == "__globals__"
                )
                and val_node.value.args
            ):
                gk_a = _pick_attr_name(state, val_node.value.args[0])
                if gk_a:
                    gm_a = state.mods.get(gk_a, gk_a)
                    new_sym = ("builtins" if gm_a == "__builtins__" else gm_a, val_node.attr)
            else:
                dyn_m = _resolve_dyn_import_mod(state, val_node.value)
                if dyn_m:
                    new_sym = (dyn_m, val_node.attr)
        elif isinstance(val_node.value, ast.Subscript):
            if _resolve_dict_container_mod(state, val_node.value.value) == "__globals__":
                gk_s = _pick_attr_name(state, val_node.value.slice)
                if gk_s:
                    gm_s = state.mods.get(gk_s, gk_s)
                    new_sym = ("builtins" if gm_s == "__builtins__" else gm_s, val_node.attr)
            elif _is_sys_modules_attr(state, val_node.value.value):
                sm_m = _pick_danger_mod_root(_eval_str_exprs(state, val_node.value.slice))
                if sm_m:
                    new_sym = (sm_m, val_node.attr)
    if isinstance(val_node, ast.Call):
        if _is_globals_call(val_node, state):
            new_mod = "__globals__"
        elif _is_vars_call(val_node, state) and len(val_node.args) in (0, 1):
            if len(val_node.args) == 0:
                new_mod = "__globals__"
            else:
                a0 = val_node.args[0]
                while isinstance(a0, ast.NamedExpr):
                    a0 = a0.value
                if isinstance(a0, ast.Name):
                    m_v = state.mods.get(a0.id, a0.id)
                    new_mod = "builtins" if m_v == "__builtins__" else m_v
                elif isinstance(a0, ast.Call):
                    dyn_v = _resolve_dyn_import_mod(state, a0)
                    if dyn_v:
                        new_mod = dyn_v
                elif isinstance(a0, ast.Subscript) and _is_sys_modules_attr(state, a0.value):
                    mod_v = _pick_danger_mod_root(_eval_str_exprs(state, a0.slice))
                    if mod_v:
                        new_mod = mod_v
        elif (
            isinstance(val_node.func, ast.Attribute)
            and val_node.func.attr == "get"
            and _resolve_dict_container_mod(state, val_node.func.value) == "__globals__"
            and val_node.args
            and "__builtins__" in _eval_str_exprs(state, val_node.args[0])
        ):
            new_mod = "builtins"
    if isinstance(val_node, _BoundSym):
        return None, None, val_node.sym, None
    if isinstance(val_node, ast.Attribute) and _is_sys_modules_attr(state, val_node):
        new_mod = "__sys_modules__"
    if isinstance(val_node, ast.Subscript):
        if _is_sys_modules_attr(state, val_node.value):
            sm_keys = _eval_str_exprs(state, val_node.slice)
            mod_v = ""
            for sk in sm_keys:
                if sk in state.mods:
                    mod_v = state.mods[sk]
                    break
            if not mod_v:
                mod_v = _pick_danger_mod_root(sm_keys)
            if mod_v:
                new_mod = mod_v
        else:
            sub_key = _pick_attr_name(state, val_node.slice)
            if sub_key:
                m_cont = _resolve_dict_container_mod(state, val_node.value)
                if m_cont == "__globals__":
                    if sub_key == "__builtins__":
                        new_mod = "builtins"
                    elif sub_key in state.mods:
                        new_mod = state.mods[sub_key]
                    elif sub_key in _KNOWN_MOD_NAMES and sub_key not in state.shadowed:
                        new_mod = sub_key
                    else:
                        unw_sub = _unwrap_globals_sym(state, sub_key)
                        new_sym = (unw_sub[0], unw_sub[1]) if unw_sub is not None else (m_cont, sub_key)
                elif m_cont:
                    new_sym = (m_cont, sub_key)
                else:
                    dm = _resolve_dict_mod_name(state, val_node.value, sub_key)
                    if dm:
                        new_mod = dm
    elif isinstance(val_node, ast.Name):
        if val_node.id in _BUILTIN_SINK_NAMES and val_node.id not in state.shadowed:
            new_sym = ("builtins", val_node.id)
        elif val_node.id in ("globals", "vars") and val_node.id not in state.shadowed:
            new_sym = ("builtins", val_node.id)
        elif val_node.id in state.syms:
            new_sym = state.syms[val_node.id]
        if val_node.id in state.mods:
            new_mod = state.mods[val_node.id]
        elif val_node.id in _KNOWN_MOD_NAMES and val_node.id not in state.shadowed:
            new_mod = "builtins" if val_node.id == "__builtins__" else val_node.id
        if val_node.id in state.consts:
            new_const = list(state.consts[val_node.id])
        if val_node.id in state.dicts:
            new_dict = list(state.dicts[val_node.id])
    return new_const, new_dict, new_sym, new_mod


def _apply_name_binding(state: _ScopeState, tgt_id: str, binding: _Binding) -> None:
    new_const, new_dict, new_sym, new_mod = binding
    state.consts.pop(tgt_id, None)
    state.dicts.pop(tgt_id, None)
    state.syms.pop(tgt_id, None)
    state.mods.pop(tgt_id, None)
    if new_const is not None:
        state.consts[tgt_id] = new_const
    if new_dict is not None:
        state.dicts[tgt_id] = new_dict
    if new_sym is not None:
        state.syms[tgt_id] = new_sym
        if tgt_id in ("eval", "exec"):
            state.shadowed.discard(tgt_id)
    elif tgt_id in ("eval", "exec") or (new_mod is None and tgt_id in _KNOWN_MOD_NAMES):
        state.shadowed.add(tgt_id)
    if new_mod is not None:
        state.mods[tgt_id] = new_mod
        if tgt_id in _KNOWN_MOD_NAMES:
            state.shadowed.discard(tgt_id)


def _assign_single(state: _ScopeState, tgt: ast.AST, val_node: ast.AST) -> None:
    if (
        isinstance(tgt, (ast.Tuple, ast.List))
        and isinstance(val_node, (ast.Tuple, ast.List))
        and len(tgt.elts) == len(val_node.elts)
    ):
        pending: list[tuple[ast.AST, ast.AST, _Binding | None, tuple[str, list[str], ast.AST] | None]] = []
        for sub_t, sub_v in zip(tgt.elts, val_node.elts):
            if isinstance(sub_t, ast.Name):
                pending.append((sub_t, sub_v, _compute_name_binding(state, sub_t.id, sub_v), None))
            elif (
                isinstance(sub_t, ast.Subscript)
                and isinstance(sub_t.value, ast.Name)
                and sub_t.value.id in state.dicts
            ):
                k_cands = _eval_str_exprs(state, sub_t.slice)
                snap_v = _snapshot_dict_value_node(state, sub_v) if k_cands else sub_v
                pending.append((sub_t, sub_v, None, (sub_t.value.id, k_cands, snap_v)))
            else:
                pending.append((sub_t, sub_v, None, None))
        for sub_t, sub_v, bnd, sub_snap in pending:
            if isinstance(sub_t, ast.Name) and bnd is not None:
                _apply_name_binding(state, sub_t.id, bnd)
            elif sub_snap is not None:
                dict_id, k_cands, snap_v = sub_snap
                if k_cands:
                    state.dicts[dict_id] = state.dicts[dict_id] + [
                        ast.Dict(keys=[ast.Constant(value=kc) for kc in k_cands], values=[snap_v for _ in k_cands])
                    ]
            else:
                _assign_single(state, sub_t, sub_v)
        return
    if isinstance(tgt, ast.Name):
        _apply_name_binding(state, tgt.id, _compute_name_binding(state, tgt.id, val_node))
    elif isinstance(tgt, ast.Subscript):
        if isinstance(tgt.value, ast.Name) and tgt.value.id in state.dicts:
            k_cands = _eval_str_exprs(state, tgt.slice)
            if k_cands:
                snap_val = _snapshot_dict_value_node(state, val_node)
                state.dicts[tgt.value.id] = state.dicts[tgt.value.id] + [
                    ast.Dict(keys=[ast.Constant(value=kc) for kc in k_cands], values=[snap_val for _ in k_cands])
                ]
        elif _resolve_dict_container_mod(state, tgt.value) == "__globals__" or _is_sys_modules_attr(state, tgt.value):
            k_cands = _eval_str_exprs(state, tgt.slice)
            if k_cands:
                _, _, rhs_sym, rhs_mod = _compute_name_binding(state, k_cands[0], val_node)
                for kc in k_cands:
                    if rhs_mod is not None:
                        state.mods[kc] = rhs_mod
                    if rhs_sym is not None:
                        state.syms[kc] = rhs_sym


def _apply_dict_method_mutation(state: _ScopeState, node: ast.Call, fn: ast.AST) -> None:
    if not isinstance(fn, ast.Attribute):
        return
    is_glob_or_sm = (
        _resolve_dict_container_mod(state, fn.value) == "__globals__"
        or _is_sys_modules_attr(state, fn.value)
    )
    if is_glob_or_sm:
        if fn.attr == "update":
            def _bind_glob_sm(kc_s: str, vn_s: ast.AST) -> None:
                _, _, r_sym, r_mod = _compute_name_binding(state, kc_s, vn_s)
                if r_mod is not None:
                    state.mods[kc_s] = r_mod
                if r_sym is not None:
                    state.syms[kc_s] = r_sym

            def _apply_dict_expr_to_glob_sm(expr: ast.AST, _seen_d: frozenset[str] = frozenset()) -> None:
                if isinstance(expr, ast.Dict):
                    for k_n, v_n in zip(expr.keys, expr.values):
                        if k_n is not None:
                            for kc in _eval_str_exprs(state, k_n):
                                _bind_glob_sm(kc, v_n)
                        else:
                            _apply_dict_expr_to_glob_sm(v_n, _seen_d)
                elif isinstance(expr, ast.Name) and expr.id in state.dicts and expr.id not in _seen_d:
                    next_seen = _seen_d | {expr.id}
                    for d_n in state.dicts[expr.id]:
                        _apply_dict_expr_to_glob_sm(d_n, next_seen)
                elif isinstance(expr, (ast.List, ast.Tuple)):
                    for elt in expr.elts:
                        if isinstance(elt, (ast.List, ast.Tuple)) and len(elt.elts) == 2:
                            for kc in _eval_str_exprs(state, elt.elts[0]):
                                _bind_glob_sm(kc, elt.elts[1])
                elif isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.BitOr):
                    _apply_dict_expr_to_glob_sm(expr.left, _seen_d)
                    _apply_dict_expr_to_glob_sm(expr.right, _seen_d)

            if node.args:
                _apply_dict_expr_to_glob_sm(node.args[0])
            for kw in node.keywords:
                if kw.arg:
                    _bind_glob_sm(kw.arg, kw.value)
                elif kw.arg is None:
                    _apply_dict_expr_to_glob_sm(kw.value)
        elif fn.attr == "setdefault" and len(node.args) >= 2:
            for kc in _eval_str_exprs(state, node.args[0]):
                _, _, r_sym, r_mod = _compute_name_binding(state, kc, node.args[1])
                if r_mod is not None:
                    state.mods[kc] = r_mod
                if r_sym is not None:
                    state.syms[kc] = r_sym
        return
    if not (isinstance(fn.value, ast.Name) and fn.value.id in state.dicts):
        return
    if fn.attr == "update":
        extra_dicts: list[ast.AST] = []
        if node.args:
            a0 = node.args[0]
            if isinstance(a0, ast.Dict):
                snap_vs = [_snapshot_dict_value_node(state, v) for v in a0.values]
                extra_dicts.append(ast.Dict(keys=list(a0.keys), values=snap_vs))
            elif isinstance(a0, ast.Name) and a0.id in state.dicts:
                extra_dicts.extend(state.dicts[a0.id])
            elif isinstance(a0, (ast.Call, ast.Name)) or (
                isinstance(a0, ast.BinOp) and isinstance(a0.op, ast.BitOr)
            ):
                extra_dicts.append(_snapshot_dict_expr(state, a0))
            elif isinstance(a0, (ast.List, ast.Tuple)):
                ks: list[ast.expr | None] = []
                vs: list[ast.expr] = []
                for elt in a0.elts:
                    if isinstance(elt, (ast.Tuple, ast.List)) and len(elt.elts) == 2:
                        snap_v = _snapshot_dict_value_node(state, elt.elts[1])
                        for kc in _eval_str_exprs(state, elt.elts[0]):
                            ks.append(ast.Constant(value=kc))
                            vs.append(snap_v)
                if ks:
                    extra_dicts.append(ast.Dict(keys=ks, values=vs))
        if node.keywords:
            snapped_kws = [
                ast.keyword(arg=kw.arg, value=_snapshot_dict_value_node(state, kw.value))
                for kw in node.keywords
            ]
            extra_dicts.append(
                ast.Call(func=ast.Name(id="dict", ctx=ast.Load()), args=[], keywords=snapped_kws)
            )
        if extra_dicts:
            state.dicts[fn.value.id] = state.dicts[fn.value.id] + extra_dicts
    elif fn.attr == "setdefault" and len(node.args) >= 2:
        sd_ks = _eval_str_exprs(state, node.args[0])
        if sd_ks:
            snap_val = _snapshot_dict_value_node(state, node.args[1])
            state.dicts[fn.value.id] = state.dicts[fn.value.id] + [
                ast.Dict(keys=[ast.Constant(value=kc) for kc in sd_ks], values=[snap_val for _ in sd_ks])
            ]


# ---------------------------------------------------------------------------
# Sink rules
# ---------------------------------------------------------------------------


def _check_ssl_attr_assign(
    state: _ScopeState,
    tgt: ast.AST,
    val_node: ast.AST,
    lineno: int,
    sinks: list[str],
) -> None:
    if not isinstance(tgt, ast.Attribute):
        return
    if tgt.attr == "verify_mode" and _is_ssl_cert_none(state, val_node):
        sinks.append(f"line {lineno}: ssl.CERT_NONE disables TLS verification (verify_mode)")
    elif tgt.attr == "check_hostname" and _is_falsy_verify(state, val_node):
        sinks.append(f"line {lineno}: TLS hostname verification disabled (check_hostname=False)")


def _check_call_sinks(
    state: _ScopeState,
    node: ast.Call,
    resolved_mod: str,
    resolved_attr: str,
    lineno: int,
    sinks: list[str],
) -> None:
    if resolved_mod == "builtins" and resolved_attr in ("eval", "exec"):
        sinks.append(f"line {lineno}: builtins.{resolved_attr}()")
    elif resolved_mod == "os" and (resolved_attr in ("system", "popen") or resolved_attr in _OS_EXEC_SPAWN_FUNCS):
        sinks.append(f"line {lineno}: os.{resolved_attr}()")
    elif resolved_mod == "asyncio" and resolved_attr == "create_subprocess_shell":
        sinks.append(f"line {lineno}: asyncio.create_subprocess_shell() invokes shell")
    elif resolved_mod == "ssl" and resolved_attr == "_create_unverified_context":
        sinks.append(f"line {lineno}: ssl._create_unverified_context() disables TLS verification")
    elif resolved_mod == "subprocess":
        if resolved_attr in ("getoutput", "getstatusoutput"):
            sinks.append(f"line {lineno}: subprocess.{resolved_attr}() invokes shell")
        else:
            flagged_shell = False
            for sv in _extract_call_kw_values(state, node, "shell"):
                if _is_truthy_const(state, sv):
                    sinks.append(f"line {lineno}: subprocess.{resolved_attr}(shell=True)")
                    flagged_shell = True
                    break
            if (
                not flagged_shell
                and resolved_attr in _SUBPROCESS_SHELL_POSITIONAL_FUNCS
                and len(node.args) > 8
                and _is_truthy_const(state, node.args[8])
            ):
                sinks.append(f"line {lineno}: subprocess.{resolved_attr}(shell=True positional)")
    elif resolved_mod.lower() in _PY_UNSAFE_DESER_MODS and resolved_attr in ("load", "loads", "Unpickler"):
        sinks.append(f"line {lineno}: {resolved_mod}.{resolved_attr}() unsafe deserialization")
    elif resolved_mod == "shelve" and resolved_attr == "open":
        sinks.append(f"line {lineno}: shelve.open() unsafe deserialization")
    elif resolved_mod == "yaml" and resolved_attr in ("unsafe_load", "unsafe_load_all"):
        sinks.append(f"line {lineno}: yaml.{resolved_attr}() unsafe deserialization")
    elif resolved_mod == "yaml" and resolved_attr in ("load", "load_all"):
        loaders = _extract_call_kw_values(state, node, "Loader")
        if len(node.args) >= 2:
            loaders.append(node.args[1])
        if not loaders or not all(_loader_is_safe(state, lv) for lv in loaders):
            sinks.append(f"line {lineno}: yaml.{resolved_attr}() without SafeLoader")

    call_hint = (resolved_mod or "").lower() in _PY_HTTP_CALL_HINTS or (resolved_attr or "").lower() in _PY_HTTP_CALL_HINTS
    if call_hint:
        for vv in _extract_call_kw_values(state, node, "verify"):
            if _is_falsy_verify(state, vv):
                sinks.append(f"line {lineno}: TLS verification disabled (verify=False)")
                break


# ---------------------------------------------------------------------------
# Analyzer driver
# ---------------------------------------------------------------------------


_MAX_AST_DEPTH = 256


class _PythonSinkAnalyzer:
    def __init__(self) -> None:
        self.sinks: list[str] = []
        self._depth = 0

    def visit_scope(self, body_nodes: list[ast.AST], state: _ScopeState) -> None:
        if self._depth >= _MAX_AST_DEPTH:
            return
        self._depth += 1
        try:
            local = state.copy()
            _collect_scope_imports(body_nodes, local)
            deferred_fns: list[tuple[list[ast.AST], _ScopeState]] = []
            for st in body_nodes:
                self._scan_node(st, local, deferred_fns)
            for fn_body, def_state in deferred_fns:
                self.visit_scope(fn_body, def_state.merge_deferred_from(local))
        finally:
            self._depth -= 1

    def _run_branches(
        self,
        branches: list[list[ast.AST]],
        state: _ScopeState,
        deferred_fns: list[tuple[list[ast.AST], _ScopeState]],
    ) -> None:
        pre = state.copy()
        branch_states: list[_ScopeState] = []
        for b_stmts in branches:
            state.restore(pre)
            for b_st in b_stmts:
                self._scan_node(b_st, state, deferred_fns)
            branch_states.append(state.copy())
        _merge_branch_states(state, pre.shadowed, branch_states)

    def _scan_func_def(
        self,
        node: ast.FunctionDef | ast.AsyncFunctionDef,
        state: _ScopeState,
        deferred_fns: list[tuple[list[ast.AST], _ScopeState]],
    ) -> None:
        # Decorators, default args, and annotations execute in the enclosing scope
        for dec in node.decorator_list:
            self._scan_node(dec, state, deferred_fns)
        for d in node.args.defaults:
            self._scan_node(d, state, deferred_fns)
        for kd in node.args.kw_defaults:
            if kd is not None:
                self._scan_node(kd, state, deferred_fns)
        for arg in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs):
            if arg.annotation is not None:
                self._scan_node(arg.annotation, state, deferred_fns)
        if node.args.vararg and node.args.vararg.annotation is not None:
            self._scan_node(node.args.vararg.annotation, state, deferred_fns)
        if node.args.kwarg and node.args.kwarg.annotation is not None:
            self._scan_node(node.args.kwarg.annotation, state, deferred_fns)
        if node.returns is not None:
            self._scan_node(node.returns, state, deferred_fns)
        state.syms.pop(node.name, None)
        state.mods.pop(node.name, None)
        if node.name in ("eval", "exec"):
            state.shadowed.add(node.name)
        fn_state = state.copy()
        param_names = [a.arg for a in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs)]
        if node.args.vararg:
            param_names.append(node.args.vararg.arg)
        if node.args.kwarg:
            param_names.append(node.args.kwarg.arg)
        _shadow_names(fn_state, param_names)
        deferred_fns.append((node.body, fn_state))

    def _scan_class_def(
        self,
        node: ast.ClassDef,
        state: _ScopeState,
        deferred_fns: list[tuple[list[ast.AST], _ScopeState]],
    ) -> None:
        for dec in node.decorator_list:
            self._scan_node(dec, state, deferred_fns)
        for base in node.bases:
            self._scan_node(base, state, deferred_fns)
        for kw in node.keywords:
            self._scan_node(kw.value, state, deferred_fns)
        state.syms.pop(node.name, None)
        state.mods.pop(node.name, None)
        if node.name in ("eval", "exec"):
            state.shadowed.add(node.name)
        self.visit_scope(node.body, state)

    def _scan_aug_assign(self, node: ast.AugAssign, state: _ScopeState) -> None:
        if not isinstance(node.target, ast.Name):
            return
        tid = node.target.id
        if (
            isinstance(node.op, ast.BitOr)
            and tid in state.dicts
            and (
                isinstance(node.value, (ast.Dict, ast.Call, ast.Name))
                or (isinstance(node.value, ast.BinOp) and isinstance(node.value.op, ast.BitOr))
            )
        ):
            state.dicts[tid] = state.dicts[tid] + [node.value]
        elif isinstance(node.op, ast.Add) and tid in state.consts:
            rhs_list = _eval_str_exprs(state, node.value)
            if rhs_list:
                combined_s: list[str] = []
                for v in state.consts[tid]:
                    if isinstance(v, str):
                        for r in rhs_list:
                            c_val = v + r
                            if c_val not in combined_s:
                                combined_s.append(c_val)
                                if len(combined_s) >= 16:
                                    break
                    if len(combined_s) >= 16:
                        break
                state.consts[tid] = combined_s
            else:
                state.consts.pop(tid, None)
        elif isinstance(node.op, ast.BitOr) and tid in state.consts:
            rhs_b = _eval_bool_const(state, node.value)
            if rhs_b:
                state.consts[tid] = [bool(v) or b for v in state.consts[tid] for b in rhs_b]
            else:
                state.consts.pop(tid, None)
        else:
            state.consts.pop(tid, None)

    def _scan_node(
        self,
        node: ast.AST,
        state: _ScopeState,
        deferred_fns: list[tuple[list[ast.AST], _ScopeState]],
    ) -> None:
        if self._depth >= _MAX_AST_DEPTH:
            return
        self._depth += 1
        try:
            self._scan_node_inner(node, state, deferred_fns)
        finally:
            self._depth -= 1

    def _scan_node_inner(
        self,
        node: ast.AST,
        state: _ScopeState,
        deferred_fns: list[tuple[list[ast.AST], _ScopeState]],
    ) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            self._scan_func_def(node, state, deferred_fns)
            return
        if isinstance(node, ast.ClassDef):
            self._scan_class_def(node, state, deferred_fns)
            return
        if isinstance(node, ast.Lambda):
            for d in node.args.defaults:
                self._scan_node(d, state, deferred_fns)
            for kd in node.args.kw_defaults:
                if kd is not None:
                    self._scan_node(kd, state, deferred_fns)
            lam_state = state.copy()
            param_names = [a.arg for a in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs)]
            if node.args.vararg:
                param_names.append(node.args.vararg.arg)
            if node.args.kwarg:
                param_names.append(node.args.kwarg.arg)
            _shadow_names(lam_state, param_names)
            self._scan_node(node.body, lam_state, deferred_fns)
            return
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            comp_state = state.copy()
            target_names: list[str] = []
            for gi, gen in enumerate(node.generators):
                iter_state = state if gi == 0 else comp_state
                self._scan_node(gen.iter, iter_state, deferred_fns)
                target_names.extend(_iter_target_names(gen.target))
                _shadow_names(comp_state, target_names)
                for if_expr in gen.ifs:
                    self._scan_node(if_expr, comp_state, deferred_fns)
            if isinstance(node, ast.DictComp):
                self._scan_node(node.key, comp_state, deferred_fns)
                self._scan_node(node.value, comp_state, deferred_fns)
            else:
                self._scan_node(node.elt, comp_state, deferred_fns)
            for wt in _collect_comp_walrus_targets(node):
                _apply_name_binding(
                    state,
                    wt,
                    (
                        list(comp_state.consts[wt]) if wt in comp_state.consts else None,
                        list(comp_state.dicts[wt]) if wt in comp_state.dicts else None,
                        comp_state.syms.get(wt),
                        comp_state.mods.get(wt),
                    ),
                )
            return
        if isinstance(node, ast.Call):
            fn = node.func
            while isinstance(fn, ast.NamedExpr):
                fn = fn.value
            lineno = getattr(node, "lineno", 0)
            self._scan_node(node.func, state, deferred_fns)
            resolved_mod, resolved_attr, bare_sink = _resolve_call_target(state, fn)
            for arg in node.args:
                self._scan_node(arg, state, deferred_fns)
            for kw in node.keywords:
                self._scan_node(kw.value, state, deferred_fns)
            if bare_sink is not None:
                self.sinks.append(f"line {lineno}: bare {bare_sink}()")
            _check_call_sinks(state, node, resolved_mod, resolved_attr, lineno, self.sinks)
            _apply_dict_method_mutation(state, node, fn)
            return

        if isinstance(node, ast.If):
            self._scan_node(node.test, state, deferred_fns)
            self._run_branches([node.body, node.orelse], state, deferred_fns)
            return
        if isinstance(node, (ast.For, ast.AsyncFor)):
            self._scan_node(node.iter, state, deferred_fns)
            self._scan_node(node.target, state, deferred_fns)
            self._run_branches([node.body, node.orelse, []], state, deferred_fns)
            return
        if isinstance(node, ast.While):
            self._scan_node(node.test, state, deferred_fns)
            self._run_branches([node.body, node.orelse, []], state, deferred_fns)
            return
        if isinstance(node, ast.Try) or (_TRY_STAR_CLS is not None and isinstance(node, _TRY_STAR_CLS)):
            for h in node.handlers:
                if h.type is not None:
                    self._scan_node(h.type, state, deferred_fns)
            # In Python, `else:` executes sequentially only after `try:` completes without exception
            try_no_exc = list(node.body) + list(node.orelse)
            branches_try: list[list[ast.AST]] = [try_no_exc] + [h.body for h in node.handlers]
            self._run_branches(branches_try, state, deferred_fns)
            for f_st in node.finalbody:
                self._scan_node(f_st, state, deferred_fns)
            return
        if _MATCH_CLS is not None and isinstance(node, _MATCH_CLS):
            self._scan_node(node.subject, state, deferred_fns)
            match_pre = state.copy()
            branches_match: list[_ScopeState] = []
            has_wildcard = False
            for c in node.cases:
                case_state = match_pre.copy()
                if c.guard is not None:
                    self._scan_node(c.guard, case_state, deferred_fns)
                if isinstance(c.pattern, ast.MatchAs) and c.pattern.pattern is None and c.guard is None:
                    has_wildcard = True
                for b_st in c.body:
                    self._scan_node(b_st, case_state, deferred_fns)
                branches_match.append(case_state)
            if not has_wildcard:
                branches_match.append(match_pre.copy())
            _merge_branch_states(state, match_pre.shadowed, branches_match)
            return

        for child in ast.iter_child_nodes(node):
            self._scan_node(child, state, deferred_fns)

        # Update consts/dicts sequentially after scanning the assignment RHS;
        # clear stale entries on non-literal reassignment so old values don't leak.
        if isinstance(node, ast.Assign):
            lineno = getattr(node, "lineno", 0)
            if len(node.targets) > 1:
                pending: list[tuple[ast.AST, _Binding | None]] = []
                for tgt in node.targets:
                    _check_ssl_attr_assign(state, tgt, node.value, lineno, self.sinks)
                    if isinstance(tgt, ast.Name):
                        pending.append((tgt, _compute_name_binding(state, tgt.id, node.value)))
                    else:
                        pending.append((tgt, None))
                for tgt, bnd in pending:
                    if isinstance(tgt, ast.Name) and bnd is not None:
                        _apply_name_binding(state, tgt.id, bnd)
                    else:
                        _assign_single(state, tgt, node.value)
            else:
                for tgt in node.targets:
                    _check_ssl_attr_assign(state, tgt, node.value, lineno, self.sinks)
                    _assign_single(state, tgt, node.value)
        elif isinstance(node, ast.AugAssign):
            self._scan_aug_assign(node, state)
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            _check_ssl_attr_assign(state, node.target, node.value, getattr(node, "lineno", 0), self.sinks)
            _assign_single(state, node.target, node.value)
        elif isinstance(node, ast.NamedExpr):
            _assign_single(state, node.target, node.value)


def _find_python_ast_sinks(tree: ast.AST) -> list[str]:
    analyzer = _PythonSinkAnalyzer()
    top_body = getattr(tree, "body", [])
    if isinstance(top_body, list):
        analyzer.visit_scope(top_body, _ScopeState())
    return analyzer.sinks
