#!/usr/bin/env python3
"""Scope state, branch merging, and constant evaluators for Python AST analysis."""

from __future__ import annotations

import ast
import sys
from dataclasses import dataclass, field
from typing import Any, Iterator

sys.dont_write_bytecode = True

from .rules import (
    _DANGER_ATTRS,
    _DANGER_MODS,
    _PY_SAFE_YAML_LOADERS,
    _STAR_EXPORTS,
    _TRY_STAR_CLS,
)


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
            dst_c = merged.consts.setdefault(k, [])
            seen_c = {(type(x), x) for x in dst_c}
            for v in vals:
                sig = (type(v), v)
                if sig not in seen_c:
                    seen_c.add(sig)
                    dst_c.append(v)
            if len(dst_c) > 16:
                merged.consts[k] = dst_c[-16:]
        for k, nodes in final_state.dicts.items():
            if k in merged.shadowed:
                continue
            dst_d = merged.dicts.setdefault(k, [])
            seen_d = {id(n) for n in dst_d}
            for dn in nodes:
                if id(dn) not in seen_d:
                    seen_d.add(id(dn))
                    dst_d.append(dn)
            if len(dst_d) > 64:
                merged.dicts[k] = dst_d[-64:]
        return merged


class _BoundSym(ast.AST):
    """Synthetic AST leaf holding a snapshotted `(module, attr)` symbol binding."""

    _fields = ()

    def __init__(self, sym: tuple[str, str]) -> None:
        super().__init__()
        self.sym = sym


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
            if len(lst_d) > 64:
                out_d[k] = lst_d[-64:]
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
    # Only retain a safe YAML loader if EVERY branch binds it to a safe YAML loader
    for k in list(out_s.keys()):
        sym = out_s[k]
        if sym[0] == "yaml" and sym[1] in _PY_SAFE_YAML_LOADERS:
            if not all(
                (bs.syms.get(k) is not None and bs.syms[k][0] == "yaml" and bs.syms[k][1] in _PY_SAFE_YAML_LOADERS)
                for bs in branch_states
            ):
                del out_s[k]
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
        return _is_falsy_verify(state, val_node.args[0]) or (False in _eval_bool_const(state, val_node.args[0]))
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
            if isinstance(v, str) and v not in out_s:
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

