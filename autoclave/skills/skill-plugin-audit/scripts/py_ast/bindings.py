#!/usr/bin/env python3
"""Name binding, dict mutation tracking, and call-target resolution for Python AST analysis."""

from __future__ import annotations

import ast
import sys

sys.dont_write_bytecode = True

from .rules import (
    _BUILTIN_SINK_NAMES,
    _DANGER_ATTRS,
    _DANGER_MODS,
    _KNOWN_MOD_NAMES,
    _Binding,
)
from .state import (
    _BoundSym,
    _ScopeState,
    _eval_bool_const,
    _eval_str_exprs,
    _pick_attr_name,
    _pick_danger_mod_root,
)
from .resolver import (
    _is_globals_call,
    _is_sys_modules_attr,
    _is_vars_call,
    _resolve_dict_callable_sym,
    _resolve_dict_container_mod,
    _resolve_dict_get_target,
    _resolve_dict_mod_name,
    _resolve_dyn_import_mod,
    _resolve_getattr_target,
    _unwrap_globals_sym,
)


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
            for bn in val_node.values:
                b_c, b_d, b_s, b_m = _compute_name_binding(state, tgt_id, bn)
                if b_s is not None and new_sym is None:
                    new_sym = b_s
                if b_m is not None and new_mod is None:
                    new_mod = b_m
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
        if isinstance(val_node, ast.IfExp):
            cand_nodes: list[ast.AST] = [val_node.body, val_node.orelse]
        elif isinstance(val_node, ast.Subscript) and isinstance(val_node.value, (ast.List, ast.Tuple)):
            cand_nodes = list(val_node.value.elts)
        else:
            cand_nodes = []
        for cn in cand_nodes:
            _, _, c_s, c_m = _compute_name_binding(state, tgt_id, cn)
            if c_s is not None and new_sym is None:
                new_sym = c_s
            if c_m is not None and new_mod is None:
                new_mod = c_m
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
        if (
            isinstance(val_node.func, ast.Attribute)
            and val_node.func.attr == "copy"
            and not val_node.args
            and not val_node.keywords
        ):
            if _is_sys_modules_attr(state, val_node.func.value):
                new_mod = "__sys_modules__"
            else:
                cm_copy = _resolve_dict_container_mod(state, val_node.func.value)
                if cm_copy:
                    new_mod = cm_copy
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
        elif val_node.id in ("globals", "vars", "locals") and val_node.id not in state.shadowed:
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
            merged: list[ast.AST] = list(state.dicts[fn.value.id])
            seen_ids = {id(n) for n in merged}
            for dn in extra_dicts:
                if id(dn) not in seen_ids:
                    seen_ids.add(id(dn))
                    merged.append(dn)
            state.dicts[fn.value.id] = merged[-64:]
    elif fn.attr == "setdefault" and len(node.args) >= 2:
        sd_ks = _eval_str_exprs(state, node.args[0])
        if sd_ks:
            snap_val = _snapshot_dict_value_node(state, node.args[1])
            merged_sd = state.dicts[fn.value.id] + [
                ast.Dict(keys=[ast.Constant(value=kc) for kc in sd_ks], values=[snap_val for _ in sd_ks])
            ]
            state.dicts[fn.value.id] = merged_sd[-64:]


def _resolve_call_target(state: _ScopeState, fn: ast.AST, _depth: int = 0) -> tuple[str, str, str | None]:
    """Return `(resolved_mod, resolved_attr, bare_sink_name)` for a call's callee node."""
    if _depth > 8:
        return "", "", None
    while isinstance(fn, ast.NamedExpr):
        fn = fn.value
    if isinstance(fn, ast.IfExp):
        for branch_n in (fn.body, fn.orelse):
            rm, ra, bs = _resolve_call_target(state, branch_n, _depth + 1)
            if rm or ra or bs:
                return rm, ra, bs
        return "", "", None
    if isinstance(fn, ast.BoolOp):
        for val_n in fn.values:
            rm, ra, bs = _resolve_call_target(state, val_n, _depth + 1)
            if rm or ra or bs:
                return rm, ra, bs
        return "", "", None
    if isinstance(fn, ast.Subscript) and isinstance(fn.value, (ast.List, ast.Tuple)):
        for elt_n in fn.value.elts:
            rm, ra, bs = _resolve_call_target(state, elt_n, _depth + 1)
            if rm or ra or bs:
                return rm, ra, bs
        return "", "", None
    ga_resolved = (
        (_resolve_getattr_target(state, fn, _depth + 1) or _resolve_dict_get_target(state, fn))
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
        if isinstance(fn_val, (ast.IfExp, ast.BoolOp)) or (
            isinstance(fn_val, ast.Subscript) and isinstance(fn_val.value, (ast.List, ast.Tuple))
        ):
            if isinstance(fn_val, ast.IfExp):
                cand_recvs = [fn_val.body, fn_val.orelse]
            elif isinstance(fn_val, ast.BoolOp):
                cand_recvs = list(fn_val.values)
            else:
                cand_recvs = list(fn_val.value.elts)
            for cr in cand_recvs:
                rm, ra, bs = _resolve_call_target(
                    state, ast.Attribute(value=cr, attr=resolved_attr, ctx=ast.Load()), _depth + 1
                )
                if rm or ra or bs:
                    return rm, ra, bs
            return "", resolved_attr, None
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

