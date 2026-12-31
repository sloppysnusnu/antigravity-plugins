#!/usr/bin/env python3
"""Name binding, dict mutation tracking, and call-target resolution for Python AST analysis."""

from __future__ import annotations

import ast
import sys
from typing import Any

sys.dont_write_bytecode = True

from .rules import (
    _KNOWN_MOD_NAMES,
    _Binding,
)
from .state import (
    _BoundSym,
    _ScopeState,
    _eval_bool_const,
    _eval_str_exprs,
    _iter_target_names,
    _merge_branch_states,
)
from .resolver import (
    _MAX_RESOLVE_DEPTH,
    _resolve_dict_container_mod,
    _resolve_expr,
)

_CONTAINER_MUTATION_TAGS = frozenset({"__globals__", "__sys_modules__"})


def _append_dicts_bounded(existing: list[ast.AST], extra: list[ast.AST]) -> list[ast.AST]:
    merged: list[ast.AST] = list(existing)
    seen_ids = {id(n) for n in merged}
    for dn in extra:
        if id(dn) not in seen_ids:
            seen_ids.add(id(dn))
            merged.append(dn)
    return merged[-64:]


def _snapshot_dict_value_node(state: _ScopeState, val_node: ast.AST) -> ast.AST:
    """Snapshot a Name/Attribute/Call/Subscript RHS so later rebinding cannot erase tracked dict entries."""
    v = val_node
    while isinstance(v, ast.NamedExpr):
        v = v.value
    if isinstance(v, (ast.Name, ast.Attribute, ast.Call, ast.Subscript)):
        res = _resolve_expr(state, v)
        if res.bare:
            return _BoundSym(("builtins", res.bare))
        if res.sym is not None and res.sym[0] != "__globals__":
            return _BoundSym(res.sym)
        if res.mod:
            return _BoundSym(("__mod__", res.mod))
        if res.container:
            return _BoundSym(("__mod__", res.container))
    if isinstance(v, ast.Name) and v.id in state.consts and len(state.consts[v.id]) == 1:
        return ast.Constant(value=state.consts[v.id][0])
    return val_node


def _snapshot_dict_expr(state: _ScopeState, node: ast.AST, _depth: int = 0) -> ast.AST:
    """Snapshot RHS symbols/modules inside dict literals, `|` merges, `dict(...)`, and dict-yielding expressions."""
    if _depth > 8:
        return node
    if isinstance(node, ast.Name) and node.id in state.dicts:
        dicts = state.dicts[node.id]
        if len(dicts) == 1:
            return dicts[0]
        return ast.Dict(keys=[None for _ in dicts], values=list(dicts))
    if isinstance(node, ast.Dict):
        return ast.Dict(
            keys=list(node.keys),
            values=[
                _snapshot_dict_value_node(state, v) if k is not None else _snapshot_dict_expr(state, v, _depth + 1)
                for k, v in zip(node.keys, node.values)
            ],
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
        seq = (
            ast.List(elts=elts, ctx=ast.Load())
            if isinstance(node.value, ast.List)
            else ast.Tuple(elts=elts, ctx=ast.Load())
        )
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

    res = _resolve_expr(state, val_node)
    new_sym: tuple[str, str] | None = res.sym
    new_mod: str | None = res.mod or res.container or None

    if isinstance(val_node, ast.Constant):
        new_const = [val_node.value]
    elif isinstance(val_node, (ast.BinOp, ast.JoinedStr)) and (
        isinstance(val_node, ast.JoinedStr) or isinstance(val_node.op, ast.Add)
    ):
        folded_list = _eval_str_exprs(state, val_node)
        if folded_list:
            new_const = list(folded_list)[:16]
    elif isinstance(val_node, (ast.BoolOp, ast.UnaryOp)) or (
        isinstance(val_node, ast.Call)
        and isinstance(val_node.func, ast.Name)
        and val_node.func.id == "bool"
        and len(val_node.args) == 1
    ):
        b_vals = _eval_bool_const(state, val_node)
        if b_vals:
            new_const = list(b_vals)[:16]
    elif isinstance(val_node, ast.Name):
        if val_node.id in state.consts:
            new_const = list(state.consts[val_node.id])[-16:]
        if val_node.id in state.dicts:
            new_dict = list(state.dicts[val_node.id])[-64:]

    is_dict_copy = (
        isinstance(val_node, ast.Call)
        and isinstance(val_node.func, ast.Attribute)
        and val_node.func.attr == "copy"
        and not val_node.args
        and isinstance(val_node.func.value, ast.Name)
        and val_node.func.value.id in state.dicts
    )
    if is_dict_copy:
        new_dict = list(state.dicts[val_node.func.value.id])[-64:]
    elif new_dict is None and (
        (
            isinstance(val_node, (ast.Dict, ast.BinOp, ast.IfExp, ast.BoolOp))
            and (not isinstance(val_node, ast.BinOp) or isinstance(val_node.op, ast.BitOr))
        )
        or (
            isinstance(val_node, ast.Subscript)
            and isinstance(val_node.value, (ast.List, ast.Tuple))
            and isinstance(val_node.slice, ast.Constant)
            and isinstance(val_node.slice.value, int)
            and not isinstance(val_node.slice.value, bool)
        )
        or (isinstance(val_node, ast.Call) and new_sym is None and new_mod is None)
    ):
        refs_self = bool(prev_dicts) and any(
            isinstance(n, ast.Name) and n.id == tgt_id for n in ast.walk(val_node)
        )
        snap_node = _snapshot_dict_expr(state, val_node)
        new_dict = _append_dicts_bounded(prev_dicts, [snap_node]) if (refs_self and prev_dicts) else [snap_node]

    return new_const, new_dict, new_sym, new_mod


def _apply_name_binding(state: _ScopeState, tgt_id: str, binding: _Binding) -> None:
    new_const, new_dict, new_sym, new_mod = binding
    state.consts.pop(tgt_id, None)
    state.dicts.pop(tgt_id, None)
    state.syms.pop(tgt_id, None)
    state.mods.pop(tgt_id, None)
    state.ambiguous_mods.discard(tgt_id)
    if new_const is not None:
        state.consts[tgt_id] = new_const[-16:]
    if new_dict is not None:
        state.dicts[tgt_id] = new_dict[-64:]
    if new_sym is not None:
        state.syms[tgt_id] = new_sym
        if tgt_id in ("eval", "exec"):
            if new_sym == ("builtins", tgt_id):
                state.shadowed.discard(tgt_id)
            else:
                state.shadowed.add(tgt_id)
    elif tgt_id in ("eval", "exec"):
        state.shadowed.add(tgt_id)
    if new_mod is not None:
        state.mods[tgt_id] = new_mod
        if tgt_id in _KNOWN_MOD_NAMES:
            state.shadowed.discard(tgt_id)
    elif tgt_id in _KNOWN_MOD_NAMES:
        state.shadowed.add(tgt_id)


def _bind_global_key(
    state: _ScopeState,
    kc: str,
    rhs_sym: tuple[str, str] | None,
    rhs_mod: str | None,
) -> None:
    state.consts.pop(kc, None)
    state.dicts.pop(kc, None)
    if rhs_sym is not None:
        state.syms[kc] = rhs_sym
        if kc in ("eval", "exec"):
            if rhs_sym == ("builtins", kc):
                state.shadowed.discard(kc)
            else:
                state.shadowed.add(kc)
    else:
        state.syms.pop(kc, None)
        if kc in ("eval", "exec"):
            state.shadowed.add(kc)
    if rhs_mod is not None:
        state.mods[kc] = rhs_mod
        if kc in _KNOWN_MOD_NAMES:
            state.shadowed.discard(kc)
    else:
        state.mods.pop(kc, None)
        if kc in _KNOWN_MOD_NAMES:
            if rhs_sym is not None:
                state.shadowed.add(kc)
            else:
                state.ambiguous_mods.add(kc)


def _assign_single(state: _ScopeState, tgt: ast.AST, val_node: ast.AST) -> None:
    if (
        isinstance(tgt, (ast.Tuple, ast.List))
        and isinstance(val_node, (ast.Tuple, ast.List))
        and len(tgt.elts) == len(val_node.elts)
        and not any(isinstance(e, ast.Starred) for e in tgt.elts)
        and not any(isinstance(e, ast.Starred) for e in val_node.elts)
    ):
        planned: list[tuple[str, Any]] = []

        def _collect_unpack(t_node: ast.AST, v_node: ast.AST) -> None:
            if (
                isinstance(t_node, (ast.Tuple, ast.List))
                and isinstance(v_node, (ast.Tuple, ast.List))
                and len(t_node.elts) == len(v_node.elts)
                and not any(isinstance(e, ast.Starred) for e in t_node.elts)
                and not any(isinstance(e, ast.Starred) for e in v_node.elts)
            ):
                for st, sv in zip(t_node.elts, v_node.elts):
                    _collect_unpack(st, sv)
                return
            if isinstance(t_node, ast.Name):
                planned.append(("name", (t_node.id, _compute_name_binding(state, t_node.id, v_node))))
            elif (
                isinstance(t_node, ast.Subscript)
                and isinstance(t_node.value, ast.Name)
                and t_node.value.id in state.dicts
            ):
                k_cands = _eval_str_exprs(state, t_node.slice)
                snap_v = _snapshot_dict_value_node(state, v_node) if k_cands else v_node
                planned.append(("dict", (t_node.value.id, k_cands, snap_v)))
            elif (
                isinstance(t_node, ast.Subscript)
                and _resolve_dict_container_mod(state, t_node.value) in _CONTAINER_MUTATION_TAGS
            ):
                k_cands = _eval_str_exprs(state, t_node.slice)
                if k_cands:
                    _, _, rhs_sym, rhs_mod = _compute_name_binding(state, k_cands[0], v_node)
                    planned.append(("glob", (k_cands, rhs_sym, rhs_mod)))
                else:
                    planned.append(("other", (t_node, v_node)))
            else:
                planned.append(("other", (t_node, v_node)))

        _collect_unpack(tgt, val_node)
        for kind, payload in planned:
            if kind == "name":
                nm, bnd = payload
                _apply_name_binding(state, nm, bnd)
            elif kind == "dict":
                dict_id, k_cands, snap_v = payload
                if k_cands and dict_id in state.dicts:
                    state.dicts[dict_id] = _append_dicts_bounded(
                        state.dicts[dict_id],
                        [ast.Dict(keys=[ast.Constant(value=kc) for kc in k_cands], values=[snap_v for _ in k_cands])],
                    )
            elif kind == "glob":
                k_cands, rhs_sym, rhs_mod = payload
                for kc in k_cands:
                    _bind_global_key(state, kc, rhs_sym, rhs_mod)
            else:
                sub_t, sub_v = payload
                _assign_single(state, sub_t, sub_v)
        return
    if isinstance(tgt, (ast.Tuple, ast.List)):
        for nm in _iter_target_names(tgt):
            _apply_name_binding(state, nm, (None, None, None, None))
        return
    if isinstance(tgt, ast.Name):
        _apply_name_binding(state, tgt.id, _compute_name_binding(state, tgt.id, val_node))
    elif isinstance(tgt, ast.Subscript):
        if isinstance(tgt.value, ast.Name) and tgt.value.id in state.dicts:
            k_cands = _eval_str_exprs(state, tgt.slice)
            if k_cands:
                snap_val = _snapshot_dict_value_node(state, val_node)
                state.dicts[tgt.value.id] = _append_dicts_bounded(
                    state.dicts[tgt.value.id],
                    [ast.Dict(keys=[ast.Constant(value=kc) for kc in k_cands], values=[snap_val for _ in k_cands])],
                )
        elif _resolve_dict_container_mod(state, tgt.value) in _CONTAINER_MUTATION_TAGS:
            k_cands = _eval_str_exprs(state, tgt.slice)
            if k_cands:
                _, _, rhs_sym, rhs_mod = _compute_name_binding(state, k_cands[0], val_node)
                for kc in k_cands:
                    _bind_global_key(state, kc, rhs_sym, rhs_mod)


def _apply_dict_method_mutation(state: _ScopeState, node: ast.Call, fn: ast.AST) -> None:
    if not isinstance(fn, ast.Attribute):
        return
    if _resolve_dict_container_mod(state, fn.value) in _CONTAINER_MUTATION_TAGS:
        if fn.attr == "update":
            def _bind_glob_sm(tgt_st: _ScopeState, kc_s: str, vn_s: ast.AST) -> None:
                _, _, r_sym, r_mod = _compute_name_binding(tgt_st, kc_s, vn_s)
                _bind_global_key(tgt_st, kc_s, r_sym, r_mod)

            _budget_glob = [256]

            def _apply_dict_expr_to_glob_sm(
                tgt_st: _ScopeState,
                expr: ast.AST,
                _seen_d: frozenset[str] = frozenset(),
                _visited: frozenset[int] = frozenset(),
                _depth: int = 0,
            ) -> None:
                if _depth > _MAX_RESOLVE_DEPTH or _budget_glob[0] <= 0:
                    return
                nid = id(expr)
                if nid in _visited:
                    return
                next_vis = _visited | {nid}
                _budget_glob[0] -= 1
                if isinstance(expr, ast.Dict):
                    for k_n, v_n in zip(expr.keys, expr.values):
                        if k_n is not None:
                            for kc in _eval_str_exprs(tgt_st, k_n):
                                _bind_glob_sm(tgt_st, kc, v_n)
                        else:
                            _apply_dict_expr_to_glob_sm(tgt_st, v_n, _seen_d, next_vis, _depth + 1)
                elif isinstance(expr, ast.Name) and expr.id in tgt_st.dicts and expr.id not in _seen_d:
                    next_seen = _seen_d | {expr.id}
                    for d_n in tgt_st.dicts[expr.id]:
                        _apply_dict_expr_to_glob_sm(tgt_st, d_n, next_seen, next_vis, _depth + 1)
                elif isinstance(expr, (ast.List, ast.Tuple)):
                    for elt in expr.elts:
                        if isinstance(elt, (ast.List, ast.Tuple)) and len(elt.elts) == 2:
                            for kc in _eval_str_exprs(tgt_st, elt.elts[0]):
                                _bind_glob_sm(tgt_st, kc, elt.elts[1])
                elif isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.BitOr):
                    _apply_dict_expr_to_glob_sm(tgt_st, expr.left, _seen_d, next_vis, _depth + 1)
                    _apply_dict_expr_to_glob_sm(tgt_st, expr.right, _seen_d, next_vis, _depth + 1)
                elif isinstance(expr, (ast.IfExp, ast.BoolOp)) or (
                    isinstance(expr, ast.Subscript) and isinstance(expr.value, (ast.List, ast.Tuple))
                ):
                    if isinstance(expr, ast.IfExp):
                        alts = [expr.body, expr.orelse]
                    elif isinstance(expr, ast.BoolOp):
                        alts = list(expr.values)
                    else:
                        alts = list(expr.value.elts)
                    if alts:
                        pre_shadow = set(tgt_st.shadowed)
                        b_states: list[_ScopeState] = []
                        for alt in alts:
                            if _budget_glob[0] <= 0:
                                break
                            bs = tgt_st.copy()
                            _apply_dict_expr_to_glob_sm(bs, alt, _seen_d, next_vis, _depth + 1)
                            b_states.append(bs)
                        if b_states:
                            if len(b_states) < len(alts):
                                b_states.append(tgt_st.copy())
                            _merge_branch_states(tgt_st, pre_shadow, b_states)

            if node.args:
                _apply_dict_expr_to_glob_sm(state, node.args[0])
            for kw in node.keywords:
                if kw.arg:
                    _bind_glob_sm(state, kw.arg, kw.value)
                elif kw.arg is None:
                    _apply_dict_expr_to_glob_sm(state, kw.value)
        elif fn.attr == "setdefault" and len(node.args) >= 2:
            for kc in _eval_str_exprs(state, node.args[0]):
                if (
                    kc in state.mods
                    or kc in state.syms
                    or kc in state.consts
                    or kc in state.dicts
                    or kc in state.shadowed
                ):
                    continue
                _, _, r_sym, r_mod = _compute_name_binding(state, kc, node.args[1])
                if r_mod is not None:
                    state.mods[kc] = r_mod
                    if kc in _KNOWN_MOD_NAMES:
                        state.shadowed.discard(kc)
                if r_sym is not None:
                    state.syms[kc] = r_sym
                    if kc in ("eval", "exec"):
                        if r_sym == ("builtins", kc):
                            state.shadowed.discard(kc)
                        else:
                            state.shadowed.add(kc)
        return
    if not (isinstance(fn.value, ast.Name) and fn.value.id in state.dicts):
        return
    if fn.attr == "update":
        extra_dicts: list[ast.AST] = []
        if node.args:
            a0 = node.args[0]
            if isinstance(a0, ast.Dict):
                extra_dicts.append(_snapshot_dict_expr(state, a0))
            elif isinstance(a0, ast.Name) and a0.id in state.dicts:
                extra_dicts.extend(state.dicts[a0.id])
            elif isinstance(a0, (ast.Call, ast.Name, ast.IfExp, ast.BoolOp, ast.Subscript)) or (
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
                ast.keyword(
                    arg=kw.arg,
                    value=(
                        _snapshot_dict_value_node(state, kw.value)
                        if kw.arg is not None
                        else _snapshot_dict_expr(state, kw.value)
                    ),
                )
                for kw in node.keywords
            ]
            extra_dicts.append(
                ast.Call(func=ast.Name(id="dict", ctx=ast.Load()), args=[], keywords=snapped_kws)
            )
        if extra_dicts:
            state.dicts[fn.value.id] = _append_dicts_bounded(state.dicts[fn.value.id], extra_dicts)
    elif fn.attr == "setdefault" and len(node.args) >= 2:
        sd_ks = _eval_str_exprs(state, node.args[0])
        if sd_ks:
            snap_val = _snapshot_dict_value_node(state, node.args[1])
            state.dicts[fn.value.id] = _append_dicts_bounded(
                state.dicts[fn.value.id],
                [ast.Dict(keys=[ast.Constant(value=kc) for kc in sd_ks], values=[snap_val for _ in sd_ks])],
            )


def _resolve_call_target(state: _ScopeState, fn: ast.AST, _depth: int = 0) -> tuple[str, str, str | None]:
    """Return `(resolved_mod, resolved_attr, bare_sink_name)` for a call's callee node."""
    res = _resolve_expr(state, fn, _depth)
    if res.bare is not None:
        return "", "", res.bare
    if res.sym is not None and res.sym[0] != "__globals__":
        return res.sym[0], res.sym[1], None
    raw = fn
    while isinstance(raw, ast.NamedExpr):
        raw = raw.value
    if isinstance(raw, ast.Attribute):
        return "", raw.attr, None
    return "", "", None
