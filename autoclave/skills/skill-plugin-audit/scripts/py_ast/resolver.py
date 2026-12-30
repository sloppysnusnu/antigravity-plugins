#!/usr/bin/env python3
"""Dynamic import, getattr, and dict-container resolution for Python AST analysis."""

from __future__ import annotations

import ast
import sys

sys.dont_write_bytecode = True

from .rules import (
    _BUILTIN_SINK_NAMES,
    _DANGER_ATTRS,
    _DANGER_MODS,
    _KNOWN_MOD_NAMES,
)
from .state import (
    _BoundSym,
    _ScopeState,
    _eval_str_exprs,
    _pick_attr_name,
    _pick_danger_mod_root,
)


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


def _is_sys_modules_attr(state: _ScopeState, node: ast.AST, _depth: int = 0) -> bool:
    if _depth > 8:
        return False
    while isinstance(node, ast.NamedExpr):
        node = node.value
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "copy"
        and not node.args
        and not node.keywords
    ):
        return _is_sys_modules_attr(state, node.func.value, _depth + 1)
    if isinstance(node, ast.Subscript):
        if _resolve_dict_container_mod(state, node.value, _depth + 1) == "sys" and _pick_attr_name(state, node.slice) == "modules":
            return True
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
                from .bindings import _compute_name_binding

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
        from .bindings import _resolve_call_target

        sub_m, sub_a, _ = _resolve_call_target(state, call_node.func, _depth + 1)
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
        if not mod_name and _resolve_getattr_target(state, target_obj, _depth + 1) == ("asyncio", "subprocess"):
            mod_name = "asyncio"
        if not mod_name:
            dg_obj = _resolve_dict_get_target(state, target_obj)
            if dg_obj is not None and dg_obj[0] == "__globals__":
                mod_name = state.mods.get(dg_obj[1], dg_obj[1])
        if (
            not mod_name
            and isinstance(target_obj.func, ast.Attribute)
            and target_obj.func.attr in ("get", "setdefault", "pop")
            and target_obj.args
        ):
            dk = _pick_attr_name(state, target_obj.args[0])
            if dk:
                mod_name = _resolve_dict_mod_name(state, target_obj.func.value, dk)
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
        else:
            dk = _pick_attr_name(state, target_obj.slice)
            if dk:
                mod_name = _resolve_dict_mod_name(state, target_obj.value, dk)
    if mod_name == "__builtins__":
        mod_name = "builtins"
    return (mod_name, attr_name) if mod_name else None


def _resolve_dict_container_mod(state: _ScopeState, target_d: ast.AST, _depth: int = 0) -> str:
    if _depth > 16:
        return ""
    while isinstance(target_d, ast.NamedExpr):
        target_d = target_d.value
    if (
        isinstance(target_d, ast.Call)
        and isinstance(target_d.func, ast.Attribute)
        and target_d.func.attr == "copy"
        and not target_d.args
        and not target_d.keywords
    ):
        return _resolve_dict_container_mod(state, target_d.func.value, _depth + 1)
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
            from .bindings import _resolve_call_target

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

