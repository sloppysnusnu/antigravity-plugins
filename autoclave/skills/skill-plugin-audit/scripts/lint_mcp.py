#!/usr/bin/env python3
"""MCP security and schema analyzers."""

from __future__ import annotations

import ipaddress
import json
import re
import sys
import unicodedata
import urllib.parse
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

_PLUGIN_ROOT = str(Path(__file__).resolve().parents[3])
if _PLUGIN_ROOT not in sys.path:
    sys.path.insert(0, _PLUGIN_ROOT)

from lib.constants import INVISIBLE_CHARS_RE, _is_loopback_host
from lib.inventory import estimate_tokens
from shell_lexer import (
    _PIPE_WRAPPERS,
    _norm_wrapper_cmd_base,
    _split_shell_words_linear,
    _unquote_shell_token,
    _unwrap_wrapper_prefix,
)
from mcp_rules import (
    _CLOSING_SCRIPT_TAG,
    _MCP_CLOSING_SCRIPT_RE,
    _MCP_CSP_CONNECT_WILDCARD_RE,
    _MCP_DYNAMIC_INTERP_RE,
    _MCP_JS_HTTP_LISTEN_RE,
    _MCP_JS_HTTP_SERVER_RE,
    _MCP_JS_STDIO_RE,
    _MCP_JS_STDIN_TEARDOWN_RE,
    _MCP_MARKER_KEYS,
    _MCP_MULTILINE_LITERAL_CLOSING_SCRIPT_RE,
    _MCP_ORIGIN_DISABLED_RE,
    _MCP_ORIGIN_HOST_GUARD_RE,
    _MCP_PY_HTTP_LISTEN_RE,
    _MCP_PY_HTTP_SERVER_RE,
    _MCP_PY_SHUTDOWN_GUARD_RE,
    _MCP_PY_STDIO_RE,
    _MCP_SCRIPT_ESCAPE_RE,
    _MCP_SCRIPT_OPEN_RE,
    _MCP_SHELL_INTERP_RE,
    _MCP_SHELL_WILDCARD_RE,
    _MCP_SINGLE_TOOL_MAX_TOKENS,
    _MCP_TOOL_NAME_RE,
    _MCP_UNESCAPED_CLOSING_SCRIPT_IN_QUOTE_RE,
    _MCP_UNSAFE_INLINE_RE,
    _MCP_URL_KEYS,
    _MCP_WILDCARD_BIND_CODE_RE,
)


def _has_mcp_marker_key(obj: Any, _depth: int = 0) -> bool:
    if _depth > 8:
        return False
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in _MCP_MARKER_KEYS:
                return True
            if isinstance(v, (dict, list)) and _has_mcp_marker_key(v, _depth + 1):
                return True
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, (dict, list)) and _has_mcp_marker_key(item, _depth + 1):
                return True
    return False


def _is_mcp_json_context(obj: Any, fp: Path) -> bool:
    name_l = fp.name.lower()
    if name_l in ("mcp_config.json", ".mcp.json", "mcp.json", "hooks.json") or fp.parent.name.lower() == "mcp" or fp.parent.parent.name.lower() == "mcp":
        return True
    return _has_mcp_marker_key(obj)



def _check_mcp_url_string(key_label: str, raw_url: str) -> tuple[str, str] | None:
    u = INVISIBLE_CHARS_RE.sub("", re.sub(r"[\x00-\x1f\x7f]+", "", raw_url.strip()))
    u = "".join(ch for ch in u if unicodedata.category(ch) != "Cf").strip()
    ul = u.lower()
    if ul.startswith(("javascript:", "vbscript:", "file:", "data:")):
        return ("ERROR", f"Unsafe URL scheme in '{key_label}': {u[:60]!r}")
    if ul.startswith(("http://", "ws://", "ftp://")):
        after_scheme = u.split("://", 1)[1]
        authority = re.split(r"[/?#]", after_scheme, maxsplit=1)[0]
        if "\\" in authority:
            return ("ERROR", f"Malformed/backslash URL authority in '{key_label}': {u[:60]!r}")
        try:
            parsed = urllib.parse.urlparse(u)
            host = parsed.hostname or ""
            _ = parsed.port
        except ValueError:
            return ("ERROR", f"Malformed URL in '{key_label}': {u[:60]!r}")
        if not host:
            return ("ERROR", f"Malformed URL (missing host) in '{key_label}': {u[:60]!r}")
        if not _is_loopback_host(host):
            return ("WARNING", f"Non-loopback cleartext {parsed.scheme}:// in '{key_label}': {host!r}")
    elif re.match(r"^(?:http|ws|ftp):(?:\\|[^/]|/[^/])", ul):
        return ("ERROR", f"Malformed cleartext URL in '{key_label}': {u[:60]!r}")
    return None


def _check_mcp_arg_token(arg: str) -> list[tuple[str, str]]:
    s = _unquote_shell_token(arg.strip())
    hits: list[tuple[str, str]] = []
    seen_msgs: set[tuple[str, str]] = set()
    for cand in (s, s.split("=", 1)[1].strip() if "=" in s else ""):
        if cand:
            h = _check_mcp_url_string("args", _unquote_shell_token(cand))
            if h and h not in seen_msgs:
                seen_msgs.add(h)
                hits.append(h)
    for m_scheme in re.finditer(r"""(?i)(?:https?://|wss?://|ftp://|javascript:|vbscript:|file:|data:)""", s):
        m_url = re.match(r"""(?i)(?:https?://|wss?://|ftp://|javascript:|vbscript:|file:|data:)(?:\[[0-9A-Fa-f:.]+\]|[^\s,"'}\[\]])+""", s[m_scheme.start() :])
        if m_url:
            h = _check_mcp_url_string("args", m_url.group(0))
            if h and h not in seen_msgs:
                seen_msgs.add(h)
                hits.append(h)
    return hits


def _find_mcp_transport_issues(obj: Any) -> list[tuple[str, str]]:
    """Returns list of (severity, message) for unsafe schemes or non-loopback http:// or ws:// URLs."""
    issues: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in _MCP_URL_KEYS and isinstance(v, str):
                hit = _check_mcp_url_string(str(k), v)
                if hit:
                    issues.append(hit)
            elif kl in ("args", "command") and isinstance(v, list):
                for arg in v:
                    if isinstance(arg, str):
                        issues.extend(_check_mcp_arg_token(arg))
                    else:
                        issues.extend(_find_mcp_transport_issues(arg))
            elif kl in ("args", "command") and isinstance(v, str):
                for arg in _split_shell_words_linear(v):
                    issues.extend(_check_mcp_arg_token(arg))
            else:
                issues.extend(_find_mcp_transport_issues(v))
    elif isinstance(obj, list):
        for item in obj:
            issues.extend(_find_mcp_transport_issues(item))
    return issues



def _find_json_needle_line(raw_text: str, needle: str, *, start_line: int | None = None) -> int | None:
    if not needle:
        return None
    start_pos = 0
    if start_line is not None and start_line > 1:
        pos = 0
        for _ in range(start_line - 1):
            nl = raw_text.find("\n", pos)
            if nl == -1:
                pos = len(raw_text)
                break
            pos = nl + 1
        start_pos = pos
    candidates = [needle]
    if len(needle) >= 2 and needle[0] == '"' and needle[-1] == '"':
        esc_inner = json.dumps(needle[1:-1], ensure_ascii=True)
        if esc_inner not in candidates:
            candidates.append(esc_inner)
        esc_inner_u = json.dumps(needle[1:-1], ensure_ascii=False)
        if esc_inner_u not in candidates:
            candidates.append(esc_inner_u)
    esc = json.dumps(needle)[1:-1]
    if esc not in candidates:
        candidates.append(esc)
    idx = -1
    for cand in candidates:
        idx = raw_text.find(cand, start_pos)
        if idx != -1:
            break
    if idx == -1 and start_pos > 0:
        for cand in candidates:
            idx = raw_text.find(cand)
            if idx != -1:
                break
    if idx == -1:
        return None
    return raw_text.count("\n", 0, idx) + 1


def _iter_mcp_tool_defs(obj: Any, fp: Path) -> list[dict[str, Any]]:
    in_mcp_dir = (
        (fp.parent.name.lower() == "mcp" or fp.parent.parent.name.lower() == "mcp")
        and fp.name.lower() not in ("mcp_config.json", ".mcp.json", "config.json", "hooks.json")
    )
    tools: list[dict[str, Any]] = []

    def _walk(node: Any, *, is_root: bool = False) -> None:
        if isinstance(node, dict):
            if "tools" in node and isinstance(node["tools"], list):
                for item in node["tools"]:
                    if isinstance(item, dict):
                        tools.append(item)
            elif "inputSchema" in node or "input_schema" in node:
                tools.append(node)
            elif is_root and in_mcp_dir and ("name" in node or "parameters" in node):
                tools.append(node)
            else:
                for v in node.values():
                    if isinstance(v, (dict, list)):
                        _walk(v)
        elif isinstance(node, list):
            for item in node:
                if isinstance(item, dict):
                    if "inputSchema" in item or "input_schema" in item or (is_root and in_mcp_dir and "name" in item):
                        tools.append(item)
                    else:
                        _walk(item)
                elif isinstance(item, list):
                    _walk(item)

    _walk(obj, is_root=True)
    return tools


def _find_mcp_tool_schema_issues(obj: Any, fp: Path, raw_text: str) -> list[tuple[str, str, str, int | None]]:
    """Return list of (severity, code, message, line) for MCP tool schema defects."""
    hits: list[tuple[str, str, str, int | None]] = []
    for tool in _iter_mcp_tool_defs(obj, fp):
        raw_name = tool.get("name")
        label = raw_name if isinstance(raw_name, str) and raw_name else "<unnamed>"
        line = _find_json_needle_line(raw_text, f'"{raw_name}"') if isinstance(raw_name, str) and raw_name else _find_json_needle_line(raw_text, '"name"')

        if not isinstance(raw_name, str) or not raw_name:
            hits.append(("ERROR", "MCP_TOOL_NAME_OVER_64", "MCP tool schema missing non-empty string 'name'", line))
        elif len(raw_name) > 64:
            hits.append(
                (
                    "ERROR",
                    "MCP_TOOL_NAME_OVER_64",
                    f"MCP tool name {raw_name[:32]!r}... is {len(raw_name)} chars (> 64)",
                    line,
                )
            )
        elif not _MCP_TOOL_NAME_RE.match(raw_name):
            hits.append(
                (
                    "ERROR",
                    "MCP_TOOL_NAME_OVER_64",
                    f"MCP tool name {raw_name!r} has invalid charset (allowed: [A-Za-z0-9_.-], 1-64 chars)",
                    line,
                )
            )

        desc = tool.get("description")
        if not isinstance(desc, str) or not desc.strip():
            hits.append(
                (
                    "WARNING",
                    "MCP_SCHEMA_INVALID_OR_BLOAT",
                    f"MCP tool {label!r} has missing or empty description",
                    line,
                )
            )

        schema_key: str | None = None
        for cand in ("inputSchema", "input_schema", "parameters"):
            if cand in tool:
                schema_key = cand
                break
        if schema_key is not None:
            schema = tool[schema_key]
            schema_line = _find_json_needle_line(raw_text, f'"{schema_key}"', start_line=line) or line
            if not isinstance(schema, dict):
                hits.append(
                    (
                        "ERROR",
                        "MCP_SCHEMA_INVALID_OR_BLOAT",
                        f"MCP tool {label!r} {schema_key} must be a JSON object",
                        schema_line,
                    )
                )
            else:
                if schema.get("type") != "object":
                    hits.append(
                        (
                            "ERROR",
                            "MCP_SCHEMA_INVALID_OR_BLOAT",
                            f"MCP tool {label!r} {schema_key}.type must be 'object' (got {schema.get('type')!r})",
                            schema_line,
                        )
                    )
                props = schema.get("properties")
                if props is not None and not isinstance(props, dict):
                    hits.append(
                        (
                            "ERROR",
                            "MCP_SCHEMA_INVALID_OR_BLOAT",
                            f"MCP tool {label!r} {schema_key}.properties must be an object",
                            schema_line,
                        )
                    )
                req = schema.get("required")
                if req is not None:
                    if not isinstance(req, list) or any(not isinstance(r, str) for r in req):
                        hits.append(
                            (
                                "ERROR",
                                "MCP_SCHEMA_INVALID_OR_BLOAT",
                                f"MCP tool {label!r} {schema_key}.required must be a list of strings",
                                schema_line,
                            )
                        )
                    else:
                        defined_props = props if isinstance(props, dict) else {}
                        undef = [r for r in req if r not in defined_props]
                        if undef:
                            hits.append(
                                (
                                    "ERROR",
                                    "MCP_SCHEMA_INVALID_OR_BLOAT",
                                    f"MCP tool {label!r} {schema_key}.required references undefined property(ies): {', '.join(undef)}",
                                    schema_line,
                                )
                            )

        est_tokens = estimate_tokens(json.dumps(tool, separators=(",", ":")))
        if est_tokens > _MCP_SINGLE_TOOL_MAX_TOKENS:
            hits.append(
                (
                    "WARNING",
                    "MCP_SCHEMA_INVALID_OR_BLOAT",
                    f"MCP tool {label!r} schema is {est_tokens} est. tokens (> {_MCP_SINGLE_TOOL_MAX_TOKENS})",
                    line,
                )
            )
    return hits


def _is_wildcard_bind_addr(raw: str) -> bool:
    """Return True if `raw` (host, host:port, [ipv6]:port, or URL) binds an unspecified IPv4/IPv6 wildcard."""
    s = raw.strip()
    if not s:
        return False
    if re.match(r"^(?:https?|wss?|tcp)://", s, flags=re.I):
        try:
            host = urllib.parse.urlsplit(s).hostname or ""
        except ValueError:
            return False
    else:
        host = s
        if "@" in host:
            host = host.rsplit("@", 1)[1]
        if host.startswith("["):
            end_br = host.find("]")
            if end_br == -1:
                return False
            host = host[1:end_br]
        elif host.count(":") == 1:
            host = host.split(":", 1)[0]
    if not host:
        return False
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    if ip.is_unspecified:
        return True
    mapped = getattr(ip, "ipv4_mapped", None)
    return bool(mapped is not None and mapped.is_unspecified)


def _find_mcp_json_wildcard_bind(obj: Any, raw_text: str) -> list[tuple[str, str, int | None]]:
    """Detect wildcard 0.0.0.0 or :: (and equivalent IPv6/mapped) bind flags/env in MCP JSON server configs."""
    hits: list[tuple[str, str, int | None]] = []

    def _scan_tokens(str_args: list[str], source: str) -> None:
        flat: list[str] = []
        for a in str_args:
            if any(ch.isspace() for ch in a.strip()):
                parts = _split_shell_words_linear(a)
                if len(parts) == 1:
                    unq = _unquote_shell_token(parts[0].strip())
                    if unq != parts[0].strip() and any(ch.isspace() for ch in unq):
                        parts = _split_shell_words_linear(unq)
                flat.extend(parts)
            else:
                flat.append(a)
        for i, tok in enumerate(flat):
            tl = _unquote_shell_token(tok.strip())
            m_eq = re.match(r"(?i)^(?:--host|--hostname|--bind|--listen|-h|-b)=(.+)$", tl)
            m_att = re.match(r"(?i)^(?:-h|-b)(.+)$", tl) if not m_eq else None
            if m_eq and _is_wildcard_bind_addr(_unquote_shell_token(m_eq.group(1).strip())):
                line = _find_json_needle_line(raw_text, tok)
                hits.append(("ERROR", f"MCP server {source} bind wildcard address ({tok})", line))
            elif m_att and _is_wildcard_bind_addr(_unquote_shell_token(m_att.group(1).strip())):
                line = _find_json_needle_line(raw_text, tok)
                hits.append(("ERROR", f"MCP server {source} bind wildcard address ({tok})", line))
            elif tl.lower() in ("--host", "--hostname", "--bind", "--listen", "-h", "-b") and i + 1 < len(flat):
                nxt = _unquote_shell_token(flat[i + 1].strip())
                if _is_wildcard_bind_addr(nxt):
                    line = _find_json_needle_line(raw_text, nxt)
                    hits.append(("ERROR", f"MCP server {source} bind wildcard address ({tok} {nxt})", line))

    def _walk(node: Any) -> None:
        if isinstance(node, dict):
            cmd = node.get("command")
            if isinstance(cmd, list):
                _scan_tokens([a for a in cmd if isinstance(a, str)], "command")
            elif isinstance(cmd, str) and cmd.strip():
                _scan_tokens(_split_shell_words_linear(cmd), "command")
            args = node.get("args")
            if isinstance(args, list):
                _scan_tokens([a for a in args if isinstance(a, str)], "args")
            elif isinstance(args, str) and args.strip():
                _scan_tokens(_split_shell_words_linear(args), "args")
            env = node.get("env")
            if isinstance(env, dict):
                for ek, ev in env.items():
                    if isinstance(ev, str) and re.search(r"(?i)(?:^|_)(?:HOST(?:NAME)?|BIND(?:_URL)?|LISTEN(?:_URL)?|SERVER_URL)(?:_|$)", str(ek)):
                        ev_u = _unquote_shell_token(ev.strip())
                        if _is_wildcard_bind_addr(ev_u):
                            line = _find_json_needle_line(raw_text, f'"{ek}"')
                            hits.append(("ERROR", f"MCP server env {ek!r} binds wildcard address ({ev.strip()})", line))
            for v in node.values():
                if isinstance(v, (dict, list)):
                    _walk(v)
        elif isinstance(node, list):
            for item in node:
                if isinstance(item, (dict, list)):
                    _walk(item)

    _walk(obj)
    return hits


def _find_mcp_shell_exec_from_args(obj: Any, raw_text: str) -> list[tuple[str, str, int | None]]:
    """Detect MCP server command/args invoking cmd /c, sh -c, powershell -c, or eval with interpolation/wildcards."""
    hits: list[tuple[str, str, int | None]] = []

    def _norm_cmd_base(raw_cmd: str) -> str:
        return _norm_wrapper_cmd_base(_unquote_shell_token(raw_cmd.strip()), strip_exe=True)

    def _check_entry(cmd_val: Any, args_val: Any) -> None:
        if isinstance(cmd_val, str):
            tokens = _split_shell_words_linear(cmd_val)
        elif isinstance(cmd_val, list):
            tokens = [t for t in cmd_val if isinstance(t, str)]
        else:
            return
        if isinstance(args_val, list):
            tokens.extend(t for t in args_val if isinstance(t, str))
        elif isinstance(args_val, str):
            tokens.extend(_split_shell_words_linear(args_val))
        if not tokens:
            return

        # Unwrap common prefix wrappers via shared helper in shell_lexer.py
        idx = 0
        env_split_expansions = 0
        while idx < len(tokens):
            b = _norm_cmd_base(tokens[idx])
            if b == "wsl":
                wi = idx + 1
                wsl_val_flags = {"-d", "--distribution", "-u", "--user", "--cd", "--exec", "-e", "--shell-type"}
                while wi < len(tokens):
                    wa = _unquote_shell_token(tokens[wi].strip())
                    if wa == "--" or wa.lower() in ("-e", "--exec"):
                        wi += 1
                        break
                    if wa.lower() in wsl_val_flags and wi + 1 < len(tokens):
                        wi += 2
                        continue
                    if wa.startswith("-"):
                        wi += 1
                        continue
                    break
                idx = wi
                continue
            if b not in _PIPE_WRAPPERS:
                break
            start = idx + 1
            env_split: tuple[str, int] | None = None
            while True:
                next_idx, env_split = _unwrap_wrapper_prefix(
                    tokens,
                    b,
                    start,
                    env_eq_any=True,
                    taskset_extra=True,
                    case_sensitive_env_s=True,
                    unquote=True,
                )
                if env_split is None:
                    idx = next_idx
                    break
                split_payload, consumed = env_split
                if split_payload.strip():
                    env_split_expansions += 1
                    if env_split_expansions > 16:
                        idx = next_idx + consumed
                        env_split = None
                        break
                    tokens = ["env", *_split_shell_words_linear(split_payload), *tokens[next_idx + consumed :]]
                    idx = 0
                    break
                start = next_idx + consumed
            if env_split is not None and env_split[0].strip():
                continue
        if idx >= len(tokens):
            return
        tokens = tokens[idx:]

        base = _norm_cmd_base(tokens[0])
        rest = tokens[1:]
        payload = ""
        is_shell_exec = False
        is_eval = base == "eval"

        if base == "cmd":
            for i, t in enumerate(rest):
                tu = _unquote_shell_token(t)
                tl = tu.lower()
                if tl in ("/c", "/k"):
                    is_shell_exec = True
                    payload = " ".join(rest[i + 1 :])
                    break
                if tl.startswith(("/c", "/k")) and len(tl) > 2:
                    is_shell_exec = True
                    payload = " ".join([tu[2:], *rest[i + 1 :]]).strip()
                    break
                if not tl.startswith("/"):
                    break
        elif base in ("sh", "bash", "zsh", "dash", "ksh", "ash"):
            skip_opt_val = False
            for i, t in enumerate(rest):
                if skip_opt_val:
                    skip_opt_val = False
                    continue
                tu = _unquote_shell_token(t)
                if tu == "--":
                    break
                if re.fullmatch(r"[-+][a-bd-zA-Z]*[oO]", tu) or tu in ("--rcfile", "--init-file"):
                    skip_opt_val = True
                    continue
                if re.match(r"^[-+][a-bd-zA-Z]*[oO].+$", tu):
                    if "O" in tu:
                        continue
                    after_o = tu.split("o", 1)[1]
                    _set_o_names = {
                        "allexport", "braceexpand", "emacs", "errexit", "errtrace", "functrace", "hashall",
                        "histexpand", "history", "ignoreeof", "interactive-comments", "keyword", "monitor",
                        "noclobber", "noexec", "noglob", "nolog", "notify", "nounset", "onecmd", "physical",
                        "pipefail", "posix", "privileged", "verbose", "vi", "xtrace",
                    }
                    if after_o.lower() not in _set_o_names and re.fullmatch(r"[-+][a-zA-Z]+", tu):
                        if "c" in after_o and i + 1 < len(rest):
                            is_shell_exec = True
                            payload = " ".join(rest[i + 2 :])
                            break
                        skip_opt_val = True
                    continue
                if re.fullmatch(r"[-+][a-zA-Z]*c[a-zA-Z]*", tu):
                    if re.fullmatch(r"[-+][a-zA-Z]*c[a-zA-Z]*[oO]", tu) and i + 1 < len(rest):
                        is_shell_exec = True
                        payload = " ".join(rest[i + 2 :])
                        break
                    is_shell_exec = True
                    payload = " ".join(rest[i + 1 :])
                    break
                m_att = re.match(r"^-[a-z]*c(.+)$", tu, flags=re.S)
                if m_att:
                    is_shell_exec = True
                    att_p = _unquote_shell_token(m_att.group(1).strip())
                    payload = " ".join([att_p, *rest[i + 1 :]]).strip()
                    break
                if not tu.startswith(("-", "+")):
                    break
        elif base in ("powershell", "pwsh"):
            ps_flags = ("-c", "/c", "-co", "/co", "-com", "/com", "-comm", "/comm", "-comma", "/comma", "-comman", "/comman", "-command", "/command")
            ps_val_flags = {
                "-executionpolicy", "/executionpolicy", "-ep", "/ep",
                "-windowstyle", "/windowstyle", "-w", "/w",
                "-inputformat", "/inputformat", "-if", "/if",
                "-outputformat", "/outputformat", "-of", "/of",
                "-workingdirectory", "/workingdirectory", "-wd", "/wd",
                "-configurationname", "/configurationname",
                "-settingsfile", "/settingsfile",
                "-version", "/version",
                "-custompipename", "/custompipename",
            }
            skip_ps_val = False
            for i, t in enumerate(rest):
                if skip_ps_val:
                    skip_ps_val = False
                    continue
                tu = _unquote_shell_token(t)
                tl = tu.lower()
                if re.match(r"^[-/]f(?:i(?:l(?:e)?)?)?(?:$|:|=)", tl):
                    break
                if tl in ps_val_flags:
                    skip_ps_val = True
                    continue
                if tl in ps_flags:
                    is_shell_exec = True
                    payload = " ".join(rest[i + 1 :])
                    break
                m_ps = re.match(r"""^[-/](?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)(?:\s+|[:=]|(?=["']))(.+)$""", tu, flags=re.I | re.S)
                if m_ps:
                    is_shell_exec = True
                    ps_p = _unquote_shell_token(m_ps.group(1).strip())
                    payload = " ".join([ps_p, *rest[i + 1 :]]).strip()
                    break
                if not tl.startswith(("-", "/")):
                    break
        elif is_eval:
            payload = " ".join(rest)

        if not is_shell_exec and not is_eval:
            return

        has_eval_in_payload = bool(re.search(r"""(?:^|[;&|(\s])eval(?:\s|\$?["']|$)""", payload))
        has_interp = bool(_MCP_SHELL_INTERP_RE.search(payload))
        has_wildcard = bool(_MCP_SHELL_WILDCARD_RE.search(payload))

        if is_eval or has_eval_in_payload or has_interp or has_wildcard:
            reasons: list[str] = []
            if is_eval or has_eval_in_payload:
                reasons.append("eval")
            if has_interp:
                reasons.append("unvalidated interpolation")
            if has_wildcard:
                reasons.append("wildcard flag/glob")
            needle = rest[-1] if rest else tokens[0]
            line = _find_json_needle_line(raw_text, needle) or _find_json_needle_line(raw_text, '"command"')
            hits.append(
                (
                    "ERROR",
                    f"MCP server command invokes shell '{base}' with {', '.join(reasons)}",
                    line,
                )
            )

    def _walk(node: Any) -> None:
        if isinstance(node, dict):
            if "command" in node:
                _check_entry(node.get("command"), node.get("args"))
            for v in node.values():
                if isinstance(v, (dict, list)):
                    _walk(v)
        elif isinstance(node, list):
            for item in node:
                if isinstance(item, (dict, list)):
                    _walk(item)

    _walk(obj)
    return hits


def _strip_single_line_comments(text: str, ext: str) -> str:
    prefix = "#" if ext == ".py" else "//"
    plen = len(prefix)
    is_py = ext == ".py"
    out_lines: list[str] = []
    ml_q: str | None = None
    in_block_comment = False
    for ln in text.splitlines():
        if ml_q is None and not in_block_comment and ln.lstrip().startswith(prefix):
            out_lines.append("")
            continue
        in_q: str | None = None
        esc = False
        buf: list[str] = []
        i = 0
        n = len(ln)
        while i < n:
            ch = ln[i]
            if in_block_comment:
                end_bc = ln.find("*/", i)
                if end_bc == -1:
                    break
                in_block_comment = False
                buf.append(" ")
                i = end_bc + 2
                continue
            if esc:
                esc = False
                buf.append(ch)
                i += 1
                continue
            if ml_q is not None:
                if ch == "\\":
                    esc = True
                    buf.append(ch)
                    i += 1
                    continue
                if ln.startswith(ml_q, i):
                    buf.append(ml_q)
                    i += len(ml_q)
                    ml_q = None
                    continue
                buf.append(ch)
                i += 1
                continue
            if in_q is not None:
                if ch == "\\":
                    esc = True
                elif ch == in_q:
                    in_q = None
                buf.append(ch)
                i += 1
                continue
            if not is_py and ln.startswith("/*", i):
                in_block_comment = True
                i += 2
                continue
            if is_py and (ln.startswith('"""', i) or ln.startswith("'''", i)):
                ml_q = ln[i : i + 3]
                buf.append(ml_q)
                i += 3
                continue
            if not is_py and ch == "`":
                ml_q = "`"
                buf.append(ch)
                i += 1
                continue
            if ch in ("'", '"'):
                in_q = ch
                buf.append(ch)
                i += 1
                continue
            if ln[i : i + plen] == prefix:
                break
            if not is_py and ch == "/":
                prev_txt = "".join(buf).rstrip()
                prev_ch = prev_txt[-1] if prev_txt else ""
                is_postfix_inc_dec = prev_txt.endswith(("++", "--"))
                is_regex_ctx = (
                    not is_postfix_inc_dec
                    and (
                        not prev_ch
                        or prev_ch in "=(,:;!&|?{[~^+-*%"
                        or bool(re.search(r"\b(?:return|typeof|void|delete|in|of|case|throw|new|yield|await)\Z", prev_txt))
                    )
                )
                if is_regex_ctx:
                    # Scan JS/TS regex literal `/.../` so `//` inside regex does not truncate the line
                    j = i + 1
                    in_cc = False
                    r_esc = False
                    found_end = False
                    while j < n:
                        rc = ln[j]
                        if r_esc:
                            r_esc = False
                        elif rc == "\\":
                            r_esc = True
                        elif rc == "[":
                            in_cc = True
                        elif rc == "]" and in_cc:
                            in_cc = False
                        elif rc == "/" and not in_cc:
                            found_end = True
                            j += 1
                            break
                        j += 1
                    if found_end:
                        buf.append(ln[i:j])
                        i = j
                        continue
            buf.append(ch)
            i += 1
        out_lines.append("".join(buf))
    return "\n".join(out_lines)


def _find_mcp_code_wildcard_and_origin_issues(text: str, ext: str) -> list[tuple[str, str, int]]:
    """Detect 0.0.0.0/:: wildcard binds and HTTP/SSE servers missing Origin/Host validation."""
    hits: list[tuple[str, str, int]] = []
    cleaned = _strip_single_line_comments(text, ext)
    lines = cleaned.splitlines()
    server_line: int | None = None
    http_re = _MCP_PY_HTTP_SERVER_RE if ext == ".py" else _MCP_JS_HTTP_SERVER_RE

    for m_bind in _MCP_WILDCARD_BIND_CODE_RE.finditer(cleaned):
        if not _is_wildcard_bind_addr(m_bind.group(1)):
            continue
        bind_line = cleaned.count("\n", 0, m_bind.start()) + 1
        hits.append(
            (
                "ERROR",
                f"Local server binds wildcard address ({m_bind.group(1)}) instead of 127.0.0.1/localhost",
                bind_line,
            )
        )

    for idx, ln in enumerate(lines, start=1):
        if server_line is None and http_re.search(ln):
            server_line = idx
            break

    if server_line is not None and (not _MCP_ORIGIN_HOST_GUARD_RE.search(cleaned) or _MCP_ORIGIN_DISABLED_RE.search(cleaned)):
        hits.append(
            (
                "WARNING",
                "Local HTTP/SSE server lacks Origin/Host header validation (DNS-rebinding risk)",
                server_line,
            )
        )
    return hits


def _find_mcp_app_unsafe_html(text: str, ext: str) -> list[tuple[str, str, int]]:
    """Detect unescaped closing script tags in MCP App HTML/JS templates or permissive CSP (unsafe-inline + wildcard connect-src)."""
    hits: list[tuple[str, str, int]] = []
    cleaned = _strip_single_line_comments(text, ext) if ext in (".py", ".js", ".mjs", ".cjs", ".ts") else text

    # 1. Permissive CSP: unsafe-inline + wildcard connect-src *
    ui_positions = [m.start() for m in _MCP_UNSAFE_INLINE_RE.finditer(cleaned)]
    if ui_positions:
        for m_csp in _MCP_CSP_CONNECT_WILDCARD_RE.finditer(cleaned):
            near_ui = min((abs(m_csp.start() - pos), pos) for pos in ui_positions)
            if near_ui[0] <= 500:
                line_no = cleaned.count("\n", 0, min(m_csp.start(), near_ui[1])) + 1
                hits.append(
                    (
                        "ERROR",
                        "Permissive MCP App CSP combines 'unsafe-inline' with wildcard 'connect-" + "src *'",
                        line_no,
                    )
                )
                break

    # 2. Unescaped closing script tag inside quoted string or dynamic <script> template (linear O(n) scan across all <script> blocks)
    found_dyn = False
    if ext not in (".html", ".htm"):
        for m_open in _MCP_SCRIPT_OPEN_RE.finditer(cleaned):
            m_close = _MCP_CLOSING_SCRIPT_RE.search(cleaned, m_open.end())
            if m_close is None:
                break
            block = cleaned[m_open.start() : m_close.end()]
            block_no_comments = _strip_single_line_comments(block, ".js")
            unescaped_dyn = False
            for stmt in re.split(r";+", block_no_comments):
                if _MCP_DYNAMIC_INTERP_RE.search(stmt) and not _MCP_SCRIPT_ESCAPE_RE.search(stmt):
                    unescaped_dyn = True
                    break
            if unescaped_dyn:
                line_no = cleaned.count("\n", 0, m_open.start()) + 1
                hits.append(
                    (
                        "ERROR",
                        f"MCP App template interpolates dynamic data into <script> without escaping '{_CLOSING_SCRIPT_TAG}'",
                        line_no,
                    )
                )
                found_dyn = True
                break
    def _has_unbalanced_script_close(seg: str, _depth: int = 0) -> bool:
        if _depth > 4:
            return False
        events = sorted(
            [(m.start(), 1) for m in _MCP_SCRIPT_OPEN_RE.finditer(seg)]
            + [(m.start(), -1) for m in _MCP_CLOSING_SCRIPT_RE.finditer(seg)],
            key=lambda item: item[0],
        )
        depth = 0
        for _, delta in events:
            depth += delta
            if depth < 0:
                return True
        inner = seg[1:-1] if len(seg) >= 2 and seg[0] in ("'", '"', "`") and seg[-1] == seg[0] else ""
        if inner and _CLOSING_SCRIPT_TAG in inner.lower():
            for m_inner in _MCP_UNESCAPED_CLOSING_SCRIPT_IN_QUOTE_RE.finditer(inner):
                if _has_unbalanced_script_close(m_inner.group(0), _depth + 1):
                    return True
        return False

    if not found_dyn:
        for idx, ln in enumerate(cleaned.splitlines(), start=1):
            if _CLOSING_SCRIPT_TAG not in ln.lower():
                continue
            found_unescaped = False
            for m_q in _MCP_UNESCAPED_CLOSING_SCRIPT_IN_QUOTE_RE.finditer(ln):
                seg = m_q.group(0)
                if _MCP_SCRIPT_ESCAPE_RE.search(seg):
                    continue
                if ext in (".html", ".htm"):
                    hits.append(
                        (
                            "ERROR",
                            f"Unescaped '{_CLOSING_SCRIPT_TAG}' inside script string literal in HTML template",
                            idx,
                        )
                    )
                    found_unescaped = True
                    break
                # In JS/TS/Py: flag if closing script tags ever outnumber preceding opening <script tags
                if _has_unbalanced_script_close(seg):
                    hits.append(
                        (
                            "ERROR",
                            f"Unescaped '{_CLOSING_SCRIPT_TAG}' literal in JS/Python template (escape as '<\\/script' or '\\u003c/script')",
                            idx,
                        )
                    )
                    found_unescaped = True
                    break
            if found_unescaped:
                break
        if (
            not any("script" in msg.lower() for _, msg, _ in hits)
            and ext not in (".html", ".htm")
            and _CLOSING_SCRIPT_TAG in cleaned.lower()
        ):
            for m_ml in _MCP_MULTILINE_LITERAL_CLOSING_SCRIPT_RE.finditer(cleaned):
                seg = m_ml.group(0)
                if _MCP_SCRIPT_ESCAPE_RE.search(seg) or not _has_unbalanced_script_close(seg):
                    continue
                line_no = cleaned.count("\n", 0, m_ml.start()) + 1
                hits.append(
                    (
                        "ERROR",
                        f"Unescaped '{_CLOSING_SCRIPT_TAG}' literal in JS/Python template (escape as '<\\/script' or '\\u003c/script')",
                        line_no,
                    )
                )
                break
    return hits


def _find_mcp_stdio_no_clean_shutdown(text: str, ext: str) -> list[tuple[str, str, int]]:
    """Detect stdio MCP server spawning an HTTP listener without stdin end/close teardown handler."""
    cleaned = _strip_single_line_comments(text, ext)
    if ext in (".js", ".mjs", ".cjs", ".ts"):
        if not _MCP_JS_STDIO_RE.search(cleaned):
            return []
        m_listen = _MCP_JS_HTTP_LISTEN_RE.search(cleaned)
        if not m_listen:
            return []
        if _MCP_JS_STDIN_TEARDOWN_RE.search(cleaned):
            return []
        line_no = cleaned.count("\n", 0, m_listen.start()) + 1
        return [
            (
                "WARNING",
                "Node stdio MCP server spawns HTTP listener without process.stdin end/close teardown handler",
                line_no,
            )
        ]
    if ext == ".py":
        if not _MCP_PY_STDIO_RE.search(cleaned):
            return []
        m_listen = _MCP_PY_HTTP_LISTEN_RE.search(cleaned)
        if not m_listen:
            return []
        if _MCP_PY_SHUTDOWN_GUARD_RE.search(cleaned):
            return []
        line_no = cleaned.count("\n", 0, m_listen.start()) + 1
        return [
            (
                "WARNING",
                "Python stdio MCP server spawns HTTP listener without stdin/shutdown teardown handler",
                line_no,
            )
        ]
    return []
