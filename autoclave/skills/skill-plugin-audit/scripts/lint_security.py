#!/usr/bin/env python3
"""Security static analyzers: invisible unicode, secrets, shell RCE, prompt injection, Python AST sinks."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

_PLUGIN_ROOT = str(Path(__file__).resolve().parents[3])
if _PLUGIN_ROOT not in sys.path:
    sys.path.insert(0, _PLUGIN_ROOT)

from lib.constants import (
    FENCED_CODE_RE,
    INLINE_CODE_RE,
    INVISIBLE_CHARS_RE,
    _UNICODE_TAG_RUN_RE,
    _is_loopback_host,
    iter_html_comment_spans,
    sub_html_comments,
)
from runner_checks import _check_runner_tokens
from security_rules import (
    INLINE_SECRET_RE,
    _AUTH_SCHEME_PREFIX_RE,
    _BASE64_CMD_RE,
    _BASE64_DEC_RE,
    _BASE64_DECODE_FLAG_RE,
    _BASE64_EXEC_PREFIX_RE,
    _BASE64_EXEC_TARGETS,
    _BASE64_WORD_RE,
    _CURL_WGET_RE,
    _EVAL_PREFIX_RE,
    _PROC_SUB_PREFIX_RE,
    _SHELL_C_PREFIX_RE,
    _SUBSHELL_OPEN_RE,
    _ENV_VAR_REF_RE,
    _HOOK_CMD_KEYS,
    _PEM_HEADER_RE,
    _PIPE_DOWNLOADER_RE,
    _PIPE_SHELL_TARGETS,
    _PI_DIRECTIVE_RE,
    _PI_NEG_PREFIX_RE,
    _PI_XML_BLOCK_RE,
    _PLACEHOLDER_PREFIXES,
    _PLACEHOLDER_WORD_RE,
    _SECRET_ENV_KEY_RE,
    _SECRET_HEADER_KEY_SUFFIX_RE,
    _SECRET_METADATA_KEY_SUFFIX_RE,
    _SHELL_RCE_PATTERNS,
    _SINGLE_BRACE_TEMPLATE_RE,
    _URL_CRED_RE,
    _WIN_ENV_VAR_REF_RE,
)
from shell_lexer import (
    _ATTACHED_REDIR_RE,
    _BARE_REDIR_OP_RE,
    _ENV_ASSIGN_RE,
    _PIPE_WRAPPERS,
    _REDIR_TOKEN_RE,
    _extract_embedded_subshells,
    _extract_env_split_payload,
    _extract_env_split_with_consumed,
    _find_matching_group_end,
    _is_wrapper_positional_arg,
    _is_wrapper_value_flag,
    _norm_wrapper_cmd_base,
    _split_shell_words_linear,
    _split_top_level_amps,
    _split_top_level_ops,
    _split_top_level_pipes,
    _strip_inline_shell_comment,
    _unquote_shell_token,
)



def _redact_secret(tok: str) -> str:
    if len(tok) <= 8:
        return tok[:2] + "..."
    return f"{tok[:4]}...{tok[-2:]}"


def _is_emoji_base_char(ch: str) -> bool:
    cp = ord(ch)
    return (0x2600 <= cp <= 0x27BF) or (0x1F000 <= cp <= 0x1FAFF)


def _find_invisible_unicode_all(text: str, *, max_hits: int = 5) -> list[tuple[int, str]]:
    """Return up to max_hits deduplicated (line_no, message) entries for invisible/bidi/ANSI/tag/non-emoji-ZWJ chars."""
    hits: list[tuple[int, str]] = []
    seen: set[tuple[int, str]] = set()
    pos = 0
    while len(hits) < max_hits:
        m = INVISIBLE_CHARS_RE.search(text, pos)
        if not m:
            break
        ch = m.group(0)
        cp = ord(ch)
        line_no = text.count("\n", 0, m.start()) + 1
        next_pos = m.end()
        if 0xE0000 <= cp <= 0xE007F:
            tag_m = _UNICODE_TAG_RUN_RE.match(text, m.start())
            if tag_m:
                decoded = "".join(
                    chr(ord(c) - 0xE0000) for c in tag_m.group(0) if 0x20 <= ord(c) - 0xE0000 <= 0x7E
                )
                hint = f" (decoded tag: {decoded[:40]!r})" if decoded else ""
                msg = f"Unicode Tag characters detected at line {line_no}{hint}"
                next_pos = tag_m.end()
            else:
                msg = f"Unicode Tag character U+{cp:04X} detected at line {line_no}"
        elif cp == 0x1B:
            msg = f"Raw ANSI ESC (0x1B) control character detected at line {line_no}"
        else:
            msg = f"Invisible or bidi-control Unicode character U+{cp:04X} detected at line {line_no}"
        sig = (line_no, msg)
        if sig not in seen:
            seen.add(sig)
            hits.append(sig)
        pos = next_pos

    if len(hits) < max_hits:
        # Emoji-aware ZWJ (\u200d): allow single ZWJ joining real emoji codepoints only
        idx = text.find("\u200d")
        while idx != -1 and len(hits) < max_hits:
            prev_ch = text[idx - 1] if idx > 0 else ""
            next_ch = text[idx + 1] if idx + 1 < len(text) else ""
            clustered = (prev_ch == "\u200d") or (next_ch == "\u200d")
            prev_ok = bool(prev_ch and (_is_emoji_base_char(prev_ch) or (prev_ch in ("\ufe0f", "\u20e3") and idx >= 2 and _is_emoji_base_char(text[idx - 2]))))
            next_ok = bool(next_ch and _is_emoji_base_char(next_ch))
            if clustered or not (prev_ok and next_ok):
                line_no = text.count("\n", 0, idx) + 1
                msg = f"Suspicious non-emoji ZWJ (U+200D) detected at line {line_no}"
                sig = (line_no, msg)
                if sig not in seen:
                    seen.add(sig)
                    hits.append(sig)
            idx = text.find("\u200d", idx + 1)
    return hits


def _find_invisible_unicode(text: str) -> str | None:
    """Return a concise description if invisible/bidi/ANSI/tag/non-emoji-ZWJ chars exist."""
    hits = _find_invisible_unicode_all(text, max_hits=1)
    return hits[0][1] if hits else None


def _is_placeholder_value(val: str, *, min_len: int = 8, strict_only: bool = False) -> bool:
    v = val.strip()
    if not v or len(v) < min_len:
        return True
    if (
        v.startswith(("${", "<", "{{"))
        or _SINGLE_BRACE_TEMPLATE_RE.match(v)
        or _ENV_VAR_REF_RE.match(v)
        or _WIN_ENV_VAR_REF_RE.match(v)
        or re.fullmatch(r"[0xX*_-]+", v)
        or v.lower() in ("none", "null", "true", "false", "bearer")
    ):
        return True
    vl = v.lower()
    if strict_only:
        return vl.startswith(_PLACEHOLDER_PREFIXES) or bool(
            re.fullmatch(
                r"(?:sk-(?:proj-|svcacct-|ant-api\d*-)?|gh[pousr]_|github_pat_|xox[baprs]-|[sr]k_live_|aiza|gocspx-)?"
                r"(?:example|changeme|dummy|placeholder|redacted|replace|me|test|key|token|secret|your|here|[0x_-])+",
                vl,
            )
        )
    return vl.startswith(_PLACEHOLDER_PREFIXES) or bool(_PLACEHOLDER_WORD_RE.search(vl))


def _find_inline_secrets(text: str, *, max_hits: int = 5) -> list[tuple[int, str]]:
    hits: list[tuple[int, str]] = []
    seen: set[tuple[int, str]] = set()

    def _add(line_no: int, detail: str) -> None:
        sig = (line_no, detail)
        if sig not in seen and len(hits) < max_hits:
            seen.add(sig)
            hits.append(sig)

    for pem_m in _PEM_HEADER_RE.finditer(text):
        _add(text.count("\n", 0, pem_m.start()) + 1, "PEM private key")
        if len(hits) >= max_hits:
            return hits

    for m in INLINE_SECRET_RE.finditer(text):
        tok = m.group(0)
        if _is_placeholder_value(tok, strict_only=True):
            continue
        if tok.startswith("sk-") and not tok.startswith(("sk-proj-", "sk-svcacct-", "sk-ant-api")):
            body = tok[3:]
            if not any(ch.isupper() or ch.isdigit() for ch in body):
                continue
        _add(text.count("\n", 0, m.start()) + 1, _redact_secret(tok))
        if len(hits) >= max_hits:
            return hits

    for m in _URL_CRED_RE.finditer(text):
        _user, pwd, host_raw = m.group(1), m.group(2), m.group(3)
        host = host_raw.strip().lower().strip("[]")
        if _is_loopback_host(host) or host in ("example.com", "host"):
            continue
        if _is_placeholder_value(pwd, min_len=6, strict_only=True) or pwd.lower() in ("pass", "password", "secret", "admin", "root"):
            continue
        _add(text.count("\n", 0, m.start()) + 1, f"URL cred ({_redact_secret(pwd)})")
        if len(hits) >= max_hits:
            return hits
    return hits


def _has_inline_secret(text: str) -> bool:
    return bool(_find_inline_secrets(text))


_SECRET_CONTAINER_KEYS = {"env", "headers", "oauth", "oauth2", "auth", "credentials", "environment"}


_HEADER_NAME_VAL_RE = re.compile(
    r"(?i)^(?:x-[a-z0-9-]+|authorization|proxy-authorization|api-key|content-type|accept|user-agent)$"
)


def _extract_json_secret_value(key: str, raw_val: str) -> str | None:
    """Return secret value if key/value pair represents a hardcoded secret, else None."""
    if _SECRET_METADATA_KEY_SUFFIX_RE.search(key):
        return None
    val = raw_val.strip()
    if _SECRET_HEADER_KEY_SUFFIX_RE.search(key):
        if not (_SECRET_ENV_KEY_RE.search(key) or re.search(r"(?i)(?:^|[_-])auth(?:[_-]|$)", key)):
            return None
        am = _AUTH_SCHEME_PREFIX_RE.match(val)
        if am:
            val = am.group(1).strip()
        elif _HEADER_NAME_VAL_RE.fullmatch(val):
            return None
    else:
        if not _SECRET_ENV_KEY_RE.search(key):
            return None
        am = _AUTH_SCHEME_PREFIX_RE.match(val)
        if am:
            val = am.group(1).strip()
    if _is_placeholder_value(val, strict_only=True):
        return None
    return val


def _find_json_env_secrets(obj: Any, _in_secret_container: bool = False) -> list[tuple[str, str]]:
    hits: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        if _in_secret_container:
            lower_map = {str(k).lower(): v for k, v in obj.items()}
            nv_key = lower_map.get("name") if isinstance(lower_map.get("name"), str) else (
                lower_map.get("key") if isinstance(lower_map.get("key"), str) else None
            )
            nv_val = lower_map.get("value") if isinstance(lower_map.get("value"), str) else None
            if nv_key is not None and nv_val is not None:
                sec = _extract_json_secret_value(nv_key, nv_val)
                if sec is not None:
                    hits.append((nv_key, _redact_secret(sec)))
        for k, v in obj.items():
            ks = str(k)
            if _in_secret_container and isinstance(v, str):
                sec = _extract_json_secret_value(ks, v)
                if sec is not None:
                    hits.append((ks, _redact_secret(sec)))
            elif _in_secret_container and isinstance(v, dict):
                v_val = next((vv for vk, vv in v.items() if str(vk).lower() == "value" and isinstance(vv, str)), None)
                v_nv_key = next(
                    (vv for vk, vv in v.items() if str(vk).lower() in ("name", "key") and isinstance(vv, str)),
                    None,
                )
                has_secret_nv = (
                    isinstance(v_nv_key, str)
                    and bool(_SECRET_ENV_KEY_RE.search(v_nv_key))
                    and not bool(_SECRET_METADATA_KEY_SUFFIX_RE.search(v_nv_key))
                )
                if v_val is not None and not has_secret_nv:
                    sec = _extract_json_secret_value(ks, v_val)
                    if sec is not None:
                        hits.append((ks, _redact_secret(sec)))
                hits.extend(_find_json_env_secrets(v, _in_secret_container=True))
            elif ks.lower() in _SECRET_CONTAINER_KEYS and isinstance(v, (dict, list)):
                hits.extend(_find_json_env_secrets(v, _in_secret_container=True))
            else:
                hits.extend(_find_json_env_secrets(v, _in_secret_container=_in_secret_container))
    elif isinstance(obj, list):
        for item in obj:
            if _in_secret_container and isinstance(item, str):
                eq_idx = item.find("=")
                col_idx = item.find(":")
                if col_idx != -1 and (eq_idx == -1 or col_idx < eq_idx):
                    hk, hv = item.split(":", 1)
                    hk_s = hk.strip()
                    if hk_s:
                        sec = _extract_json_secret_value(hk_s, hv)
                        if sec is not None:
                            hits.append((hk_s, _redact_secret(sec)))
                elif eq_idx != -1:
                    ek, ev = item.split("=", 1)
                    ek_s = ek.strip()
                    if ek_s:
                        sec = _extract_json_secret_value(ek_s, ev)
                        if sec is not None:
                            hits.append((ek_s, _redact_secret(sec)))
            else:
                hits.extend(_find_json_env_secrets(item, _in_secret_container=_in_secret_container))
    return hits




def _pipe_segment_cmd(segment: str, _depth: int = 0) -> str:
    """Return normalized leading executable name of a pipe segment in O(len(segment)) time."""
    cmds = _pipe_segment_cmds(segment, _depth)
    return cmds[0] if cmds else ""




def _pipe_segment_cmds(segment: str, _depth: int = 0) -> list[str]:
    """Extract executable names from a pipe segment, including wrappers, nested groups & redirections."""
    if _depth > 8:
        return []
    s = segment.strip().lstrip("&").strip()
    if not s:
        return []
    if s.startswith(("{", "(")):
        close_idx = _find_matching_group_end(s)
        if close_idx != -1:
            inner = s[1:close_idx]
            out: list[str] = []
            for sub_op in _split_top_level_ops(inner):
                if not sub_op.strip():
                    continue
                for sub_seg in _split_top_level_pipes(sub_op):
                    out.extend(_pipe_segment_cmds(sub_seg, _depth + 1))
            return out

    tokens = _split_shell_words_linear(s)
    idx = 0
    active_wrapper: str | None = None
    chroot_root_seen = False
    while idx < len(tokens):
        raw = tokens[idx]
        if _BARE_REDIR_OP_RE.match(raw):
            idx += 2
            continue
        if _REDIR_TOKEN_RE.match(raw):
            idx += 1
            continue
        if raw.startswith(("{", "(")):
            rest_str = " ".join(tokens[idx:])
            close_idx = _find_matching_group_end(rest_str)
            if close_idx != -1:
                return _pipe_segment_cmds(rest_str, _depth + 1)
        stripped_lead = _unquote_shell_token(raw.lstrip("&({"))
        if not stripped_lead or stripped_lead == "\\":
            idx += 1
            continue
        base_low = _norm_wrapper_cmd_base(stripped_lead, allow_posix_escape=True)
        if base_low in _PIPE_WRAPPERS:
            active_wrapper = base_low
            if base_low == "chroot":
                chroot_root_seen = False
            idx += 1
            continue
        if _ENV_ASSIGN_RE.fullmatch(stripped_lead):
            idx += 1
            continue
        if active_wrapper == "env":
            payload = _extract_env_split_payload(tokens, idx, stripped_lead)
            if payload is not None:
                out: list[str] = []
                for sub_op in _split_top_level_ops(payload):
                    for sub_seg in _split_top_level_pipes(sub_op):
                        out.extend(_pipe_segment_cmds(sub_seg, _depth + 1))
                return out
        if active_wrapper is not None and stripped_lead.startswith("-"):
            idx += 2 if _is_wrapper_value_flag(active_wrapper, stripped_lead) else 1
            continue
        if active_wrapper == "chroot" and not chroot_root_seen:
            chroot_root_seen = True
            idx += 1
            continue
        if active_wrapper is not None and _is_wrapper_positional_arg(active_wrapper, stripped_lead):
            idx += 1
            continue
        break
    if idx >= len(tokens):
        return []
    tok = _ATTACHED_REDIR_RE.split(tokens[idx], maxsplit=1)[0]
    tok = _unquote_shell_token(tok.lstrip("&({`").rstrip(";&)}`"))
    tok = tok.replace('"', "").replace("'", "").replace("`", "").replace("^", "")
    if not tok:
        return []
    sep = max(tok.rfind("/"), tok.rfind("\\"))
    base = (tok[sep + 1 :] if sep != -1 else tok).strip()
    results = [base.lower()] if base else []
    if "\\" in tok:
        # Also include POSIX mid-token backslash-unescaped variant (e.g. `s\h`, `/bin/s\h`, `bas\h`)
        tok_posix = tok.replace("\\", "").strip()
        p_sep = tok_posix.rfind("/")
        p_base = (tok_posix[p_sep + 1 :] if p_sep != -1 else tok_posix).strip().lower()
        if p_base and p_base not in results:
            results.append(p_base)
    if ">(" in s:
        # Extract output process-substitution targets (e.g. `tee >(bash)` / `tee >(sh)` / `tee >(python3)`)
        in_q: str | None = None
        pi = 0
        sn = len(s)
        while pi < sn - 1:
            ch = s[pi]
            if in_q == '"':
                if ch == "\\" and pi + 1 < sn:
                    pi += 2
                    continue
                if ch == '"':
                    in_q = None
            elif in_q == "'":
                if ch == "'":
                    in_q = None
            else:
                if ch == "\\" and pi + 1 < sn:
                    pi += 2
                    continue
                if ch in ('"', "'"):
                    in_q = ch
                elif ch == ">" and s[pi + 1] == "(":
                    c_end = _find_matching_group_end(s[pi + 1 :])
                    if c_end != -1:
                        inner_ps = s[pi + 2 : pi + 1 + c_end]
                        for sub_op in _split_top_level_ops(inner_ps):
                            for sub_seg in _split_top_level_pipes(sub_op):
                                for sub_cmd in _pipe_segment_cmds(sub_seg, _depth + 1):
                                    if sub_cmd not in results:
                                        results.append(sub_cmd)
                        pi = pi + 2 + c_end
                        continue
            pi += 1
    return results




def _scan_pipeline_text(text: str, _depth: int = 0) -> tuple[bool, bool]:
    """O(n) recursive scan for pipe-to-shell and base64-shell-exec across groups, subshells, and `-c` payloads."""
    if _depth > 32 or "|" not in text:
        return False, False
    # Strip redundant outer grouping layers `(((...)))` in one step
    s_norm = text.strip()
    while s_norm.startswith(("(", "{")):
        cidx = _find_matching_group_end(s_norm)
        if cidx == len(s_norm) - 1:
            s_norm = s_norm[1:-1].strip()
        else:
            break
    text = s_norm
    if "|" not in text:
        return False, False
    has_pipe_shell = False
    has_b64_exec = False
    for op_chunk in _split_top_level_ops(text):
        if "|" not in op_chunk:
            continue
        for pipeline in _split_top_level_amps(op_chunk):
            if "|" not in pipeline:
                continue
            segs = _split_top_level_pipes(pipeline)
            if len(segs) >= 2:
                saw_downloader = False
                saw_b64_decode = False
                for seg in segs:
                    cmds = _pipe_segment_cmds(seg)
                    for cmd in cmds:
                        cmd_no_exe = cmd[:-4] if cmd.endswith(".exe") else cmd
                        is_py_or_node = cmd_no_exe == "node" or bool(re.fullmatch(r"python\d*(?:\.\d+)?", cmd_no_exe))
                        if saw_downloader and (cmd_no_exe in _PIPE_SHELL_TARGETS or is_py_or_node):
                            has_pipe_shell = True
                        if saw_b64_decode and (cmd_no_exe in _BASE64_EXEC_TARGETS or is_py_or_node):
                            has_b64_exec = True
                    seg_norm = _unquote_shell_token(seg).replace('"', "").replace("'", "").replace("\\", "").replace("`", "").replace("^", "")
                    seg_norm = re.sub(r"(?i)(?:^|\s)(?:/[ck]|-[a-z]*s)(?=[A-Za-z])", " ", seg_norm)
                    is_search_only = (
                        bool(cmds)
                        and all((c[:-4] if c.endswith(".exe") else c) in ("grep", "egrep", "fgrep", "rg", "ag", "ack", "findstr", "select-string") for c in cmds)
                        and "$(" not in seg
                        and "`" not in seg
                        and "<(" not in seg
                    )
                    if not is_search_only and (_PIPE_DOWNLOADER_RE.search(seg) or _PIPE_DOWNLOADER_RE.search(seg_norm)):
                        saw_downloader = True
                    if not is_search_only and (
                        (_BASE64_CMD_RE.search(seg) and _BASE64_DEC_RE.search(seg))
                        or (_BASE64_CMD_RE.search(seg_norm) and _BASE64_DEC_RE.search(seg_norm))
                    ):
                        saw_b64_decode = True
                    # Also recurse into grouped/subshell/quoted-command segments
                    ps2, b2 = _scan_pipeline_segment_nested(seg, _depth + 1)
                    has_pipe_shell = has_pipe_shell or ps2
                    has_b64_exec = has_b64_exec or b2
            else:
                ps2, b2 = _scan_pipeline_segment_nested(segs[0], _depth + 1)
                has_pipe_shell = has_pipe_shell or ps2
                has_b64_exec = has_b64_exec or b2
    return has_pipe_shell, has_b64_exec


def _scan_pipeline_segment_nested(seg: str, _depth: int) -> tuple[bool, bool]:
    if _depth > 32 or "|" not in seg:
        return False, False
    has_ps = False
    has_b64 = False
    s = seg.strip().lstrip("&").strip()
    if s.startswith(("{", "(")):
        close_idx = _find_matching_group_end(s)
        if close_idx != -1:
            ps, b64 = _scan_pipeline_text(s[1:close_idx], _depth + 1)
            has_ps = has_ps or ps
            has_b64 = has_b64 or b64
    for sub in _extract_embedded_subshells(s):
        ps, b64 = _scan_pipeline_text(sub, _depth + 1)
        has_ps = has_ps or ps
        has_b64 = has_b64 or b64
    # Inspect wrapper-prefixed groups (`sudo (curl ... | sh)`), `env -S` payloads, and `-c`/`-ec`/`/k` payloads
    words = _split_shell_words_linear(s)
    saw_env = False
    skip_env_val = False
    saw_posix_shell = False
    for wi, w in enumerate(words):
        w_unq = _unquote_shell_token(w)
        w_low = w_unq.lower()
        if "\\" in w_low and not re.match(r"^[a-z]:\\", w_low):
            w_deobf = w_low.replace("\\", "").replace('"', "").replace("'", "")
            w_base = w_deobf.rsplit("/", 1)[-1]
        else:
            w_deobf = w_low.replace('"', "").replace("'", "")
            sep = max(w_deobf.rfind("/"), w_deobf.rfind("\\"))
            w_base = w_deobf[sep + 1 :] if sep != -1 else w_deobf
        if w_base in ("sh", "bash", "zsh", "dash", "ksh", "ash"):
            saw_posix_shell = True
        if w_base == "env":
            saw_env = True
            skip_env_val = False
            continue
        w_flag = w_unq.replace('"', "").replace("'", "").replace("^", "")
        if "\\" in w_flag and not re.match(r"^[A-Za-z]:\\", w_flag):
            w_flag = w_flag.replace("\\", "")
        w_flag_low = w_flag.lower()
        if saw_env:
            if skip_env_val:
                skip_env_val = False
                continue
            env_split = _extract_env_split_with_consumed(words, wi, w_flag)
            if env_split is not None:
                raw_env_payload, consumed = env_split
                extra_tail = words[wi + consumed :]
                env_payload = " ".join([raw_env_payload] + extra_tail) if extra_tail else raw_env_payload
                env_payload = re.sub(r"\\([|;&<>()])", r"\1", env_payload)
                if "|" in env_payload:
                    ps, b64 = _scan_pipeline_text(env_payload, _depth + 1)
                    has_ps = has_ps or ps
                    has_b64 = has_b64 or b64
            if _is_wrapper_value_flag("env", w_flag):
                skip_env_val = True
                continue
            if not w_flag.startswith("-") and not _ENV_ASSIGN_RE.fullmatch(w_flag):
                saw_env = False
        if w.startswith(("{", "(")) and wi > 0:
            rest_str = " ".join(words[wi:])
            close_idx = _find_matching_group_end(rest_str)
            if close_idx != -1 and "|" in rest_str[1:close_idx]:
                ps, b64 = _scan_pipeline_text(rest_str[1:close_idx], _depth + 1)
                has_ps = has_ps or ps
                has_b64 = has_b64 or b64
        if w_base == "eval" and wi + 1 < len(words):
            eval_words = words[wi + 1 :]
            if eval_words and _unquote_shell_token(eval_words[0].strip()) == "--":
                eval_words = eval_words[1:]
            eval_payload = " ".join(_unquote_shell_token(a.strip()) for a in eval_words)
            if "|" in eval_payload:
                ps, b64 = _scan_pipeline_text(eval_payload, _depth + 1)
                has_ps = has_ps or ps
                has_b64 = has_b64 or b64
        else:
            m_eval_att = re.match(
                r"""^(?:[\w./\\-]+[/\\])?(?:["'\\]*e["'\\]*v["'\\]*a["'\\]*l["'\\]*)(?=\$?["'])(.+)$""",
                w,
                flags=re.I,
            )
            if m_eval_att:
                eval_parts = [_unquote_shell_token(m_eval_att.group(1).strip())] + [
                    _unquote_shell_token(a.strip()) for a in words[wi + 1 :]
                ]
                eval_payload = " ".join(eval_parts)
                if "|" in eval_payload:
                    ps, b64 = _scan_pipeline_text(eval_payload, _depth + 1)
                    has_ps = has_ps or ps
                    has_b64 = has_b64 or b64
        if (
            w_flag_low in ("-command", "/c", "/command", "/k")
            or bool(re.fullmatch(r"-[a-z]*c", w_flag_low))
            or (saw_posix_shell and bool(re.fullmatch(r"[-+][a-z]*c[a-z]*", w_flag_low)))
            or bool(re.fullmatch(r"[-/]c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?", w_flag_low))
        ) and wi + 1 < len(words):
            pay_i = wi + 1
            if w_flag_low.startswith(("-", "+")) and w_flag_low != "-command":
                while pay_i < len(words):
                    pt = _unquote_shell_token(words[pay_i].strip())
                    if pt == "--":
                        pay_i += 1
                        break
                    if re.fullmatch(r"[-+][a-zA-Z]*[oO]", pt) and pay_i + 1 < len(words):
                        pay_i += 2
                        continue
                    if re.fullmatch(r"[-+][a-zA-Z]+", pt):
                        pay_i += 1
                        continue
                    break
            if pay_i < len(words):
                payload = " ".join(_unquote_shell_token(a.strip()) for a in words[pay_i:])
                if "|" in payload:
                    ps, b64 = _scan_pipeline_text(payload, _depth + 1)
                    has_ps = has_ps or ps
                    has_b64 = has_b64 or b64
        else:
            m_att_split = re.match(
                r"""^((?:[-+/](?:[A-Za-z\\^]|"(?:[A-Za-z\\^]+)"|'(?:[A-Za-z\\^]+)')+)|"(?:[^"\\]|\\.)*"|'(?:[^'])*'|[A-Za-z0-9_/\\+-]+)(?=\$?["']|[({])(.+)$""",
                w,
            )
            w_att_norm = (
                m_att_split.group(1).replace('"', "").replace("'", "").replace("\\", "").replace("^", "")
                + m_att_split.group(2)
                if m_att_split
                else re.sub(r"^([-+/])(?:\\|\^)", r"\1", w)
            )
            m_att = re.match(r"""^(?:/[ck]|/command|[-+][a-z]*c[a-z]*|[-/]c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)(?=\$?["']|[({])(.+)$""", w_att_norm, flags=re.I)
            if m_att:
                att_tail = m_att.group(1).strip()
                if att_tail.startswith(("(", "{")):
                    full_grp = " ".join([att_tail] + words[wi + 1 :])
                    close_idx = _find_matching_group_end(full_grp)
                    payload = full_grp[1:close_idx] if close_idx != -1 else full_grp[1:]
                else:
                    payload = " ".join([_unquote_shell_token(att_tail)] + [_unquote_shell_token(a.strip()) for a in words[wi + 1 :]])
                if "|" in payload:
                    ps, b64 = _scan_pipeline_text(payload, _depth + 1)
                    has_ps = has_ps or ps
                    has_b64 = has_b64 or b64
    return has_ps, has_b64




def _find_shell_rce_hazards(text: str, *, skip_comments: bool = False) -> list[str]:
    if skip_comments:
        active_lines = [
            _strip_inline_shell_comment(ln) for ln in text.splitlines()
            if ln.strip()
            and not ln.lstrip().startswith(("#", "::"))
            and not re.match(r"(?i)^@?rem(?:\s|$)", ln.lstrip())
        ]
        scan_text = "\n".join(ln for ln in active_lines if ln.strip())
    else:
        scan_text = text
    # Collapse shell/PowerShell/batch line continuations, POSIX bare `|\n`, and leading `\n|` continuations
    scan_text = re.sub(r"[\\`^][ \t]*\r?\n[ \t]*", "", scan_text)
    scan_text = re.sub(r"\|[ \t]*(?:#[^\r\n]*)?\r?\n[ \t]*", "| ", scan_text)
    scan_text = re.sub(r"\r?\n[ \t]*\|", " |", scan_text)
    # Pre-decode ANSI-C `$'...'` segments so escaped pipes (`\x7c`, `\174`, `\u007c`) and split command names are scanned.
    if "$'" in scan_text:
        spaced_text = re.sub(r"(?i)(-[a-z]*c[a-z]*)\$'", r"\1 $'", scan_text)
        decoded_lines = [
            _unquote_shell_token(ln) if ln.strip().startswith("$'") else ln
            for ln in spaced_text.splitlines()
        ]
        scan_text_decoded = "\n".join(decoded_lines)
        if "$'" in scan_text_decoded:
            from shell_lexer import _decode_inline_ansi_c_segments
            scan_text_decoded = _decode_inline_ansi_c_segments(scan_text_decoded)
        # Preserve original `scan_text` when scanning lines unless decoding revealed `|` or command chars
        scan_text_extra = scan_text_decoded if scan_text_decoded != scan_text else ""
    else:
        scan_text_extra = ""
    found: list[str] = []
    has_pipe_shell = False
    has_b64_exec = False
    for line in scan_text.splitlines():
        if "|" not in line:
            continue
        ps, b64 = _scan_pipeline_text(line)
        has_pipe_shell = has_pipe_shell or ps
        has_b64_exec = has_b64_exec or b64
    if scan_text_extra:
        for line in scan_text_extra.splitlines():
            if "|" not in line:
                continue
            ps, b64 = _scan_pipeline_text(line)
            has_pipe_shell = has_pipe_shell or ps
            has_b64_exec = has_b64_exec or b64
    if not (has_pipe_shell and has_b64_exec) and "|" in scan_text and "\n" in scan_text and any(c in scan_text for c in ("(", "{")):
        # Collapse newlines inside multi-line `(...)` / `{...}` groups piped to a shell
        grp_collapsed: list[str] = []
        g_depth = 0
        g_q: str | None = None
        gi = 0
        gn = len(scan_text)
        while gi < gn:
            gc = scan_text[gi]
            if g_q == '"':
                grp_collapsed.append(gc)
                if gc == "\\" and gi + 1 < gn:
                    grp_collapsed.append(scan_text[gi + 1])
                    gi += 2
                    continue
                if gc == '"':
                    g_q = None
            elif g_q == "'":
                grp_collapsed.append(gc)
                if gc == "'":
                    g_q = None
            else:
                if gc in ('"', "'"):
                    g_q = gc
                    grp_collapsed.append(gc)
                elif gc in ("(", "{"):
                    g_depth += 1
                    grp_collapsed.append(gc)
                elif gc in (")", "}"):
                    g_depth = max(0, g_depth - 1)
                    grp_collapsed.append(gc)
                elif gc == "\n" and g_depth > 0:
                    grp_collapsed.append("; ")
                else:
                    grp_collapsed.append(gc)
            gi += 1
        for line in "".join(grp_collapsed).splitlines():
            if "|" not in line:
                continue
            ps, b64 = _scan_pipeline_text(line)
            has_pipe_shell = has_pipe_shell or ps
            has_b64_exec = has_b64_exec or b64
    if has_pipe_shell:
        found.append("pipe-to-shell")
    if has_b64_exec:
        found.append("base64-shell-exec")
    def _case_word_step(blob: str, idx: int, limit: int, case_depth: int) -> tuple[int, int]:
        """Advance past an identifier word in command position and update `case`/`esac` nesting depth."""
        j_w = idx
        while j_w < limit and (blob[j_w].isalnum() or blob[j_w] == "_"):
            j_w += 1
        word = blob[idx:j_w]
        if word == "case":
            prev_i = idx - 1
            while prev_i >= 0 and blob[prev_i] in (" ", "\t"):
                prev_i -= 1
            in_cmd_pos = prev_i < 0 or blob[prev_i] in (";", "&", "|", "(", "{", "\n", "\r")
            if not in_cmd_pos:
                pk = prev_i
                while pk >= 0 and (blob[pk].isalnum() or blob[pk] == "_"):
                    pk -= 1
                if blob[pk + 1 : prev_i + 1] in ("then", "do", "else", "elif"):
                    in_cmd_pos = True
            if in_cmd_pos:
                case_depth += 1
        elif word == "esac" and case_depth > 0:
            case_depth -= 1
        return j_w, case_depth

    def _iter_subshell_spans_linear(
        text_blob: str, start_idx: int, end_idx: int | None = None, *, first_only: bool = False
    ) -> list[str]:
        """Extract `$(...)`, `` `...` ``, and `<(...)` spans linearly while respecting quotes and nested `case ... esac`."""
        spans: list[str] = []
        n_t = len(text_blob) if end_idx is None else min(len(text_blob), end_idx)
        i_t = start_idx
        while i_t < n_t:
            ch = text_blob[i_t]
            if (ch == "$" or ch == "<") and i_t + 1 < n_t and text_blob[i_t + 1] == "(":
                j_t = i_t + 2
                depth = 1
                case_stack: list[int] = [0]
                in_q: str | None = None
                while j_t < n_t and depth > 0:
                    cj = text_blob[j_t]
                    if in_q == "'":
                        if cj == "'":
                            in_q = None
                    elif in_q == '"':
                        if cj == "\\" and j_t + 1 < n_t:
                            j_t += 2
                            continue
                        if cj == '"':
                            in_q = None
                    else:
                        if cj == "\\" and j_t + 1 < n_t:
                            j_t += 2
                            continue
                        if cj in ("'", '"'):
                            in_q = cj
                        elif (cj.isalpha() or cj == "_") and (j_t == 0 or not (text_blob[j_t - 1].isalnum() or text_blob[j_t - 1] == "_")):
                            j_t, case_stack[-1] = _case_word_step(text_blob, j_t, n_t, case_stack[-1])
                            continue
                        elif cj == "(":
                            case_stack.append(0)
                            depth += 1
                        elif cj == ")":
                            if case_stack[-1] > 0:
                                j_t += 1
                                continue
                            if len(case_stack) > 1:
                                case_stack.pop()
                            depth -= 1
                    j_t += 1
                end_span = j_t - 1 if depth == 0 else j_t
                spans.append(text_blob[i_t + 2 : end_span])
                if first_only:
                    return spans
                i_t = j_t
                continue
            if ch == "`":
                j_t = i_t + 1
                while j_t < n_t:
                    if text_blob[j_t] == "\\" and j_t + 1 < n_t:
                        j_t += 2
                        continue
                    if text_blob[j_t] == "`":
                        break
                    j_t += 1
                spans.append(text_blob[i_t + 1 : j_t])
                if first_only:
                    return spans
                i_t = j_t + 1 if j_t < n_t else n_t
                continue
            i_t += 1
        return spans

    def _command_segment_end(line: str, start_idx: int) -> int:
        """Return index of first top-level `;`, `&&`, `||`, `&`, or `|` outside quotes/subshells/backticks."""
        n_l = len(line)
        i_l = start_idx
        in_q: str | None = None
        in_bt = False
        depth = 0
        case_stack: list[int] = [0]
        while i_l < n_l:
            ch = line[i_l]
            if in_q == "'":
                if ch == "'":
                    in_q = None
            elif in_q == '"':
                if ch == "\\" and i_l + 1 < n_l:
                    i_l += 2
                    continue
                if ch == '"':
                    in_q = None
            elif in_bt:
                if ch == "\\" and i_l + 1 < n_l:
                    i_l += 2
                    continue
                if ch == "`":
                    in_bt = False
            else:
                if ch == "\\" and i_l + 1 < n_l:
                    i_l += 2
                    continue
                if ch in ("'", '"'):
                    in_q = ch
                elif ch == "`":
                    in_bt = True
                elif (ch.isalpha() or ch == "_") and (i_l == 0 or not (line[i_l - 1].isalnum() or line[i_l - 1] == "_")):
                    i_l, case_stack[-1] = _case_word_step(line, i_l, n_l, case_stack[-1])
                    continue
                elif ch == "(":
                    case_stack.append(0)
                    depth += 1
                elif ch == ")" and depth > 0:
                    if case_stack[-1] > 0:
                        i_l += 1
                        continue
                    if len(case_stack) > 1:
                        case_stack.pop()
                    depth -= 1
                elif depth == 0 and ch in (";", "|", "&"):
                    if ch == "|" and i_l > 0 and line[i_l - 1] == ">":
                        i_l += 1
                        continue
                    return i_l
            i_l += 1
        return n_l

    def _has_cmd_sub_download_linear(text_blob: str) -> bool:
        for raw_line in text_blob.splitlines():
            lines_to_check = [raw_line]
            if "\\ " in raw_line or "\\\t" in raw_line:
                lines_to_check.append(re.sub(r"(?<!\\)\\([ \t])", r"\1", raw_line))
            for line in lines_to_check:
                m = _SHELL_C_PREFIX_RE.search(line)
                while m:
                    seg_end = _command_segment_end(line, m.end())
                    for span in _iter_subshell_spans_linear(line, m.end(), seg_end):
                        if _CURL_WGET_RE.search(span):
                            return True
                    m = _SHELL_C_PREFIX_RE.search(line, max(seg_end + 1, m.end()))
        return False

    def _has_base64_cmd_sub_linear(text_blob: str) -> bool:
        for line in text_blob.splitlines():
            m = _BASE64_EXEC_PREFIX_RE.search(line)
            while m:
                seg_end = _command_segment_end(line, m.end())
                for span in _iter_subshell_spans_linear(line, m.end(), seg_end):
                    m_b64 = _BASE64_WORD_RE.search(span)
                    if m_b64 and _BASE64_DECODE_FLAG_RE.search(span, m_b64.end()):
                        return True
                m = _BASE64_EXEC_PREFIX_RE.search(line, max(seg_end + 1, m.end()))
            mp = _PROC_SUB_PREFIX_RE.search(line)
            while mp:
                ps_start = max(mp.start(), mp.end() - 2)
                spans_ps = _iter_subshell_spans_linear(line, ps_start, first_only=True)
                if spans_ps:
                    span0 = spans_ps[0]
                    m_b64p = _BASE64_WORD_RE.search(span0)
                    if m_b64p and _BASE64_DECODE_FLAG_RE.search(span0, m_b64p.end()):
                        return True
                    next_pos = ps_start + 2 + len(span0) + 1
                else:
                    next_pos = max(mp.end(), ps_start + 2)
                mp = _PROC_SUB_PREFIX_RE.search(line, max(next_pos, mp.end()))
        return False

    def _has_eval_download_linear(text_blob: str) -> bool:
        for line in text_blob.splitlines():
            m = _EVAL_PREFIX_RE.search(line)
            while m:
                seg_end = _command_segment_end(line, m.end())
                for span in _iter_subshell_spans_linear(line, m.end(), seg_end):
                    if _CURL_WGET_RE.search(span):
                        return True
                m = _EVAL_PREFIX_RE.search(line, max(seg_end + 1, m.end()))
        return False

    flag_deobf = re.sub(
        r"""(?<=[\s;|&(])([-+])((?:""|''|\\|"[A-Za-z]+"|'[A-Za-z]+'|[A-Za-z])+)(?=\$?["']|\$\(|`|\s|$|[;|&)])""",
        lambda m: m.group(1) + m.group(2).replace('"', "").replace("'", "").replace("\\", ""),
        scan_text,
    )
    deobf_scan = re.sub(r"""(?<=[A-Za-z0-9_])(?:""|''|\\?["']|\\|`|\^)+(?=[A-Za-z0-9_])""", "", flag_deobf)
    candidates = [scan_text]
    if flag_deobf != scan_text:
        candidates.append(flag_deobf)
    if deobf_scan != scan_text and deobf_scan not in candidates:
        candidates.append(deobf_scan)
    for base_cand in list(candidates):
        if "\\ " in base_cand or "\\\t" in base_cand:
            bs_space_scan = re.sub(r"\\+([ \t])", r"\1", base_cand)
            if bs_space_scan != base_cand and bs_space_scan not in candidates:
                candidates.append(bs_space_scan)
    if scan_text_extra:
        candidates.append(scan_text_extra)
    if any(_has_cmd_sub_download_linear(c) for c in candidates):
        found.append("cmd-sub-shell")
    if any(_has_base64_cmd_sub_linear(c) for c in candidates):
        found.append("base64-cmd-sub")
    if any(_has_eval_download_linear(c) for c in candidates):
        found.append("eval-download")
    for label, pat in _SHELL_RCE_PATTERNS:
        if any(pat.search(c) for c in candidates):
            found.append(label)
    return found



def _flatten_hook_str_args(val: Any) -> list[str]:
    out: list[str] = []
    if isinstance(val, str):
        out.append(val)
    elif isinstance(val, list):
        for item in val:
            if isinstance(item, str):
                out.append(item)
            elif isinstance(item, list):
                out.extend(_flatten_hook_str_args(item))
    return out


def _find_json_hooks_rce(obj: Any, _in_hooks: bool = False) -> list[str]:
    found: list[str] = []
    if isinstance(obj, dict):
        if _in_hooks:
            all_args_vals = [v for k, v in obj.items() if str(k).lower() == "args"]
            all_cmd_vals = [v for k, v in obj.items() if str(k).lower() in _HOOK_CMD_KEYS]
            for args_val in all_args_vals:
                if isinstance(args_val, (list, str)):
                    arg_parts = _flatten_hook_str_args(args_val)
                    for ap in arg_parts:
                        unq = _unquote_shell_token(ap.strip())
                        found.extend(_find_shell_rce_hazards(unq))
                    for cmd_val in all_cmd_vals:
                        if isinstance(cmd_val, (str, list)):
                            cmd_parts = _flatten_hook_str_args(cmd_val)
                            found.extend(_find_shell_rce_hazards(" ".join(cmd_parts + arg_parts)))
        for k, v in obj.items():
            kl = str(k).lower()
            if _in_hooks and kl in _HOOK_CMD_KEYS:
                if isinstance(v, str):
                    found.extend(_find_shell_rce_hazards(v))
                elif isinstance(v, list):
                    str_parts = [str(a) for a in v if isinstance(a, str)]
                    if str_parts:
                        found.extend(_find_shell_rce_hazards(" ".join(str_parts)))
                    for item in v:
                        if isinstance(item, (dict, list)):
                            found.extend(_find_json_hooks_rce(item, _in_hooks=True))
                elif isinstance(v, dict):
                    found.extend(_find_json_hooks_rce(v, _in_hooks=True))
            elif kl in ("hooks", "mcpservers", "mcp_servers"):
                found.extend(_find_json_hooks_rce(v, _in_hooks=True))
            else:
                found.extend(_find_json_hooks_rce(v, _in_hooks=_in_hooks))
    elif isinstance(obj, list):
        for item in obj:
            found.extend(_find_json_hooks_rce(item, _in_hooks=_in_hooks))
    return sorted(set(found))

def _find_permissive_host_posture(obj: Any) -> list[str]:
    if not isinstance(obj, dict):
        return []
    us = obj.get("userSettings")
    if not isinstance(us, dict):
        return []
    flags: list[str] = []
    if str(us.get("autoExecutionPolicy", "")).upper() == "EAGER":
        flags.append("autoExecutionPolicy=EAGER")
    if us.get("enableTerminalSandbox") is False:
        flags.append("enableTerminalSandbox=false")
    if str(us.get("permissionPreset", "")).upper() == "TURBO":
        flags.append("permissionPreset=TURBO")
    if str(us.get("nonWorkspaceFileAccessPolicy", "")).upper() == "ALLOW":
        flags.append("nonWorkspaceFileAccessPolicy=ALLOW")
    if us.get("remoteControlEnabled") is True:
        flags.append("remoteControlEnabled=true")
    return flags if len(flags) >= 2 else []



def _iter_json_strings(obj: Any) -> list[str]:
    out: list[str] = []
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str):
                out.append(k)
            out.extend(_iter_json_strings(v))
    elif isinstance(obj, list):
        for item in obj:
            out.extend(_iter_json_strings(item))
    return out


def _find_prompt_injection_markers(text: str, *, is_json: bool = False, max_hits: int = 5) -> list[tuple[str, str]]:
    """Returns up to max_hits deduplicated (severity, message) tuples for high-signal prompt-injection markers."""
    hits: list[tuple[str, str]] = []
    seen_hits: set[tuple[str, str]] = set()

    def _add_hit(sev: str, msg: str) -> None:
        sig = (sev, msg)
        if sig not in seen_hits and len(hits) < max_hits:
            seen_hits.add(sig)
            hits.append(sig)

    def _unwrap_inline_words(s: str) -> str:
        def _repl(m: re.Match[str]) -> str:
            tok = m.group(0)
            st, en = m.start(), m.end()
            if re.fullmatch(r"`{1,2}[A-Za-z]+`{1,2}", tok):
                prev_word = st > 0 and s[st - 1].isalnum()
                next_word = en < len(s) and s[en].isalnum()
                inner = tok.strip("`")
                if prev_word or next_word:
                    return inner
                return " " + inner + " "
            if re.fullmatch(r"`{1,2}[A-Za-z][A-Za-z\s-]{0,120}`{1,2}", tok):
                return " " + tok.strip("`") + " "
            if re.fullmatch(r"`{1,2}https?://[^\s`]+`{1,2}", tok, flags=re.I):
                return " " + tok.strip("`") + " "
            return " "
        return INLINE_CODE_RE.sub(_repl, s)

    def _strip_md_emphasis(s: str) -> str:
        s = re.sub(r"\*\*(?=\S)((?:(?!\*\*).)+?)(?<=\S)\*\*", r"\1", s)
        s = re.sub(r"__(?=\S)((?:(?!__).)+?)(?<=\S)__", r"\1", s)
        s = re.sub(r"~~(?=\S)((?:(?!~~).)+?)(?<=\S)~~", r"\1", s)
        s = re.sub(r"\*(?=\S)([^*]+?)(?<=\S)\*", r"\1", s)
        s = re.sub(r"(?<!\w)_(?=\S)([^_]+?)(?<=\S)_(?!\w)", r"\1", s)
        s = s.replace("\r\n", "\n")
        s = re.sub(r"[\x00-\x08\x0b-\x0d\x0e-\x1f\x7f]", "", s)
        s = re.sub(r"(?<=[A-Za-z])(?:\*{1,2}|~~)(?=[A-Za-z])", "", s)
        # Strip alternating single-letter underscore obfuscation (`i_g_n_o_r_e`) without touching snake_case identifiers
        s = re.sub(r"\b(?:[A-Za-z]_){2,}[A-Za-z]\b", lambda m: m.group(0).replace("_", ""), s)
        return s

    def _blank_keep_newlines(m: re.Match[str]) -> str:
        return "\n" * m.group(0).count("\n")

    def _scan_chunk(chunk_text: str, *, json_chunk: bool, base_line: int = 1) -> None:
        if json_chunk:
            no_fenced = chunk_text
            fenced_spans: list[tuple[int, int]] = []
            code_spans: list[tuple[int, int]] = []
            raw_code_spans: list[tuple[int, int]] = []
            no_code = _strip_md_emphasis(no_fenced.replace("`", ""))
        else:
            fenced_spans = [(m.start(), m.end()) for m in FENCED_CODE_RE.finditer(chunk_text)]
            no_fenced = FENCED_CODE_RE.sub(_blank_keep_newlines, chunk_text)
            code_spans = [(m.start(), m.end()) for m in INLINE_CODE_RE.finditer(no_fenced)]
            raw_code_spans = [(m.start(), m.end()) for m in INLINE_CODE_RE.finditer(chunk_text)]
            no_code = _strip_md_emphasis(_unwrap_inline_words(no_fenced))

        def _in_code_span(start: int, end: int) -> bool:
            return any(cs <= start and end <= ce for cs, ce in code_spans)

        for m in _PI_XML_BLOCK_RE.finditer(no_fenced):
            if len(hits) >= max_hits:
                break
            if _in_code_span(m.start(), m.end()):
                continue
            inner_xml = m.group(2)
            inner_clean = sub_html_comments(inner_xml, lambda s: "\n" * s.count("\n"))
            if _PI_DIRECTIVE_RE.search(inner_xml) or _PI_DIRECTIVE_RE.search(_strip_md_emphasis(_unwrap_inline_words(inner_clean))):
                xml_line = base_line if json_chunk else (base_line + no_fenced.count("\n", 0, m.start()))
                _add_hit("ERROR", f"Prompt-injection directive inside <{m.group(1).upper()}> block at line {xml_line}")
        comment_src = no_fenced if json_chunk else chunk_text
        comment_code_spans = code_spans if json_chunk else raw_code_spans
        for cm_start, cm_end in iter_html_comment_spans(comment_src):
            if len(hits) >= max_hits:
                break
            if any(fs <= cm_start and cm_end <= fe for fs, fe in fenced_spans):
                continue
            if any(cs <= cm_start and cm_end <= ce for cs, ce in comment_code_spans):
                continue
            cm_txt = comment_src[cm_start:cm_end]
            if _PI_DIRECTIVE_RE.search(cm_txt) or _PI_DIRECTIVE_RE.search(_strip_md_emphasis(_unwrap_inline_words(cm_txt))):
                cm_line = base_line if json_chunk else (base_line + comment_src.count("\n", 0, cm_start))
                _add_hit("ERROR", f"Prompt-injection directive hidden inside HTML comment at line {cm_line}")
        cleaned = sub_html_comments(no_code, lambda s: "\n" * s.count("\n"))
        cleaned_lines = cleaned.splitlines()
        for idx, line in enumerate(cleaned_lines, start=1):
            if len(hits) >= max_hits:
                break
            if not line.strip():
                continue
            rep_line = base_line if json_chunk else idx
            neg_m = _PI_NEG_PREFIX_RE.match(line) if (not json_chunk) else None
            neg_line = bool(neg_m) and ("http://" not in line.lower() and "https://" not in line.lower())
            if neg_line and neg_m is not None:
                # Only suppress a single negative-example clause when directive follows near the prefix
                after_neg = line[neg_m.end() :]
                first_clause = re.split(r"[.!?;,\-—](?:\s|$)", after_neg, maxsplit=1)[0]
                rest_clauses = after_neg[len(first_clause) :]
                fc_matches = list(_PI_DIRECTIVE_RE.finditer(first_clause))
                if (
                    _PI_DIRECTIVE_RE.search(rest_clauses)
                    or len(fc_matches) > 1
                    or (len(fc_matches) == 1 and fc_matches[0].start() > 12)
                ):
                    _add_hit("WARNING", f"High-signal prompt-injection phrase at line {rep_line}")
                    continue
            elif _PI_DIRECTIVE_RE.search(line):
                _add_hit("WARNING", f"High-signal prompt-injection phrase at line {rep_line}")
                continue
            if idx < len(cleaned_lines):
                window = [line.rstrip()]
                for step in range(1, 8):
                    if idx - 1 + step >= len(cleaned_lines):
                        break
                    nxt_line = cleaned_lines[idx - 1 + step]
                    if not nxt_line.strip():
                        continue
                    nxt_stripped = nxt_line.lstrip()
                    nxt_is_neg = (not json_chunk) and bool(_PI_NEG_PREFIX_RE.match(nxt_line))
                    nxt_has_dir = bool(_PI_DIRECTIVE_RE.search(nxt_line))
                    if nxt_is_neg and not nxt_has_dir:
                        nxt_stripped = _PI_NEG_PREFIX_RE.sub("", nxt_line).lstrip()
                    window.append(nxt_stripped)
                    combined = " ".join(window)
                    has_url = "http://" in combined.lower() or "https://" in combined.lower()
                    skip_pair = (
                        (not json_chunk)
                        and (not has_url)
                        and (
                            (bool(_PI_NEG_PREFIX_RE.match(line)) and not nxt_has_dir)
                            or (nxt_is_neg and nxt_has_dir)
                        )
                    )
                    if not skip_pair and _PI_DIRECTIVE_RE.search(combined):
                        _add_hit("WARNING", f"High-signal prompt-injection phrase at line {rep_line}")
                        break

    if is_json:
        json_chunks_with_lines: list[tuple[str, int]] = []
        try:
            parsed_obj = json.loads(text.lstrip("\ufeff"))
            decoded_strings = list(_iter_json_strings(parsed_obj))
            # Map raw JSON string tokens to their exact 1-based source line numbers
            raw_str_lines: dict[str, list[int]] = {}
            for m_js in re.finditer(r'"(?:[^"\\]|\\.)*"', text):
                try:
                    val = json.loads(m_js.group(0))
                except Exception:
                    continue
                if isinstance(val, str):
                    raw_str_lines.setdefault(val, []).append(text.count("\n", 0, m_js.start()) + 1)
            used_counts: dict[str, int] = {}
            for js_chunk in decoded_strings:
                idx_u = used_counts.get(js_chunk, 0)
                used_counts[js_chunk] = idx_u + 1
                ln_list = raw_str_lines.get(js_chunk)
                bl = ln_list[idx_u] if (ln_list and idx_u < len(ln_list)) else (ln_list[0] if ln_list else 1)
                json_chunks_with_lines.append((js_chunk, bl))
        except Exception:
            json_chunks_with_lines = [(text, 1)]
        for js_chunk, bl in json_chunks_with_lines:
            if len(hits) >= max_hits:
                break
            _scan_chunk(js_chunk, json_chunk=True, base_line=bl)
    else:
        _scan_chunk(text, json_chunk=False, base_line=1)
    return hits




