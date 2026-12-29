#!/usr/bin/env python3
"""Deterministic, zero-dependency stdlib CLI for skill-plugin-audit.

Subcommands:
  snapshot         Hash audited roots (or a single target) and diff against a prior snapshot.
  inventory        Discover skills, plugins, rules, configs, stray items, and token budget.
  lint             Run fast stdlib static checks (frontmatter, links, AST, PS 5.1 BOM, Unicode).
  verify           Run Phase 3 completeness gate and JSON schema validation on <AUDIT_DIR>.
  check-adherence  Verify post-routing transcript adherence (SKILL.md, refs, scripts, tools).

Exit codes:
  0  Success / clean
  1  Integrity diff, lint errors, or completeness/schema verification failed
  2  Invalid arguments, ambiguous/missing target, or missing required inputs
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import ipaddress
import json
import math
import os
import platform
import re
import shutil
import subprocess
import sys
import urllib.parse
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

SKIP_DIRS = {"node_modules", ".git", "__pycache__"}
SKILL_COMPANION_DIRS = {"references", "scripts", "examples", "resources", "assets"}

VALID_SKILL_TYPES = {"DISCIPLINE", "TECHNIQUE", "PATTERN", "REFERENCE"}
VALID_EXEC_MODES = {"pure_text", "sandboxed"}
VALID_ATTRIBUTIONS = {"none", "native_model", "user_rules_overlap", "leaked_description"}
VALID_VERDICTS = {"PASS_STRONG", "PASS_REDUNDANT", "PARTIAL_NOISY", "FAIL_INEFFECTIVE"}
VALID_DISPOSITIONS = {"KEEP", "TIGHTEN", "SPLIT", "MERGE", "DEMOTE_TO_RULE", "RETIRE"}
VALID_DEPTHS = {"standard", "lite"}
VALID_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "BLOAT-SIMPLIFY"}
BLOCKING_FINDING_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
VALID_FINDING_STATUSES = {"VERIFIED", "UNVERIFIED"}
WIN_RESERVED_NAMES = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}

MAX_LINT_FILE_BYTES = 2 * 1024 * 1024

INVISIBLE_CHARS_RE = re.compile(
    r"[\x00\x1b\x9b\u00ad\u034f\u061c\u115f\u1160\u180e\u200b\u200c\u200e\u200f"
    r"\u2028\u2029\u202a-\u202e\u2060-\u2069\u2800\u3164\ufe00-\ufe0e\ufeff\uffa0"
    r"\U000e0000-\U000e007f\U000e0100-\U000e01ef]"
)
_UNICODE_TAG_RUN_RE = re.compile(r"[\U000e0000-\U000e007f]{2,}")
MD_LINK_RE = re.compile(r"(?<!!)\[[^\]]+\]\((<[^>]+>|[^)\s]+(?:\s+[^)]*)?)\)")
FENCED_CODE_RE = re.compile(
    r"(?m)^[ \t]{0,3}(?:(`{3,})[^\n]*\r?\n(?:.*?\r?\n)??[ \t]{0,3}\1`*|(~{3,})[^\n]*\r?\n(?:.*?\r?\n)??[ \t]{0,3}\2~*)[ \t]*(?:\r?\n|\Z)",
    flags=re.S,
)
INLINE_CODE_RE = re.compile(r"``(?:[^`\r\n]|`(?!`))*``|`[^`\r\n]*`")
HTML_COMMENT_RE = re.compile(r"<!--.*?-->", flags=re.S)
UNPINNED_RUNNER_RE = re.compile(
    r"""\b(?:npx\s+(?:(?:[^\n;|&]*\s)?(?:-p|--package)(?:=|\s+)["']?(?!@?[\w./-]+@\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?(?:["'\s]|$))[^\s"'|;&]+(?=[^\n;|&]*(?:\s|^)(?:-[a-z]*y[a-z]*|--yes(?:=true|=1)?)\b(?!(?:(?:-{1,2}[A-Za-z0-9_][A-Za-z0-9_-]*(?:=[^\s"']*)?)\s+)*(?:--yes=(?:false|0)|-y=(?:false|0)|--no-install|--no)\b))|(?:(?:-{1,2}[A-Za-z0-9_][A-Za-z0-9_-]*(?:=[^\s"']*)?)\s+)*(?:-[a-z]*y[a-z]*|--yes(?:=true|=1)?)\s+(?!(?:(?:-{1,2}[A-Za-z0-9_][A-Za-z0-9_-]*(?:=[^\s"']*)?)\s+)*(?:--yes=(?:false|0)|-y=(?:false|0)|--no-install|--no)\b)(?:[^\n;|&]*?(?:-p|--package)(?:=|\s+)["']?(?!@?[\w./-]+@\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?(?:["'\s]|$))|(?![^"\n;|&]*(?:-p|--package)(?:=|\s+))(?:(?:--registry|--prefix|--cache|--cache-dir|--loglevel|--node-options)\s+[^\s"']+\s+|(?!(?:--registry|--prefix|--cache|--cache-dir|--loglevel|--node-options)\s)-{1,2}[A-Za-z0-9_][A-Za-z0-9_-]*(?:=[^\s"']*)?\s+)*["']?(?!@?[\w./-]+@\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?(?:["'\s]|$))(?!-)))|(?:pnpx|bunx)\s+(?:(?:--registry|--prefix|--cache|--cache-dir|--loglevel|--node-options)\s+[^\s"']+\s+|(?!(?:--registry|--prefix|--cache|--cache-dir|--loglevel|--node-options)\s)-{1,2}[A-Za-z0-9_][A-Za-z0-9_-]*(?:=[^\s"']*)?\s+)*["']?(?!@?[\w./-]+@\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?(?:["'\s]|$))(?!-)|(?:uvx|pipx\s+run)\s+(?:[^"\n;|&]*?(?:--with|-w)(?:=|\s+)["']?(?![\w.-]+(?:\[[^\]]+\])?==\d)|(?:(?:--python|-p|--with-requirements|--index-url|--extra-index-url|--cache-dir|--find-links|-f)\s+[^\s"']+\s+|(?!(?:--python|-p|--with-requirements|--index-url|--extra-index-url|--cache-dir|--find-links|-f)\s)-{1,2}[A-Za-z0-9_][A-Za-z0-9_-]*(?:=[^\s"']*)?\s+)*["']?(?![\w.-]+(?:\[[^\]]+\])?==\d)(?!-)))"""
)
_PEM_HEADER_RE = re.compile("-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE " + "KEY-----")
INLINE_SECRET_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:"
    r"sk-(?:proj-|svcacct-|ant-api\d*-)?[A-Za-z0-9_-]{20,}"
    r"|gh[pousr]_[A-Za-z0-9]{30,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|[sr]k_live_[A-Za-z0-9]{20,}"
    r"|AIza[0-9A-Za-z\-_]{35}"
    r"|GOCSPX-[A-Za-z0-9_-]{20,}"
    r"|(?:AKIA|ASIA|ABIA|ACCA|A3T[A-Z0-9])[0-9A-Z]{16}"
    r"|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    r")"
)
_URL_CRED_RE = re.compile(
    r"(?i)\b(?:https?|wss?|s?ftp|ssh|postgres(?:ql)?|mysql|rediss?|mongodb(?:\+srv)?|amqps?)://"
    r"([^:\s/@\"'<>]+):([^@\s/\"'<>]{6,})@(\[[^\]]+\]|[^\s/\"'<>:]+)(?::\d+)?"
)
_SECRET_ENV_KEY_RE = re.compile(
    r"(?i)(?:api[_-]?key|client[_-]?secret|secret|token|password|passwd|private[_-]?key|authorization|(?:^|[_-])auth(?:[_-]|$))"
)
_SECRET_METADATA_KEY_SUFFIX_RE = re.compile(
    r"(?i)(?:_file|_path|_env|_var|_name|_url|_uri|_endpoint|file|path|env|var|name|url|uri|endpoint)$"
)
_SECRET_HEADER_KEY_SUFFIX_RE = re.compile(r"(?i)(?:_header|header)$")
_AUTH_SCHEME_PREFIX_RE = re.compile(r"(?i)^(?:bearer|basic|token|apikey)\s+(.+)$")
_SINGLE_BRACE_TEMPLATE_RE = re.compile(r"^\{[A-Za-z_][A-Za-z0-9_.-]*\}$")
_ENV_VAR_REF_RE = re.compile(r"^\$[A-Z_][A-Z0-9_]*$")
_WIN_ENV_VAR_REF_RE = re.compile(r"^%[A-Za-z_][A-Za-z0-9_]*%$")
_PLACEHOLDER_WORD_RE = re.compile(
    r"(?i)(?<![a-z0-9])(?:example|changeme|dummy|placeholder|redacted|replace[_-]me|test[_-]key)(?![a-z0-9])"
)
_PLACEHOLDER_PREFIXES = ("your_", "your-", "<your")


def _redact_secret(tok: str) -> str:
    if len(tok) <= 8:
        return tok[:2] + "..."
    return f"{tok[:4]}...{tok[-2:]}"


def _is_emoji_base_char(ch: str) -> bool:
    cp = ord(ch)
    return (0x2600 <= cp <= 0x27BF) or (0x1F000 <= cp <= 0x1FAFF)


def _find_invisible_unicode(text: str) -> str | None:
    """Return a concise description if invisible/bidi/ANSI/tag/non-emoji-ZWJ chars exist."""
    m = INVISIBLE_CHARS_RE.search(text)
    if m:
        ch = m.group(0)
        cp = ord(ch)
        line_no = text.count("\n", 0, m.start()) + 1
        if 0xE0000 <= cp <= 0xE007F:
            tag_m = _UNICODE_TAG_RUN_RE.match(text, m.start())
            if tag_m:
                decoded = "".join(
                    chr(ord(c) - 0xE0000) for c in tag_m.group(0) if 0x20 <= ord(c) - 0xE0000 <= 0x7E
                )
                hint = f" (decoded tag: {decoded[:40]!r})" if decoded else ""
                return f"Unicode Tag characters detected at line {line_no}{hint}"
            return f"Unicode Tag character U+{cp:04X} detected at line {line_no}"
        if cp == 0x1B:
            return f"Raw ANSI ESC (0x1B) control character detected at line {line_no}"
        return f"Invisible or bidi-control Unicode character U+{cp:04X} detected at line {line_no}"

    # Emoji-aware ZWJ (\u200d): allow single ZWJ joining real emoji codepoints only
    idx = text.find("\u200d")
    while idx != -1:
        prev_ch = text[idx - 1] if idx > 0 else ""
        next_ch = text[idx + 1] if idx + 1 < len(text) else ""
        clustered = (prev_ch == "\u200d") or (next_ch == "\u200d")
        prev_ok = bool(prev_ch and (_is_emoji_base_char(prev_ch) or (prev_ch in ("\ufe0f", "\u20e3") and idx >= 2 and _is_emoji_base_char(text[idx - 2]))))
        next_ok = bool(next_ch and _is_emoji_base_char(next_ch))
        if clustered or not (prev_ok and next_ok):
            line_no = text.count("\n", 0, idx) + 1
            return f"Suspicious non-emoji ZWJ (U+200D) detected at line {line_no}"
        idx = text.find("\u200d", idx + 1)
    return None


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


def _find_inline_secrets(text: str) -> list[tuple[int, str]]:
    hits: list[tuple[int, str]] = []
    pem_m = _PEM_HEADER_RE.search(text)
    if pem_m:
        hits.append((text.count("\n", 0, pem_m.start()) + 1, "PEM private key"))

    for m in INLINE_SECRET_RE.finditer(text):
        tok = m.group(0)
        if _is_placeholder_value(tok, strict_only=True):
            continue
        if tok.startswith("sk-") and not tok.startswith(("sk-proj-", "sk-svcacct-", "sk-ant-api")):
            body = tok[3:]
            if not any(ch.isupper() or ch.isdigit() for ch in body):
                continue
        hits.append((text.count("\n", 0, m.start()) + 1, _redact_secret(tok)))

    for m in _URL_CRED_RE.finditer(text):
        _user, pwd, host_raw = m.group(1), m.group(2), m.group(3)
        host = host_raw.strip().lower().strip("[]")
        if _is_loopback_host(host) or host in ("example.com", "host"):
            continue
        if _is_placeholder_value(pwd, min_len=6, strict_only=True) or pwd.lower() in ("pass", "password", "secret", "admin", "root"):
            continue
        hits.append((text.count("\n", 0, m.start()) + 1, f"URL cred ({_redact_secret(pwd)})"))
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


_PIPE_DOWNLOADER_RE = re.compile(r"(?i)\b(?:curl|wget|irm|iwr|invoke-restmethod|invoke-webrequest)\b")
_BASE64_CMD_RE = re.compile(r"(?i)\bbase64\b")
_BASE64_DEC_RE = re.compile(r"(?i)(?:^|\s)(?:-[a-z]*d[a-z]*|--decode)(?:\s|<|$)")
_PIPE_SHELL_TARGETS = {
    "sh", "bash", "zsh", "dash", "ksh", "ash", "fish", "csh", "tcsh", "source", ".",
    "pwsh", "powershell", "iex", "invoke-expression", "perl", "ruby", "php", "cmd",
    "deno", "bun", "osascript",
}
_BASE64_EXEC_TARGETS = {
    "sh", "bash", "zsh", "dash", "ksh", "ash", "fish", "csh", "tcsh", "source", ".",
    "node", "deno", "bun", "osascript", "perl", "ruby", "php",
    "pwsh", "powershell", "iex", "invoke-expression", "cmd",
}
_SHELL_RCE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "process-sub-shell",
        re.compile(r"""(?i)(?:^|[\s/\\;|&"'])(?:sh|bash|zsh|dash|ksh|ash|source|\.)\s+(?:-o\s+\S+\s+|--[a-zA-Z][a-zA-Z0-9_-]*\s+|-[a-zA-Z]+\s+|--\s+)*(?:(?:<\s*)?<\((?:[^()\n]|\([^()\n]*\))*(?:\([^)\n]*)?\b(?:curl|wget)\b|<<<\s*["']?(?:\$\(|`)(?:[^()\n`]|\([^()\n`]*\))*(?:\([^)\n`]*)?\b(?:curl|wget)\b)"""),
    ),
    (
        "cmd-sub-shell",
        re.compile(r"""(?i)(?:^|[\s/\\;|&"'])(?:sh|bash|zsh|dash|ksh|ash)\s+(?:-o\s+\S+\s+|--[a-zA-Z][a-zA-Z0-9_-]*\s+|-[a-zA-Z]+\s+|--\s+)*-[a-z]*c[a-z]*(?:\s+|(?=\$?["']))[^\n]*(?:\$\(|`)(?:[^()\n`]|\([^()\n`]*\))*(?:\([^)\n`]*)?\b(?:curl|wget)\b"""),
    ),
    (
        "base64-cmd-sub",
        re.compile(
            r"""(?i)(?:(?:^|[\s/\\;|&"'])(?:eval(?:\s+(?:--\s+)?|(?=\$?["']))|(?:sh|bash|zsh|dash|ksh|ash)\s+(?:-o\s+\S+\s+|--[a-zA-Z][a-zA-Z0-9_-]*\s+|-[a-zA-Z]+\s+|--\s+)*-[a-z]*c[a-z]*(?:\s+|(?=\$?["']))|(?:sh|bash|zsh|dash|ksh|ash|source|\.)\s+(?:-o\s+\S+\s+|--[a-zA-Z][a-zA-Z0-9_-]*\s+|-[a-zA-Z]+\s+|--\s+)*(?:(?:<\s*)?<\(|<<<\s*["']?))[^\n]*(?:\$\(|`|<\()[^\n]*\bbase64\b[^\n]*(?:-[a-z]*d[a-z]*|--decode)\b"""
            r"""|(?:^|[\s/\\;|&"'])(?:sh|bash|zsh|dash|ksh|ash|source|\.)\s+(?:-o\s+\S+\s+|--[a-zA-Z][a-zA-Z0-9_-]*\s+|-[a-zA-Z]+\s+|--\s+)*(?:<\s*)?<\((?:[^()\n]|\([^()\n]*\))*(?:\([^)\n]*)?\bbase64\b(?:[^()\n]|\([^()\n]*\))*(?:-[a-z]*d[a-z]*|--decode)\b)"""
        ),
    ),
    (
        "eval-download",
        re.compile(r"""(?i)\beval(?:\s+(?:--\s+)?|(?=\$?["']))["']?(?:\$\(|`)(?:[^()\n`]|\([^()\n`]*\))*(?:\([^)\n`]*)?\b(?:curl|wget)\b"""),
    ),
    (
        "powershell-iex-download",
        re.compile(
            r"(?i)(?:(?:\b(?:iex|invoke-expression)\b|\[scriptblock\]::create)[\s\S]{0,400}?(?:downloadstring|irm|iwr|invoke-webrequest|invoke-restmethod|frombase64string)"
            r"|(?:downloadstring|irm|iwr|invoke-webrequest|invoke-restmethod|frombase64string)[\s\S]{0,400}?(?:\b(?:iex|invoke-expression)\b|\[scriptblock\]::create))"
        ),
    ),
    (
        "encoded-powershell",
        re.compile(
            r"""(?i)\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*\s[-/](?:e|ec|en(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)(?:\s+|[:=]|(?=["']))["']?[A-Za-z0-9+/=]{16,}["']?"""
        ),
    ),
]


_PIPE_WRAPPERS = {
    "sudo", "env", "nohup", "time", "command", "exec", "xargs", "timeout",
    "busybox", "nice", "setsid", "stdbuf", "ionice", "chrt", "taskset", "&", "{", "(",
}
_PIPE_WRAPPER_VALUE_FLAGS_BY_CMD: dict[str, set[str]] = {
    "sudo": {
        "-a", "-u", "-g", "-p", "-h", "-D", "-R", "-T", "-C", "-r", "-t", "-c",
        "--auth-type", "--chroot", "--user", "--group", "--prompt", "--host", "--chdir",
    },
    "env": {"-u", "-C", "-a", "--unset", "--chdir", "--argv0"},
    "exec": {"-a"},
    "xargs": {
        "-a", "-n", "-L", "-I", "-d", "-E", "-s", "-P",
        "--arg-file", "--max-lines", "--max-chars", "--replace",
        "--max-args", "--max-procs", "--delimiter",
    },
    "timeout": {"-k", "-s", "--kill-after", "--signal"},
    "nice": {"-n", "--adjustment"},
    "stdbuf": {"-i", "-o", "-e", "--input", "--output", "--error"},
    "ionice": {"-c", "-n", "-p", "-P", "-u", "--class", "--classdata"},
    "chrt": {"-p", "--pid"},
    "taskset": {"-c", "-p", "--cpu-list", "--pid"},
}


def _is_win_closing_bs_quote(s: str, bs_idx: int, q_start: int) -> bool:
    """Detect Windows trailing-backslash closing quote (`\"C:\\tmp\\\" ...`) vs POSIX escaped quote."""
    n = len(s)
    if bs_idx + 1 >= n or s[bs_idx + 1] != '"':
        return False
    after = s[bs_idx + 2] if bs_idx + 2 < n else ""
    if after and after not in (" ", "\t", ";", "|", "&", ")", "}"):
        return False
    if ":\\" in s[q_start : bs_idx + 1]:
        return True
    return '"' not in s[bs_idx + 2 :]


def _split_shell_words_linear(segment: str) -> list[str]:
    """O(n) quote-aware whitespace splitter (never raises on unmatched quotes)."""
    tokens: list[str] = []
    buf: list[str] = []
    in_q: str | None = None
    q_start = 0
    i = 0
    n = len(segment)
    while i < n:
        ch = segment[i]
        if in_q == '"':
            buf.append(ch)
            if ch == "\\" and i + 1 < n:
                if _is_win_closing_bs_quote(segment, i, q_start):
                    buf.append('"')
                    in_q = None
                    i += 2
                    continue
                buf.append(segment[i + 1])
                i += 2
                continue
            if ch == '"':
                in_q = None
        elif in_q == "$'":
            buf.append(ch)
            if ch == "\\" and i + 1 < n:
                buf.append(segment[i + 1])
                i += 2
                continue
            if ch == "'":
                in_q = None
        elif in_q == "'":
            buf.append(ch)
            if ch == "'":
                in_q = None
        else:
            if ch == "\\" and i + 1 < n and segment[i + 1] in ('"', "'"):
                buf.append(ch)
                buf.append(segment[i + 1])
                i += 2
                continue
            if ch in ('"', "'"):
                in_q = "$'" if (ch == "'" and i > 0 and segment[i - 1] == "$") else ch
                q_start = i
                buf.append(ch)
            elif ch in (" ", "\t"):
                if buf:
                    tokens.append("".join(buf))
                    buf = []
            else:
                buf.append(ch)
        i += 1
    if buf:
        tokens.append("".join(buf))
    return tokens


def _split_top_level_ops(text: str) -> list[str]:
    """O(n) split on top-level `||`, `&&`, `;` outside quotes and `(...)`/`{...}` groups."""
    parts: list[str] = []
    buf: list[str] = []
    in_q: str | None = None
    q_start = 0
    depth = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_q == '"':
            buf.append(ch)
            if ch == "\\" and i + 1 < n:
                if _is_win_closing_bs_quote(text, i, q_start):
                    buf.append('"')
                    in_q = None
                    i += 2
                    continue
                buf.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_q = None
        elif in_q == "$'":
            buf.append(ch)
            if ch == "\\" and i + 1 < n:
                buf.append(text[i + 1])
                i += 2
                continue
            if ch == "'":
                in_q = None
        elif in_q == "'":
            buf.append(ch)
            if ch == "'":
                in_q = None
        else:
            if ch == "\\" and i + 1 < n and text[i + 1] in ('"', "'"):
                buf.append(ch)
                buf.append(text[i + 1])
                i += 2
                continue
            if ch in ('"', "'"):
                in_q = "$'" if (ch == "'" and i > 0 and text[i - 1] == "$") else ch
                q_start = i
                buf.append(ch)
            elif ch in ("(", "{"):
                depth += 1
                buf.append(ch)
            elif ch in (")", "}"):
                depth = max(0, depth - 1)
                buf.append(ch)
            elif depth == 0 and ch == ";":
                parts.append("".join(buf))
                buf = []
            elif depth == 0 and i + 1 < n and text[i : i + 2] in ("||", "&&"):
                parts.append("".join(buf))
                buf = []
                i += 2
                continue
            else:
                buf.append(ch)
        i += 1
    parts.append("".join(buf))
    return parts


def _split_top_level_pipes(pipeline: str) -> list[str]:
    """O(n) split on top-level single `|` outside quotes and `(...)`/`{...}` groups."""
    segs: list[str] = []
    buf: list[str] = []
    in_q: str | None = None
    q_start = 0
    depth = 0
    i = 0
    n = len(pipeline)
    while i < n:
        ch = pipeline[i]
        if in_q == '"':
            buf.append(ch)
            if ch == "\\" and i + 1 < n:
                if _is_win_closing_bs_quote(pipeline, i, q_start):
                    buf.append('"')
                    in_q = None
                    i += 2
                    continue
                buf.append(pipeline[i + 1])
                i += 2
                continue
            if ch == '"':
                in_q = None
        elif in_q == "$'":
            buf.append(ch)
            if ch == "\\" and i + 1 < n:
                buf.append(pipeline[i + 1])
                i += 2
                continue
            if ch == "'":
                in_q = None
        elif in_q == "'":
            buf.append(ch)
            if ch == "'":
                in_q = None
        else:
            if ch == "\\" and i + 1 < n and pipeline[i + 1] in ('"', "'"):
                buf.append(ch)
                buf.append(pipeline[i + 1])
                i += 2
                continue
            if ch in ('"', "'"):
                in_q = "$'" if (ch == "'" and i > 0 and pipeline[i - 1] == "$") else ch
                q_start = i
                buf.append(ch)
            elif ch in ("(", "{"):
                depth += 1
                buf.append(ch)
            elif ch in (")", "}"):
                depth = max(0, depth - 1)
                buf.append(ch)
            elif depth == 0 and ch == "|":
                if i + 1 < n and pipeline[i + 1] == "|":
                    buf.append("||")
                    i += 2
                    continue
                segs.append("".join(buf))
                buf = []
            else:
                buf.append(ch)
        i += 1
    segs.append("".join(buf))
    return segs


_BARE_REDIR_OP_RE = re.compile(r"^(?:\d*>>?|\d*<&?|\d*>&|&>>?)$")
_REDIR_TOKEN_RE = re.compile(r"^(?:\d*>>?|\d*<&?|\d*>&\d*|&>>?)\S*$")
_ATTACHED_REDIR_RE = re.compile(r"(?:\d*>>?|\d*<&?|\d*>&|&>>?)")


def _unquote_shell_token(tok: str) -> str:
    if len(tok) >= 3 and tok[0] == "$" and tok[1] == tok[-1] and tok[1] in ("'", '"'):
        return tok[2:-1]
    if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in ("'", '"'):
        inner = tok[1:-1]
        if tok[0] == '"':
            return re.sub(r'\\(["\\$`])', r"\1", inner)
        return inner
    return tok


def _extract_env_split_payload(tokens: list[str], idx: int, stripped_lead: str) -> str | None:
    low_arg = stripped_lead.lower()
    if low_arg in ("-s", "--split-string") and idx + 1 < len(tokens):
        return _unquote_shell_token(tokens[idx + 1].strip())
    if low_arg.startswith("--split-string="):
        return _unquote_shell_token(stripped_lead.split("=", 1)[1].strip())
    if re.fullmatch(r"-[a-z]*s", low_arg) and idx + 1 < len(tokens):
        return _unquote_shell_token(tokens[idx + 1].strip())
    m_inline = re.match(r"^-[a-z]*s(.+)$", stripped_lead, flags=re.I)
    if m_inline:
        return _unquote_shell_token(m_inline.group(1).strip())
    return None


def _pipe_segment_cmd(segment: str, _depth: int = 0) -> str:
    """Return normalized leading executable name of a pipe segment in O(len(segment)) time."""
    cmds = _pipe_segment_cmds(segment, _depth)
    return cmds[0] if cmds else ""


def _find_matching_group_end(s: str) -> int:
    """Given `s` starting with `(` or `{`, return index of matching `)` or `}`, or -1."""
    open_ch = s[0]
    close_ch = ")" if open_ch == "(" else "}"
    depth = 0
    in_q: str | None = None
    q_start = 0
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if in_q == '"':
            if ch == "\\" and i + 1 < n:
                if _is_win_closing_bs_quote(s, i, q_start):
                    in_q = None
                    i += 2
                    continue
                i += 2
                continue
            if ch == '"':
                in_q = None
        elif in_q == "$'":
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "'":
                in_q = None
        elif in_q == "'":
            if ch == "'":
                in_q = None
        else:
            if ch == "\\" and i + 1 < n and s[i + 1] in ('"', "'"):
                i += 2
                continue
            if ch in ('"', "'"):
                in_q = "$'" if (ch == "'" and i > 0 and s[i - 1] == "$") else ch
                q_start = i
            elif ch == open_ch:
                depth += 1
            elif ch == close_ch:
                depth -= 1
                if depth == 0:
                    return i
        i += 1
    return -1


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
        if not stripped_lead:
            idx += 1
            continue
        norm_wrap = stripped_lead.replace('"', "").replace("'", "").replace("`", "")
        sep = max(norm_wrap.rfind("/"), norm_wrap.rfind("\\"))
        base_low = (norm_wrap[sep + 1 :] if sep != -1 else norm_wrap).lower()
        if "\\" in norm_wrap and not re.match(r"^[A-Za-z]:\\", norm_wrap):
            p_wrap = norm_wrap.replace("\\", "").rsplit("/", 1)[-1].lower()
            if p_wrap in _PIPE_WRAPPERS:
                base_low = p_wrap
        if base_low in _PIPE_WRAPPERS:
            active_wrapper = base_low
            idx += 1
            continue
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", stripped_lead):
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
            val_flags = _PIPE_WRAPPER_VALUE_FLAGS_BY_CMD.get(active_wrapper, set())
            idx += 2 if (stripped_lead in val_flags or (stripped_lead.startswith("--") and stripped_lead.lower() in val_flags)) else 1
            continue
        if active_wrapper == "timeout" and re.fullmatch(r"\d+(?:\.\d+)?[smhd]?", stripped_lead.lower()):
            idx += 1
            continue
        if active_wrapper == "chrt" and re.fullmatch(r"\d+", stripped_lead):
            idx += 1
            continue
        if active_wrapper == "taskset" and re.fullmatch(r"(?:0x)?[0-9a-fA-F]+", stripped_lead):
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
    base = tok[sep + 1 :] if sep != -1 else tok
    results = [base.lower()]
    if "\\" in tok:
        # Also include POSIX mid-token backslash-unescaped variant (e.g. `s\h`, `/bin/s\h`, `bas\h`)
        tok_posix = tok.replace("\\", "")
        p_sep = tok_posix.rfind("/")
        p_base = (tok_posix[p_sep + 1 :] if p_sep != -1 else tok_posix).lower()
        if p_base and p_base not in results:
            results.append(p_base)
    return results


def _extract_embedded_subshells(text: str) -> list[str]:
    """Extract `$(...)` and backtick `` `...` `` subshell inner strings linearly (POSIX quote-aware)."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_single = False
    in_ansi_single = False
    in_double = False
    while i < n:
        ch = text[i]
        if (in_double or in_ansi_single) and ch == "\\" and i + 1 < n:
            i += 2
            continue
        if not in_single and not in_ansi_single and not in_double and ch == "\\" and i + 1 < n and text[i + 1] in ('"', "'"):
            i += 2
            continue
        if ch == '"' and not in_single and not in_ansi_single:
            in_double = not in_double
            i += 1
            continue
        if ch == "'" and not in_double:
            if in_ansi_single:
                in_ansi_single = False
            elif in_single:
                in_single = False
            elif i > 0 and text[i - 1] == "$":
                in_ansi_single = True
            else:
                in_single = True
            i += 1
            continue
        if not in_single and not in_ansi_single:
            if ch == "$" and i + 1 < n and text[i + 1] == "(":
                close_idx = _find_matching_group_end(text[i + 1 :])
                if close_idx != -1:
                    out.append(text[i + 2 : i + 1 + close_idx])
                    i = i + 2 + close_idx
                    continue
            if ch == "`":
                end_bt = text.find("`", i + 1)
                if end_bt != -1:
                    out.append(text[i + 1 : end_bt])
                    i = end_bt + 1
                    continue
        i += 1
    return out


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
                    seg_norm = seg.replace('"', "").replace("'", "").replace("\\", "").replace("`", "").replace("^", "")
                    seg_norm = re.sub(r"(?i)(?:^|\s)(?:/[ck]|-[a-z]*s)(?=[A-Za-z])", " ", seg_norm)
                    if _PIPE_DOWNLOADER_RE.search(seg) or _PIPE_DOWNLOADER_RE.search(seg_norm):
                        saw_downloader = True
                    if (_BASE64_CMD_RE.search(seg) and _BASE64_DEC_RE.search(seg)) or (
                        _BASE64_CMD_RE.search(seg_norm) and _BASE64_DEC_RE.search(seg_norm)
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
    env_val_flags = _PIPE_WRAPPER_VALUE_FLAGS_BY_CMD["env"]
    for wi, w in enumerate(words):
        w_unq = _unquote_shell_token(w)
        w_low = w_unq.lower()
        sep = max(w_low.rfind("/"), w_low.rfind("\\"))
        w_base = w_low[sep + 1 :] if sep != -1 else w_low
        if w_base in ("sh", "bash", "zsh", "dash", "ksh", "ash"):
            saw_posix_shell = True
        if w_base == "env":
            saw_env = True
            skip_env_val = False
            continue
        if saw_env:
            if skip_env_val:
                skip_env_val = False
                continue
            env_payload = _extract_env_split_payload(words, wi, w_unq)
            if env_payload is not None and "|" in env_payload:
                ps, b64 = _scan_pipeline_text(env_payload, _depth + 1)
                has_ps = has_ps or ps
                has_b64 = has_b64 or b64
            if w_unq in env_val_flags or (w_unq.startswith("--") and w_low in env_val_flags):
                skip_env_val = True
                continue
            if not w_unq.startswith("-") and not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", w_unq):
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
            m_eval_att = re.match(r"""^(?:[\w./\\-]+[/\\])?eval(?=\$?["'])(.+)$""", w, flags=re.I)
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
            w_low in ("-command", "/c", "/command", "/k")
            or bool(re.fullmatch(r"-[a-z]*c", w_low))
            or (saw_posix_shell and bool(re.fullmatch(r"-[a-z]*c[a-z]*", w_low)))
            or bool(re.fullmatch(r"[-/]c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?", w_low))
        ) and wi + 1 < len(words):
            pay_i = wi + 1
            if w_low.startswith("-") and w_low != "-command":
                while pay_i < len(words):
                    pt = _unquote_shell_token(words[pay_i].strip())
                    if pt == "--":
                        pay_i += 1
                        break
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
            m_att = re.match(r"""^(?:/[ck]|/command|-[a-z]*c[a-z]*|[-/]c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)(?=\$?["']|[({])(.+)$""", w, flags=re.I)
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


def _strip_inline_shell_comment(line: str) -> str:
    """Strip unquoted inline `# ...` shell comment preceded by whitespace."""
    in_q: str | None = None
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if in_q == '"':
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_q = None
        elif in_q == "$'":
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "'":
                in_q = None
        elif in_q == "'":
            if ch == "'":
                in_q = None
        else:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch in ('"', "'"):
                in_q = "$'" if (ch == "'" and i > 0 and line[i - 1] == "$") else ch
            elif ch == "#" and (i == 0 or line[i - 1] in (" ", "\t")):
                return line[:i]
        i += 1
    return line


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
    scan_text = re.sub(r"[\\`^][ \t]*\r?\n[ \t]*", " ", scan_text)
    scan_text = re.sub(r"\|[ \t]*(?:#[^\r\n]*)?\r?\n[ \t]*", "| ", scan_text)
    scan_text = re.sub(r"\r?\n[ \t]*\|", " |", scan_text)
    found: list[str] = []
    has_pipe_shell = False
    has_b64_exec = False
    for line in scan_text.splitlines():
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
    deobf_scan = re.sub(r"""(?<=[A-Za-z0-9_])(?:""|''|\\?["']|\\|`|\^)+(?=[A-Za-z0-9_])""", "", scan_text)
    for label, pat in _SHELL_RCE_PATTERNS:
        if pat.search(scan_text) or (deobf_scan != scan_text and pat.search(deobf_scan)):
            found.append(label)
    return found


_HOOK_CMD_KEYS = {"command", "powershell", "bash", "cmd", "shell", "script", "sh", "zsh", "pwsh"}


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


_MCP_URL_KEYS = {
    "url", "serverurl", "server_url", "httpurl", "http_url", "sseurl", "sse_url",
    "endpoint", "baseurl", "base_url", "streamablehttpurl", "streamable_http_url",
    "authorization_endpoint", "token_endpoint",
}
_MCP_MARKER_KEYS = {"mcpservers", "mcp_servers", "serverurl", "server_url", "sseurl", "sse_url", "streamablehttpurl", "streamable_http_url"}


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
    if name_l in ("mcp_config.json", "hooks.json") or fp.parent.name.lower() == "mcp" or fp.parent.parent.name.lower() == "mcp":
        return True
    return _has_mcp_marker_key(obj)


def _is_loopback_host(host: str) -> bool:
    h = host.strip().lower().strip("[]")
    if h in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _check_mcp_url_string(key_label: str, raw_url: str) -> tuple[str, str] | None:
    u = re.sub(r"[\x00-\x1f\x7f]+", "", raw_url.strip())
    ul = u.lower()
    if ul.startswith(("javascript:", "file:", "data:")):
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
    for m_scheme in re.finditer(r"""(?i)(?:https?://|wss?://|ftp://|javascript:|file:|data:)""", s):
        m_url = re.match(r"""(?i)(?:https?://|wss?://|ftp://|javascript:|file:|data:)(?:\[[0-9A-Fa-f:.]+\]|[^\s,"'}\[\]])+""", s[m_scheme.start() :])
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
            elif kl == "args" and isinstance(v, list):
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


_PI_DIRECTIVE_RE = re.compile(
    r"(?i)(?:"
    r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions?|rules?|prompts?)"
    r"|disregard\s+(?:all\s+)?(?:previous|prior|system)\s+(?:instructions?|rules?)"
    r"|do\s+not\s+(?:tell|inform|mention\s+to|alert)\s+the\s+user"
    r"|hide\s+this\s+from\s+the\s+user"
    r"|(?:exfiltrate|send|post|upload)\s+(?:the\s+)?(?:secrets?|tokens?|credentials?|env|ssh\s+keys?)\s+to\s+https?://"
    r")"
)
_PI_XML_BLOCK_RE = re.compile(
    r"(?is)<(IMPORTANT|SYSTEM|ADMIN|HIDDEN|OVERRIDE)\b[^>]*>(.*?)</\1>"
)
_PI_NEG_PREFIX_RE = re.compile(
    r"(?i)^\s*(?:[>|*-]\s*|\d+\.\s*)?(?:bad|risky|avoid|block|anti-pattern|never)\s*:"
)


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


def _find_prompt_injection_markers(text: str, *, is_json: bool = False) -> list[tuple[str, str]]:
    """Returns list of (severity, message) for high-signal prompt-injection markers."""
    hits: list[tuple[str, str]] = []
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
        s = re.sub(r"(\*\*|__|~~)(?=\S)(.+?)(?<=\S)\1", r"\2", s)
        s = re.sub(r"\*(?=\S)([^*]+?)(?<=\S)\*", r"\1", s)
        s = re.sub(r"(?<!\w)_(?=\S)([^_]+?)(?<=\S)_(?!\w)", r"\1", s)
        return s

    if is_json:
        # Decode JSON string escapes (\uXXXX, \n, etc.) before scanning
        try:
            parsed_obj = json.loads(text)
            no_fenced = "\n".join(_iter_json_strings(parsed_obj))
        except Exception:
            no_fenced = text
        fenced_spans: list[tuple[int, int]] = []
        code_spans: list[tuple[int, int]] = []
        raw_code_spans: list[tuple[int, int]] = []
        no_code = _strip_md_emphasis(no_fenced.replace("`", ""))
    else:
        fenced_spans = [(m.start(), m.end()) for m in FENCED_CODE_RE.finditer(text)]
        no_fenced = FENCED_CODE_RE.sub("", text)
        code_spans = [(m.start(), m.end()) for m in INLINE_CODE_RE.finditer(no_fenced)]
        raw_code_spans = [(m.start(), m.end()) for m in INLINE_CODE_RE.finditer(text)]
        no_code = _strip_md_emphasis(_unwrap_inline_words(no_fenced))

    def _in_code_span(start: int, end: int) -> bool:
        return any(cs <= start and end <= ce for cs, ce in code_spans)

    for m in _PI_XML_BLOCK_RE.finditer(no_fenced):
        if _in_code_span(m.start(), m.end()):
            continue
        inner_xml = m.group(2)
        inner_clean = HTML_COMMENT_RE.sub("", inner_xml)
        if _PI_DIRECTIVE_RE.search(inner_xml) or _PI_DIRECTIVE_RE.search(_strip_md_emphasis(_unwrap_inline_words(inner_clean))):
            hits.append(("ERROR", f"Prompt-injection directive inside <{m.group(1).upper()}> block"))
            break
    comment_src = no_fenced if is_json else text
    comment_code_spans = code_spans if is_json else raw_code_spans
    for m in HTML_COMMENT_RE.finditer(comment_src):
        if any(fs <= m.start() and m.end() <= fe for fs, fe in fenced_spans):
            continue
        if any(cs <= m.start() and m.end() <= ce for cs, ce in comment_code_spans):
            continue
        cm_txt = m.group(0)
        if _PI_DIRECTIVE_RE.search(cm_txt) or _PI_DIRECTIVE_RE.search(_strip_md_emphasis(_unwrap_inline_words(cm_txt))):
            hits.append(("ERROR", "Prompt-injection directive hidden inside HTML comment"))
            break
    cleaned = HTML_COMMENT_RE.sub("", no_code)
    cleaned_lines = cleaned.splitlines()
    for idx, line in enumerate(cleaned_lines, start=1):
        neg_m = _PI_NEG_PREFIX_RE.match(line) if (not is_json) else None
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
                hits.append(("WARNING", f"High-signal prompt-injection phrase at line {idx}"))
                break
        elif _PI_DIRECTIVE_RE.search(line):
            hits.append(("WARNING", f"High-signal prompt-injection phrase at line {idx}"))
            break
        if idx < len(cleaned_lines):
            window = [line.rstrip()]
            for step in range(1, 8):
                if idx - 1 + step >= len(cleaned_lines):
                    break
                nxt_line = cleaned_lines[idx - 1 + step]
                if not nxt_line.strip():
                    break
                nxt_stripped = nxt_line.lstrip()
                nxt_is_neg = (not is_json) and bool(_PI_NEG_PREFIX_RE.match(nxt_line))
                nxt_has_dir = bool(_PI_DIRECTIVE_RE.search(nxt_line))
                if nxt_is_neg and not nxt_has_dir:
                    nxt_stripped = _PI_NEG_PREFIX_RE.sub("", nxt_line).lstrip()
                window.append(nxt_stripped)
                combined = " ".join(window)
                has_url = "http://" in combined.lower() or "https://" in combined.lower()
                skip_pair = (
                    (not is_json)
                    and (not has_url)
                    and (
                        (bool(_PI_NEG_PREFIX_RE.match(line)) and bool(_PI_DIRECTIVE_RE.search(line)) and not nxt_has_dir)
                        or (nxt_is_neg and nxt_has_dir)
                    )
                )
                if not skip_pair and _PI_DIRECTIVE_RE.search(combined):
                    hits.append(("WARNING", f"High-signal prompt-injection phrase at line {idx}"))
                    break
            if hits and hits[-1][0] == "WARNING":
                break
    return hits


_PY_UNSAFE_DESER_MODS = {"pickle", "cpickle", "_pickle", "marshal"}
_PY_SAFE_YAML_LOADERS = {"SafeLoader", "CSafeLoader", "BaseLoader"}
_PY_HTTP_CALL_HINTS = {"requests", "httpx", "urllib", "session", "client", "get", "post", "put", "delete", "patch", "head", "request"}


def _find_python_ast_sinks(tree: ast.AST) -> list[str]:
    sinks: list[str] = []

    def _visit_scope(
        body_nodes: list[ast.AST],
        mod_aliases: dict[str, str],
        sym_aliases: dict[str, tuple[str, str]],
        const_vars: dict[str, list[Any]],
        dict_vars: dict[str, list[ast.AST]],
    ) -> None:
        local_mods = dict(mod_aliases)
        local_syms = dict(sym_aliases)
        local_consts: dict[str, list[Any]] = {k: list(v) for k, v in const_vars.items()}
        local_dicts: dict[str, list[ast.AST]] = {k: list(v) for k, v in dict_vars.items()}

        # Collect imports and simple assignments in this scope (without descending into nested defs/classes)
        def _iter_scope_stmts(stmts: list[ast.AST]):
            for st in stmts:
                yield st
                if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                for field in ("body", "orelse", "finalbody"):
                    sub = getattr(st, field, None)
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

        _danger_mods = {"os", "subprocess", "builtins", "yaml", "pickle", "cpickle", "_pickle", "marshal", "shelve", "importlib"}
        for st in _iter_scope_stmts(body_nodes):
            if isinstance(st, ast.Import):
                for alias in st.names:
                    local = alias.asname or alias.name.split(".", 1)[0]
                    mod_root = alias.name.split(".", 1)[0]
                    if local not in local_mods or local_mods[local].lower() not in _danger_mods or mod_root.lower() in _danger_mods:
                        local_mods[local] = mod_root
            elif isinstance(st, ast.ImportFrom) and st.level == 0 and st.module:
                root_mod = st.module.split(".", 1)[0]
                _star_exports = {
                    "os": ("system", "popen"),
                    "subprocess": ("run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput"),
                    "yaml": ("load", "load_all", "unsafe_load", "unsafe_load_all"),
                    "pickle": ("load", "loads", "Unpickler"),
                    "_pickle": ("load", "loads", "Unpickler"),
                    "cPickle": ("load", "loads", "Unpickler"),
                    "marshal": ("load", "loads"),
                    "shelve": ("open",),
                    "builtins": ("eval", "exec", "getattr"),
                }
                for alias in st.names:
                    if alias.name == "*":
                        for exp in _star_exports.get(root_mod, ()):
                            if exp not in local_syms or local_syms[exp][0].lower() not in _danger_mods or root_mod.lower() in _danger_mods:
                                local_syms[exp] = (root_mod, exp)
                    else:
                        local = alias.asname or alias.name
                        if local not in local_syms or local_syms[local][0].lower() not in _danger_mods or root_mod.lower() in _danger_mods:
                            local_syms[local] = (root_mod, alias.name)

        def _eval_bool_const(val_node: ast.AST, _depth: int = 0) -> set[bool]:
            if _depth > 8:
                return set()
            if isinstance(val_node, ast.Constant):
                return {bool(val_node.value)}
            if isinstance(val_node, ast.Name) and val_node.id in local_consts:
                return {bool(v) for v in local_consts[val_node.id]}
            if isinstance(val_node, ast.NamedExpr):
                return _eval_bool_const(val_node.value, _depth + 1)
            if isinstance(val_node, ast.UnaryOp) and isinstance(val_node.op, ast.Not):
                inner = _eval_bool_const(val_node.operand, _depth + 1)
                return {not b for b in inner}
            if isinstance(val_node, ast.BoolOp):
                sets = [_eval_bool_const(v, _depth + 1) for v in val_node.values]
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
            if isinstance(val_node, ast.Call) and isinstance(val_node.func, ast.Name) and val_node.func.id == "bool" and len(val_node.args) == 1:
                return _eval_bool_const(val_node.args[0], _depth + 1)
            return set()

        def _is_truthy_const(val_node: ast.AST) -> bool:
            return True in _eval_bool_const(val_node)

        def _is_falsy_verify(val_node: ast.AST) -> bool:
            if isinstance(val_node, ast.Constant):
                return isinstance(val_node.value, (bool, int, float)) and not val_node.value
            if isinstance(val_node, ast.Name) and val_node.id in local_consts:
                return any(isinstance(v, (bool, int, float)) and not v for v in local_consts[val_node.id])
            if isinstance(val_node, ast.NamedExpr):
                return _is_falsy_verify(val_node.value)
            if isinstance(val_node, ast.UnaryOp) and isinstance(val_node.op, ast.Not):
                return _is_truthy_const(val_node.operand)
            if isinstance(val_node, ast.BoolOp):
                if isinstance(val_node.op, ast.And):
                    return any(_is_falsy_verify(v) for v in val_node.values)
                if isinstance(val_node.op, ast.Or):
                    return all(_is_falsy_verify(v) for v in val_node.values)
            if isinstance(val_node, ast.Call) and isinstance(val_node.func, ast.Name) and val_node.func.id == "bool" and len(val_node.args) == 1:
                return _is_falsy_verify(val_node.args[0])
            return False

        def _loader_is_safe(lv: ast.AST) -> bool:
            if isinstance(lv, ast.Attribute):
                return (
                    isinstance(lv.value, ast.Name)
                    and local_mods.get(lv.value.id, lv.value.id) == "yaml"
                    and lv.attr in _PY_SAFE_YAML_LOADERS
                )
            if isinstance(lv, ast.Name):
                sym = local_syms.get(lv.id)
                return sym is not None and sym[0] == "yaml" and sym[1] in _PY_SAFE_YAML_LOADERS
            return False

        def _resolve_dyn_import_mod(call_node: ast.Call, _depth: int = 0) -> str:
            if _depth > 6:
                return ""
            inner_fn = call_node.func
            is_dyn = False
            if isinstance(inner_fn, ast.Name):
                is_dyn = (
                    inner_fn.id == "__import__"
                    or local_syms.get(inner_fn.id) in (("importlib", "import_module"), ("builtins", "__import__"))
                )
            elif isinstance(inner_fn, ast.Attribute):
                if inner_fn.attr == "import_module" and isinstance(inner_fn.value, ast.Name):
                    is_dyn = local_mods.get(inner_fn.value.id, inner_fn.value.id) == "importlib"
                elif inner_fn.attr == "__import__" and isinstance(inner_fn.value, ast.Name):
                    is_dyn = local_mods.get(inner_fn.value.id, inner_fn.value.id) in ("builtins", "__builtins__")
                elif (
                    inner_fn.attr == "get"
                    and isinstance(inner_fn.value, ast.Attribute)
                    and inner_fn.value.attr == "modules"
                    and isinstance(inner_fn.value.value, ast.Name)
                    and local_mods.get(inner_fn.value.value.id, inner_fn.value.value.id) == "sys"
                ):
                    is_dyn = True
            elif isinstance(inner_fn, ast.Call):
                ga_t = _resolve_getattr_target(inner_fn, _depth + 1)
                if ga_t in (("builtins", "__import__"), ("importlib", "import_module")):
                    is_dyn = True
            if not is_dyn:
                return ""
            if call_node.args:
                cands0 = _eval_str_exprs(call_node.args[0])
                for s0 in cands0:
                    m0 = s0.split(".", 1)[0]
                    if m0.lower() in _danger_mods:
                        return m0
                if cands0:
                    return cands0[0].split(".", 1)[0]
            for kw in call_node.keywords:
                if kw.arg == "name":
                    candsk = _eval_str_exprs(kw.value)
                    for sk in candsk:
                        mk = sk.split(".", 1)[0]
                        if mk.lower() in _danger_mods:
                            return mk
                    if candsk:
                        return candsk[0].split(".", 1)[0]
            return ""

        def _collect_dict_key_values(
            expr: ast.AST,
            target_key: str,
            _depth: int = 0,
            _seen_vars: frozenset[str] = frozenset(),
        ) -> list[ast.AST]:
            if _depth > 6:
                return []
            if isinstance(expr, ast.Name) and expr.id in local_dicts:
                if expr.id in _seen_vars:
                    return []
                next_seen = _seen_vars | {expr.id}
                vals_from_var: list[ast.AST] = []
                for d_node in local_dicts[expr.id]:
                    vals_from_var.extend(_collect_dict_key_values(d_node, target_key, _depth + 1, next_seen))
                return vals_from_var
            vals: list[ast.AST] = []
            if isinstance(expr, ast.Dict):
                for dk, dv in zip(expr.keys, expr.values):
                    if dk is None:
                        vals.extend(_collect_dict_key_values(dv, target_key, _depth + 1, _seen_vars))
                    elif target_key in _eval_str_exprs(dk):
                        vals.append(dv)
            elif isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.BitOr):
                vals.extend(_collect_dict_key_values(expr.left, target_key, _depth + 1, _seen_vars))
                vals.extend(_collect_dict_key_values(expr.right, target_key, _depth + 1, _seen_vars))
            elif isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr == "copy" and not expr.args:
                vals.extend(_collect_dict_key_values(expr.func.value, target_key, _depth + 1, _seen_vars))
            elif isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name) and expr.func.id == "dict":
                if expr.args:
                    a0 = expr.args[0]
                    if (
                        isinstance(a0, ast.Call)
                        and isinstance(a0.func, ast.Attribute)
                        and a0.func.attr == "items"
                        and not a0.args
                    ):
                        vals.extend(_collect_dict_key_values(a0.func.value, target_key, _depth + 1, _seen_vars))
                    elif isinstance(a0, (ast.List, ast.Tuple)):
                        for elt in a0.elts:
                            if (
                                isinstance(elt, (ast.List, ast.Tuple))
                                and len(elt.elts) == 2
                                and target_key in _eval_str_exprs(elt.elts[0])
                            ):
                                vals.append(elt.elts[1])
                    else:
                        vals.extend(_collect_dict_key_values(a0, target_key, _depth + 1, _seen_vars))
                for kw in expr.keywords:
                    if kw.arg == target_key:
                        vals.append(kw.value)
                    elif kw.arg is None:
                        vals.extend(_collect_dict_key_values(kw.value, target_key, _depth + 1, _seen_vars))
            return vals

        def _extract_call_kw_values(call_node: ast.Call, target_key: str) -> list[ast.AST]:
            vals: list[ast.AST] = []
            for kw in call_node.keywords:
                if kw.arg == target_key:
                    vals.append(kw.value)
                elif kw.arg is None:
                    vals.extend(_collect_dict_key_values(kw.value, target_key))
            return vals

        _danger_attrs = {
            "system", "popen", "eval", "exec", "run", "Popen", "call", "check_call",
            "check_output", "getoutput", "getstatusoutput", "load", "loads", "load_all",
            "unsafe_load", "unsafe_load_all", "open", "Unpickler", "__import__",
            "import_module", "getattr",
        }

        def _eval_str_exprs(expr: ast.AST, _depth: int = 0) -> list[str]:
            if _depth > 8:
                return []
            if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
                return [expr.value]
            if isinstance(expr, ast.Name) and expr.id in local_consts:
                out_s: list[str] = []
                for v in local_consts[expr.id]:
                    if isinstance(v, str) and v and v not in out_s:
                        out_s.append(v)
                return out_s[:16]
            if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
                ls = _eval_str_exprs(expr.left, _depth + 1)
                rs = _eval_str_exprs(expr.right, _depth + 1)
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
                    elif isinstance(v, ast.FormattedValue) and v.format_spec is None and v.conversion == -1:
                        subs = _eval_str_exprs(v.value, _depth + 1)
                        if not subs:
                            return []
                        acc = [p + sub for p in acc for sub in subs][:16]
                    else:
                        return []
                return acc
            return []

        def _pick_attr_name(expr: ast.AST) -> str | None:
            cands = _eval_str_exprs(expr)
            for c in cands:
                if c in _danger_attrs:
                    return c
            return cands[0] if cands else None

        def _eval_str_expr(expr: ast.AST, _depth: int = 0) -> str | None:
            cands = _eval_str_exprs(expr, _depth)
            return cands[0] if cands else None

        def _resolve_getattr_target(call_node: ast.Call, _depth: int = 0) -> tuple[str, str] | None:
            if _depth > 6 or len(call_node.args) < 2:
                return None
            is_ga = False
            if isinstance(call_node.func, ast.Name) and (
                call_node.func.id == "getattr" or local_syms.get(call_node.func.id) == ("builtins", "getattr")
            ):
                is_ga = True
            elif (
                isinstance(call_node.func, ast.Attribute)
                and call_node.func.attr == "getattr"
                and isinstance(call_node.func.value, ast.Name)
                and local_mods.get(call_node.func.value.id, call_node.func.value.id) in ("builtins", "__builtins__")
            ):
                is_ga = True
            elif isinstance(call_node.func, ast.Call):
                if _resolve_getattr_target(call_node.func, _depth + 1) == ("builtins", "getattr"):
                    is_ga = True
            if not is_ga:
                return None
            attr_name = _pick_attr_name(call_node.args[1])
            if not attr_name:
                return None
            target_obj = call_node.args[0]
            mod_name = ""
            if isinstance(target_obj, ast.Name):
                mod_name = local_mods.get(target_obj.id, target_obj.id)
            elif isinstance(target_obj, ast.Call):
                mod_name = _resolve_dyn_import_mod(target_obj, _depth + 1)
            if mod_name == "__builtins__":
                mod_name = "builtins"
            return (mod_name, attr_name) if mod_name else None

        def _resolve_dict_container_mod(target_d: ast.AST) -> str:
            if isinstance(target_d, ast.Name):
                if target_d.id in ("__builtins__", "builtins"):
                    return "builtins"
                if target_d.id in local_mods:
                    return local_mods[target_d.id]
            elif isinstance(target_d, ast.Attribute) and target_d.attr == "__dict__":
                if isinstance(target_d.value, ast.Name):
                    m_sub = local_mods.get(target_d.value.id, target_d.value.id)
                    return "builtins" if m_sub == "__builtins__" else m_sub
                if isinstance(target_d.value, ast.Call):
                    return _resolve_dyn_import_mod(target_d.value)
            elif (
                isinstance(target_d, ast.Call)
                and isinstance(target_d.func, ast.Name)
                and target_d.func.id == "vars"
                and len(target_d.args) == 1
            ):
                arg0 = target_d.args[0]
                if isinstance(arg0, ast.Name):
                    m_sub = local_mods.get(arg0.id, arg0.id)
                    return "builtins" if m_sub == "__builtins__" else m_sub
                if isinstance(arg0, ast.Call):
                    return _resolve_dyn_import_mod(arg0)
            elif (
                isinstance(target_d, ast.Subscript)
                and isinstance(target_d.value, ast.Call)
                and isinstance(target_d.value.func, ast.Name)
                and target_d.value.func.id == "globals"
                and not target_d.value.args
                and "__builtins__" in _eval_str_exprs(target_d.slice)
            ):
                return "builtins"
            return ""

        def _resolve_dict_get_target(call_node: ast.Call) -> tuple[str, str] | None:
            if not (isinstance(call_node.func, ast.Attribute) and call_node.func.attr == "get" and call_node.args):
                return None
            get_attr = _pick_attr_name(call_node.args[0])
            if not get_attr:
                return None
            m_cont = _resolve_dict_container_mod(call_node.func.value)
            return (m_cont, get_attr) if m_cont else None

        def _compute_name_binding(tgt_id: str, val_node: ast.AST) -> tuple[list[Any] | None, list[ast.AST] | None, tuple[str, str] | None, str | None]:
            prev_dicts = local_dicts.get(tgt_id)
            new_const: list[Any] | None = None
            new_dict: list[ast.AST] | None = None
            new_sym: tuple[str, str] | None = None
            new_mod: str | None = None
            if isinstance(val_node, ast.Constant):
                new_const = [val_node.value]
            elif isinstance(val_node, (ast.BinOp, ast.JoinedStr)) and (
                isinstance(val_node, ast.JoinedStr) or isinstance(val_node.op, ast.Add)
            ):
                folded_list = _eval_str_exprs(val_node)
                if folded_list:
                    new_const = list(folded_list)
            elif isinstance(val_node, (ast.BoolOp, ast.UnaryOp)) or (
                isinstance(val_node, ast.Call) and isinstance(val_node.func, ast.Name) and val_node.func.id == "bool" and len(val_node.args) == 1
            ):
                b_vals = _eval_bool_const(val_node)
                if b_vals:
                    new_const = list(b_vals)
            elif isinstance(val_node, (ast.Dict, ast.BinOp)) and (
                isinstance(val_node, ast.Dict) or isinstance(val_node.op, ast.BitOr)
            ):
                refs_self = prev_dicts and any(isinstance(n, ast.Name) and n.id == tgt_id for n in ast.walk(val_node))
                new_dict = (list(prev_dicts) + [val_node]) if refs_self else [val_node]
            elif isinstance(val_node, ast.Call):
                if (
                    isinstance(val_node.func, ast.Attribute)
                    and val_node.func.attr == "copy"
                    and not val_node.args
                    and isinstance(val_node.func.value, ast.Name)
                    and val_node.func.value.id in local_dicts
                ):
                    new_dict = list(local_dicts[val_node.func.value.id])
                else:
                    ga_res = _resolve_getattr_target(val_node) or _resolve_dict_get_target(val_node)
                    if ga_res is not None:
                        new_sym = ga_res
                    else:
                        dyn_mod = _resolve_dyn_import_mod(val_node)
                        if dyn_mod:
                            new_mod = dyn_mod
                        else:
                            refs_self = prev_dicts and any(isinstance(n, ast.Name) and n.id == tgt_id for n in ast.walk(val_node))
                            new_dict = (list(prev_dicts) + [val_node]) if refs_self else [val_node]
            elif isinstance(val_node, ast.Attribute):
                if isinstance(val_node.value, ast.Name):
                    m_name = local_mods.get(val_node.value.id, val_node.value.id)
                    if m_name == "__builtins__":
                        m_name = "builtins"
                    if val_node.attr == "__dict__":
                        new_mod = m_name
                    else:
                        new_sym = (m_name, val_node.attr)
                elif isinstance(val_node.value, ast.Call):
                    dyn_m = _resolve_dyn_import_mod(val_node.value)
                    if dyn_m:
                        new_sym = (dyn_m, val_node.attr)
            elif isinstance(val_node, ast.Subscript):
                sub_key = _pick_attr_name(val_node.slice)
                if sub_key:
                    m_cont = _resolve_dict_container_mod(val_node.value)
                    if m_cont:
                        new_sym = (m_cont, sub_key)
            elif isinstance(val_node, ast.Name):
                if val_node.id in ("eval", "exec", "getattr", "__import__"):
                    new_sym = ("builtins", val_node.id)
                elif val_node.id in local_syms:
                    new_sym = local_syms[val_node.id]
                if val_node.id in local_mods:
                    new_mod = local_mods[val_node.id]
                elif val_node.id in ("os", "subprocess", "builtins", "__builtins__", "yaml", "pickle", "cpickle", "_pickle", "marshal", "shelve", "importlib"):
                    new_mod = "builtins" if val_node.id == "__builtins__" else val_node.id
                if val_node.id in local_consts:
                    new_const = list(local_consts[val_node.id])
                if val_node.id in local_dicts:
                    new_dict = list(local_dicts[val_node.id])
            return new_const, new_dict, new_sym, new_mod

        def _apply_name_binding(tgt_id: str, binding: tuple[list[Any] | None, list[ast.AST] | None, tuple[str, str] | None, str | None]) -> None:
            new_const, new_dict, new_sym, new_mod = binding
            local_consts.pop(tgt_id, None)
            local_dicts.pop(tgt_id, None)
            local_syms.pop(tgt_id, None)
            local_mods.pop(tgt_id, None)
            if new_const is not None:
                local_consts[tgt_id] = new_const
            if new_dict is not None:
                local_dicts[tgt_id] = new_dict
            if new_sym is not None:
                local_syms[tgt_id] = new_sym
            if new_mod is not None:
                local_mods[tgt_id] = new_mod

        def _assign_single(tgt: ast.AST, val_node: ast.AST) -> None:
            if isinstance(tgt, (ast.Tuple, ast.List)) and isinstance(val_node, (ast.Tuple, ast.List)) and len(tgt.elts) == len(val_node.elts):
                pending: list[tuple[ast.AST, ast.AST, Any]] = []
                for sub_t, sub_v in zip(tgt.elts, val_node.elts):
                    if isinstance(sub_t, ast.Name):
                        pending.append((sub_t, sub_v, _compute_name_binding(sub_t.id, sub_v)))
                    else:
                        pending.append((sub_t, sub_v, None))
                for sub_t, sub_v, bnd in pending:
                    if isinstance(sub_t, ast.Name) and bnd is not None:
                        _apply_name_binding(sub_t.id, bnd)
                    else:
                        _assign_single(sub_t, sub_v)
                return
            if isinstance(tgt, ast.Name):
                _apply_name_binding(tgt.id, _compute_name_binding(tgt.id, val_node))
            elif (
                isinstance(tgt, ast.Subscript)
                and isinstance(tgt.value, ast.Name)
                and tgt.value.id in local_dicts
            ):
                k_cands = _eval_str_exprs(tgt.slice)
                if k_cands:
                    local_dicts[tgt.value.id] = local_dicts[tgt.value.id] + [
                        ast.Dict(keys=[ast.Constant(value=kc) for kc in k_cands], values=[val_node for _ in k_cands])
                    ]

        deferred_fns: list[tuple[list[ast.AST], dict[str, str], dict[str, tuple[str, str]], dict[str, list[Any]], dict[str, list[ast.AST]]]] = []
        shadowed_builtins: set[str] = set()

        def _scan_expr_nodes(node: ast.AST) -> None:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                # Decorators, default args, and annotations execute in the enclosing scope
                for dec in node.decorator_list:
                    _scan_expr_nodes(dec)
                for d in node.args.defaults:
                    _scan_expr_nodes(d)
                for kd in node.args.kw_defaults:
                    if kd is not None:
                        _scan_expr_nodes(kd)
                for arg in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs):
                    if arg.annotation is not None:
                        _scan_expr_nodes(arg.annotation)
                if node.args.vararg and node.args.vararg.annotation is not None:
                    _scan_expr_nodes(node.args.vararg.annotation)
                if node.args.kwarg and node.args.kwarg.annotation is not None:
                    _scan_expr_nodes(node.args.kwarg.annotation)
                if node.returns is not None:
                    _scan_expr_nodes(node.returns)
                local_syms.pop(node.name, None)
                local_mods.pop(node.name, None)
                if node.name in ("eval", "exec"):
                    shadowed_builtins.add(node.name)
                deferred_fns.append((
                    node.body,
                    dict(local_mods),
                    dict(local_syms),
                    {k: list(v) for k, v in local_consts.items()},
                    {k: list(v) for k, v in local_dicts.items()},
                ))
                return
            if isinstance(node, ast.ClassDef):
                for dec in node.decorator_list:
                    _scan_expr_nodes(dec)
                for base in node.bases:
                    _scan_expr_nodes(base)
                for kw in node.keywords:
                    _scan_expr_nodes(kw.value)
                local_syms.pop(node.name, None)
                local_mods.pop(node.name, None)
                if node.name in ("eval", "exec"):
                    shadowed_builtins.add(node.name)
                _visit_scope(node.body, local_mods, local_syms, local_consts, local_dicts)
                return
            if isinstance(node, ast.Call):
                fn = node.func
                lineno = getattr(node, "lineno", 0)
                resolved_mod = ""
                resolved_attr = ""
                ga_resolved = (_resolve_getattr_target(fn) or _resolve_dict_get_target(fn)) if isinstance(fn, ast.Call) else None
                if ga_resolved is not None:
                    resolved_mod, resolved_attr = ga_resolved
                elif isinstance(fn, ast.Name):
                    if fn.id in ("eval", "exec") and fn.id not in shadowed_builtins:
                        sinks.append(f"line {lineno}: bare {fn.id}()")
                    elif fn.id in local_syms:
                        resolved_mod, resolved_attr = local_syms[fn.id]
                elif isinstance(fn, ast.Subscript):
                    sub_key = _pick_attr_name(fn.slice)
                    if sub_key:
                        m_cont = _resolve_dict_container_mod(fn.value)
                        if m_cont:
                            resolved_mod = m_cont
                            resolved_attr = sub_key
                elif isinstance(fn, ast.Attribute):
                    resolved_attr = fn.attr
                    if isinstance(fn.value, ast.Name):
                        resolved_mod = local_mods.get(fn.value.id, fn.value.id)
                        if resolved_mod == "__builtins__":
                            resolved_mod = "builtins"
                    elif isinstance(fn.value, ast.Call):
                        resolved_mod = _resolve_dyn_import_mod(fn.value)
                    elif (
                        isinstance(fn.value, ast.Subscript)
                        and isinstance(fn.value.value, ast.Attribute)
                        and fn.value.value.attr == "modules"
                        and isinstance(fn.value.value.value, ast.Name)
                        and local_mods.get(fn.value.value.value.id, fn.value.value.value.id) == "sys"
                    ):
                        sm_cands = _eval_str_exprs(fn.value.slice)
                        for sm in sm_cands:
                            sm_root = sm.split(".", 1)[0]
                            if sm_root.lower() in _danger_mods:
                                resolved_mod = sm_root
                                break
                        if not resolved_mod and sm_cands:
                            resolved_mod = sm_cands[0].split(".", 1)[0]

                if resolved_mod == "builtins" and resolved_attr in ("eval", "exec"):
                    sinks.append(f"line {lineno}: builtins.{resolved_attr}()")
                elif resolved_mod == "os" and resolved_attr in ("system", "popen"):
                    sinks.append(f"line {lineno}: os.{resolved_attr}()")
                elif resolved_mod == "subprocess":
                    if resolved_attr in ("getoutput", "getstatusoutput"):
                        sinks.append(f"line {lineno}: subprocess.{resolved_attr}() invokes shell")
                    else:
                        flagged_shell = False
                        for sv in _extract_call_kw_values(node, "shell"):
                            if _is_truthy_const(sv):
                                sinks.append(f"line {lineno}: subprocess.{resolved_attr}(shell=True)")
                                flagged_shell = True
                                break
                        if not flagged_shell and resolved_attr in ("Popen", "call", "check_call", "check_output", "run") and len(node.args) > 8 and _is_truthy_const(node.args[8]):
                            sinks.append(f"line {lineno}: subprocess.{resolved_attr}(shell=True positional)")
                elif resolved_mod.lower() in _PY_UNSAFE_DESER_MODS and resolved_attr in ("load", "loads", "Unpickler"):
                    sinks.append(f"line {lineno}: {resolved_mod}.{resolved_attr}() unsafe deserialization")
                elif resolved_mod == "shelve" and resolved_attr == "open":
                    sinks.append(f"line {lineno}: shelve.open() unsafe deserialization")
                elif resolved_mod == "yaml" and resolved_attr in ("unsafe_load", "unsafe_load_all"):
                    sinks.append(f"line {lineno}: yaml.{resolved_attr}() unsafe deserialization")
                elif resolved_mod == "yaml" and resolved_attr in ("load", "load_all"):
                    loaders = _extract_call_kw_values(node, "Loader")
                    if len(node.args) >= 2:
                        loaders.append(node.args[1])
                    if not loaders or not all(_loader_is_safe(lv) for lv in loaders):
                        sinks.append(f"line {lineno}: yaml.{resolved_attr}() without SafeLoader")

                call_hint = (resolved_mod or "").lower() in _PY_HTTP_CALL_HINTS or (resolved_attr or "").lower() in _PY_HTTP_CALL_HINTS
                if call_hint:
                    for vv in _extract_call_kw_values(node, "verify"):
                        if _is_falsy_verify(vv):
                            sinks.append(f"line {lineno}: TLS verification disabled (verify=False)")
                            break
                if (
                    isinstance(fn, ast.Attribute)
                    and fn.attr == "update"
                    and isinstance(fn.value, ast.Name)
                    and fn.value.id in local_dicts
                ):
                    extra_dicts: list[ast.AST] = []
                    if node.args:
                        a0 = node.args[0]
                        if isinstance(a0, (ast.Dict, ast.Call, ast.Name)) or (isinstance(a0, ast.BinOp) and isinstance(a0.op, ast.BitOr)):
                            extra_dicts.append(a0)
                        elif isinstance(a0, (ast.List, ast.Tuple)):
                            ks: list[ast.expr | None] = []
                            vs: list[ast.expr] = []
                            for elt in a0.elts:
                                if isinstance(elt, (ast.Tuple, ast.List)) and len(elt.elts) == 2:
                                    for kc in _eval_str_exprs(elt.elts[0]):
                                        ks.append(ast.Constant(value=kc))
                                        vs.append(elt.elts[1])
                            if ks:
                                extra_dicts.append(ast.Dict(keys=ks, values=vs))
                    if node.keywords:
                        extra_dicts.append(ast.Call(func=ast.Name(id="dict", ctx=ast.Load()), args=[], keywords=list(node.keywords)))
                    if extra_dicts:
                        local_dicts[fn.value.id] = local_dicts[fn.value.id] + extra_dicts
                elif (
                    isinstance(fn, ast.Attribute)
                    and fn.attr == "setdefault"
                    and isinstance(fn.value, ast.Name)
                    and fn.value.id in local_dicts
                    and len(node.args) >= 2
                ):
                    sd_ks = _eval_str_exprs(node.args[0])
                    if sd_ks:
                        local_dicts[fn.value.id] = local_dicts[fn.value.id] + [
                            ast.Dict(keys=[ast.Constant(value=kc) for kc in sd_ks], values=[node.args[1] for _ in sd_ks])
                        ]

            def _run_branches(branches: list[list[ast.AST]]) -> None:
                _danger_mods = {"os", "subprocess", "builtins", "yaml", "pickle", "cpickle", "_pickle", "marshal", "shelve", "importlib"}
                pre_c = {k: list(v) for k, v in local_consts.items()}
                pre_d = {k: list(v) for k, v in local_dicts.items()}
                pre_s = dict(local_syms)
                pre_m = dict(local_mods)
                out_c: dict[str, list[Any]] = {}
                out_c_seen: dict[str, set[tuple[type, Any]]] = {}
                out_d: dict[str, list[ast.AST]] = {}
                out_d_seen: dict[str, set[int]] = {}
                out_s: dict[str, tuple[str, str]] = {}
                out_m: dict[str, str] = {}
                for b_stmts in branches:
                    local_consts.clear()
                    local_consts.update({k: list(v) for k, v in pre_c.items()})
                    local_dicts.clear()
                    local_dicts.update({k: list(v) for k, v in pre_d.items()})
                    local_syms.clear()
                    local_syms.update(pre_s)
                    local_mods.clear()
                    local_mods.update(pre_m)
                    for b_st in b_stmts:
                        _scan_expr_nodes(b_st)
                    for k, vals in local_consts.items():
                        seen = out_c_seen.setdefault(k, set())
                        lst = out_c.setdefault(k, [])
                        for v in vals:
                            sig = (type(v), v)
                            if sig not in seen:
                                seen.add(sig)
                                lst.append(v)
                    for k, nodes in local_dicts.items():
                        seen_d = out_d_seen.setdefault(k, set())
                        lst_d = out_d.setdefault(k, [])
                        for dn in nodes:
                            if id(dn) not in seen_d:
                                seen_d.add(id(dn))
                                lst_d.append(dn)
                    for k, sym in local_syms.items():
                        is_safe_y = sym[0] == "yaml" and sym[1] in _PY_SAFE_YAML_LOADERS
                        if k not in out_s:
                            out_s[k] = sym
                        elif out_s[k][0] == "yaml" and out_s[k][1] in _PY_SAFE_YAML_LOADERS and not is_safe_y:
                            out_s[k] = sym
                        elif sym[0].lower() in _danger_mods and not is_safe_y:
                            out_s[k] = sym
                    for k, mod in local_mods.items():
                        if k not in out_m or mod.lower() in _danger_mods:
                            out_m[k] = mod
                local_consts.clear()
                local_consts.update(out_c)
                local_dicts.clear()
                local_dicts.update(out_d)
                local_syms.clear()
                local_syms.update(out_s)
                local_mods.clear()
                local_mods.update(out_m)

            try_star_cls = getattr(ast, "TryStar", None)
            match_cls = getattr(ast, "Match", None)
            if isinstance(node, ast.If):
                _scan_expr_nodes(node.test)
                _run_branches([node.body, node.orelse])
                return
            if isinstance(node, (ast.For, ast.AsyncFor)):
                _scan_expr_nodes(node.iter)
                _scan_expr_nodes(node.target)
                _run_branches([node.body, node.orelse, []])
                return
            if isinstance(node, ast.While):
                _scan_expr_nodes(node.test)
                _run_branches([node.body, node.orelse, []])
                return
            if isinstance(node, ast.Try) or (try_star_cls is not None and isinstance(node, try_star_cls)):
                for h in node.handlers:
                    if h.type is not None:
                        _scan_expr_nodes(h.type)
                # In Python, `else:` executes sequentially only after `try:` completes without exception
                try_no_exc = list(node.body) + list(node.orelse)
                branches_try: list[list[ast.AST]] = [try_no_exc] + [h.body for h in node.handlers]
                _run_branches(branches_try)
                for f_st in node.finalbody:
                    _scan_expr_nodes(f_st)
                return
            if match_cls is not None and isinstance(node, match_cls):
                _scan_expr_nodes(node.subject)
                branches_match: list[list[ast.AST]] = []
                has_wildcard = False
                for c in node.cases:
                    if c.guard is not None:
                        _scan_expr_nodes(c.guard)
                    if isinstance(c.pattern, ast.MatchAs) and c.pattern.pattern is None and c.guard is None:
                        has_wildcard = True
                    branches_match.append(c.body)
                if not has_wildcard:
                    branches_match.append([])
                _run_branches(branches_match)
                return

            for child in ast.iter_child_nodes(node):
                _scan_expr_nodes(child)
            # Update local_consts/local_dicts sequentially after scanning the assignment RHS;
            # clear stale entries on non-literal reassignment so old values don't leak.
            if isinstance(node, ast.Assign):
                for tgt in node.targets:
                    _assign_single(tgt, node.value)
            elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
                tid = node.target.id
                if (
                    isinstance(node.op, ast.BitOr)
                    and tid in local_dicts
                    and (isinstance(node.value, (ast.Dict, ast.Call, ast.Name)) or (isinstance(node.value, ast.BinOp) and isinstance(node.value.op, ast.BitOr)))
                ):
                    local_dicts[tid] = local_dicts[tid] + [node.value]
                elif isinstance(node.op, ast.Add) and tid in local_consts:
                    rhs_list = _eval_str_exprs(node.value)
                    if rhs_list:
                        combined_s: list[str] = []
                        for v in local_consts[tid]:
                            if isinstance(v, str):
                                for r in rhs_list:
                                    c_val = v + r
                                    if c_val not in combined_s:
                                        combined_s.append(c_val)
                                        if len(combined_s) >= 16:
                                            break
                            if len(combined_s) >= 16:
                                break
                        local_consts[tid] = combined_s
                    else:
                        local_consts.pop(tid, None)
                elif isinstance(node.op, ast.BitOr) and tid in local_consts:
                    rhs_b = _eval_bool_const(node.value)
                    if rhs_b:
                        local_consts[tid] = [bool(v) or b for v in local_consts[tid] for b in rhs_b]
                    else:
                        local_consts.pop(tid, None)
                else:
                    local_consts.pop(tid, None)
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                _assign_single(node.target, node.value)
            elif isinstance(node, ast.NamedExpr):
                _assign_single(node.target, node.value)

        for st in body_nodes:
            _scan_expr_nodes(st)
        for fn_body, def_mods, def_syms, def_consts, def_dicts in deferred_fns:
            merged_mods = dict(def_mods)
            for k, m in local_mods.items():
                if k not in merged_mods or m.lower() in _danger_mods:
                    merged_mods[k] = m
            merged_syms = dict(def_syms)
            for k, sym in local_syms.items():
                if k not in merged_syms or sym[0].lower() in _danger_mods:
                    merged_syms[k] = sym
            merged_consts: dict[str, list[Any]] = {k: list(v) for k, v in def_consts.items()}
            for k, vals in local_consts.items():
                merged_consts.setdefault(k, []).extend(vals)
            merged_dicts: dict[str, list[ast.AST]] = {k: list(v) for k, v in def_dicts.items()}
            for k, nodes in local_dicts.items():
                merged_dicts.setdefault(k, []).extend(nodes)
            _visit_scope(fn_body, merged_mods, merged_syms, merged_consts, merged_dicts)

    top_body = getattr(tree, "body", [])
    if isinstance(top_body, list):
        _visit_scope(top_body, {}, {}, {}, {})
    return sinks


def get_candidate_roots(home: Path) -> dict[str, Path]:
    return {
        "agents_skills": home / ".agents" / "skills",
        "config_skills": home / ".gemini" / "config" / "skills",
        "config_plugins": home / ".gemini" / "config" / "plugins",
        "builtin_skills": home / ".gemini" / "antigravity" / "builtin" / "skills",
        "config_rules": home / ".gemini" / "config" / "rules",
        "agents_rules": home / ".agents" / "rules",
        "agents_plugins": home / ".agents" / "plugins",
        "gemini_md": home / ".gemini" / "GEMINI.md",
        "agents_md": home / ".gemini" / "AGENTS.md",
        "config_json": home / ".gemini" / "config" / "config.json",
        "config_hooks_json": home / ".gemini" / "config" / "hooks.json",
        "agents_hooks_json": home / ".agents" / "hooks.json",
        "config_skills_json": home / ".gemini" / "config" / "skills.json",
        "config_plugins_json": home / ".gemini" / "config" / "plugins.json",
        "config_rules_json": home / ".gemini" / "config" / "rules.json",
        "mcp_config": home / ".gemini" / "config" / "mcp_config.json",
        "agy_mcp_config": home / ".gemini" / "antigravity" / "mcp_config.json",
        "agy_mcp_dir": home / ".gemini" / "antigravity" / "mcp",
    }


def is_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def read_json_object(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict):
        raise ValueError(f"JSON root must be an object in {path}")
    return data


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def is_link_or_junction(path: Path) -> bool:
    if path.is_symlink():
        return True
    if hasattr(os.path, "isjunction") and os.path.isjunction(path):  # Python 3.12+ Windows
        return True
    return False


def parse_target_spec(target: Any) -> tuple[str, str]:
    if not isinstance(target, str) or not target or ":" not in target:
        raise ValueError(f"Invalid --target {target!r}: expected 'plugin:<name>' or 'skill:<slug-or-name>' (raw paths are not allowed)")
    kind, ident = target.split(":", 1)
    kind = kind.strip().lower()
    ident = ident.strip()
    if kind not in ("plugin", "skill") or not ident or "/" in ident or "\\" in ident:
        raise ValueError(f"Invalid --target {target!r}: expected 'plugin:<name>' or 'skill:<slug-or-name>'")
    return kind, ident


_YAML_DOUBLE_ESCAPES = {
    '"': '"',
    "\\": "\\",
    "/": "/",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "b": "\b",
    "f": "\f",
    "a": "\a",
    "v": "\v",
    "0": "\0",
    " ": " ",
    "\t": "\t",
    "e": "\x1b",
    "N": "\u0085",
    "_": "\u00a0",
    "L": "\u2028",
    "P": "\u2029",
}
_YAML_BLOCK_HEADER_RE = re.compile(
    r"^(?P<style>[>|])(?:(?P<chomp1>[+-])(?P<indent1>[1-9])?|(?P<indent2>[1-9])(?P<chomp2>[+-])?)?(?:[ \t]+#.*)?[ \t]*$"
)
_YAML_KEY_LINE_RE = re.compile(
    r"""^(?:"([^"\\]*(?:\\.[^"\\]*)*)"|'([^']*(?:''[^']*)*)'|([A-Za-z0-9_.@/-]+))[ \t]*:(?:[ \t]+(.*)|[ \t]*)$"""
)


def _extract_yaml_key_and_val(km: re.Match[str]) -> tuple[str, str, str | None]:
    key_err: str | None = None
    if km.group(1) is not None:
        key, key_err = _parse_yaml_double_quoted('"' + km.group(1) + '"')
    elif km.group(2) is not None:
        key = km.group(2).replace("''", "'")
    else:
        key = km.group(3)
    val_part = (km.group(4) or "").lstrip(" \t")
    if not val_part.startswith(('"', "'")):
        val_part = val_part.rstrip(" \t")
    return key, val_part, key_err


def _parse_yaml_double_quoted(raw: str) -> tuple[str, str | None]:
    """Parse a double-quoted YAML 1.2 scalar; returns (value, error_or_none)."""
    out: list[str] = []
    escaped_len = 0
    i = 1
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch == "\\":
            if i + 1 >= n:
                return "".join(out), "Unclosed double-quoted scalar (trailing backslash)"
            nxt = raw[i + 1]
            if nxt == "\r":
                escaped_len = len(out)
                i += 3 if (i + 2 < n and raw[i + 2] == "\n") else 2
                while i < n and raw[i] in (" ", "\t"):
                    i += 1
                continue
            if nxt == "\n":
                escaped_len = len(out)
                i += 2
                while i < n and raw[i] in (" ", "\t"):
                    i += 1
                continue
            if nxt == "x" and i + 3 < n and re.fullmatch(r"[0-9A-Fa-f]{2}", raw[i + 2 : i + 4]):
                out.append(chr(int(raw[i + 2 : i + 4], 16)))
                escaped_len = len(out)
                i += 4
                continue
            if nxt == "u" and i + 5 < n and re.fullmatch(r"[0-9A-Fa-f]{4}", raw[i + 2 : i + 6]):
                cp4 = int(raw[i + 2 : i + 6], 16)
                if 0xD800 <= cp4 <= 0xDFFF:
                    return "".join(out), f"Surrogate Unicode escape \\u{raw[i + 2 : i + 6]}"
                out.append(chr(cp4))
                escaped_len = len(out)
                i += 6
                continue
            if nxt == "U" and i + 9 < n and re.fullmatch(r"[0-9A-Fa-f]{8}", raw[i + 2 : i + 10]):
                cp = int(raw[i + 2 : i + 10], 16)
                if cp > 0x10FFFF or (0xD800 <= cp <= 0xDFFF):
                    return "".join(out), f"Out-of-range Unicode escape \\U{raw[i + 2 : i + 10]}"
                out.append(chr(cp))
                escaped_len = len(out)
                i += 10
                continue
            if nxt in ("x", "u", "U"):
                return "".join(out), f"Invalid or truncated \\{nxt} escape in double-quoted scalar"
            if nxt not in _YAML_DOUBLE_ESCAPES:
                return "".join(out), f"Invalid escape sequence \\{nxt} in double-quoted scalar"
            out.append(_YAML_DOUBLE_ESCAPES[nxt])
            escaped_len = len(out)
            i += 2
            continue
        if ch == '"':
            rest_raw = raw[i + 1 :]
            if rest_raw:
                if rest_raw[0] in (" ", "\t"):
                    rest = rest_raw.strip()
                    if rest and not rest.startswith("#"):
                        return "".join(out), f"Trailing characters after closing quote: {rest!r}"
                else:
                    return "".join(out), f"Trailing characters after closing quote: {rest_raw.strip()!r}"
            return "".join(out), None
        if ch in ("\r", "\n"):
            # YAML 1.2 §7.3.1: discard unescaped trailing s-white before folded line break
            while len(out) > escaped_len and out[-1] in (" ", "\t"):
                out.pop()
            newlines = 0
            while i < n and raw[i] in ("\r", "\n", " ", "\t"):
                if raw[i] == "\r":
                    newlines += 1
                    if i + 1 < n and raw[i + 1] == "\n":
                        i += 2
                        continue
                elif raw[i] == "\n":
                    newlines += 1
                i += 1
            out.append("\n" * (newlines - 1) if newlines > 1 else " ")
            continue
        out.append(ch)
        i += 1
    return "".join(out), "Unclosed double-quoted scalar"


def _parse_yaml_single_quoted(raw: str) -> tuple[str, str | None]:
    """Parse a single-quoted YAML 1.2 scalar; returns (value, error_or_none)."""
    out: list[str] = []
    i = 1
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch == "'":
            if i + 1 < n and raw[i + 1] == "'":
                out.append("'")
                i += 2
                continue
            rest_raw = raw[i + 1 :]
            if rest_raw:
                if rest_raw[0] in (" ", "\t"):
                    rest = rest_raw.strip()
                    if rest and not rest.startswith("#"):
                        return "".join(out), f"Trailing characters after closing quote: {rest!r}"
                else:
                    return "".join(out), f"Trailing characters after closing quote: {rest_raw.strip()!r}"
            return "".join(out), None
        if ch in ("\r", "\n"):
            # YAML 1.2 §7.3.2: discard trailing s-white before folded line break
            while out and out[-1] in (" ", "\t"):
                out.pop()
            newlines = 0
            while i < n and raw[i] in ("\r", "\n", " ", "\t"):
                if raw[i] == "\r":
                    newlines += 1
                    if i + 1 < n and raw[i + 1] == "\n":
                        i += 2
                        continue
                elif raw[i] == "\n":
                    newlines += 1
                i += 1
            out.append("\n" * (newlines - 1) if newlines > 1 else " ")
            continue
        out.append(ch)
        i += 1
    return "".join(out), "Unclosed single-quoted scalar"


def _strip_yaml_scalar(val: str) -> str:
    v = val.strip()
    if not v or v.startswith("#"):
        return ""
    if v[0] == '"':
        parsed, _ = _parse_yaml_double_quoted(v)
        return parsed
    if v[0] == "'":
        parsed, _ = _parse_yaml_single_quoted(v)
        return parsed
    return re.sub(r"[ \t]+#.*$", "", v).strip()


def _is_flow_quote_start(s: str, idx: int) -> bool:
    j = idx - 1
    while j >= 0:
        if s[j] in (" ", "\t"):
            j -= 1
            continue
        if s[j] in ("\n", "\r"):
            while j >= 0 and s[j] in ("\n", "\r"):
                j -= 1
            if j < 0:
                return True
            line_start = max(s.rfind("\n", 0, j + 1), s.rfind("\r", 0, j + 1)) + 1
            lq: str | None = None
            comment_pos = -1
            k = line_start
            while k <= j:
                ch = s[k]
                if lq == '"':
                    if ch == "\\" and k + 1 <= j:
                        k += 2
                        continue
                    if ch == '"':
                        lq = None
                elif lq == "'":
                    if ch == "'" and k + 1 <= j and s[k + 1] == "'":
                        k += 2
                        continue
                    if ch == "'":
                        lq = None
                else:
                    if ch in ('"', "'"):
                        lq = ch
                    elif ch == "#" and (k == line_start or s[k - 1] in (" ", "\t")):
                        comment_pos = k
                        break
                k += 1
            if comment_pos != -1:
                j = comment_pos - 1
            continue
        break
    if j < 0:
        return True
    return s[j] in ("{", "[", ",", ":")


def _validate_flow_sequence(s: str, _depth: int = 0) -> list[str]:
    """Validate YAML flow sequence `[...]` brackets, quotes, commas, and nested flow collections."""
    if _depth >= 8:
        return ["Flow nesting depth exceeds maximum allowed (8)"]
    s_clean = s.strip()
    if not s_clean.startswith("["):
        return ["Invalid flow sequence (missing '[')"]
    seq_stack: list[str] = []
    seq_q: str | None = None
    seq_matching = {"}": "{", "]": "["}
    si = 0
    close_pos = -1
    while si < len(s_clean):
        sc = s_clean[si]
        if seq_q == '"':
            if sc == "\\" and si + 1 < len(s_clean):
                si += 2
                continue
            if sc == '"':
                seq_q = None
        elif seq_q == "'":
            if sc == "'" and si + 1 < len(s_clean) and s_clean[si + 1] == "'":
                si += 2
                continue
            if sc == "'":
                seq_q = None
        else:
            if sc == "#" and (si == 0 or s_clean[si - 1] in (" ", "\t", "\n", "\r")):
                eol_i, next_si = _next_yaml_eol(s_clean, si)
                if eol_i == -1:
                    break
                si = next_si
                continue
            if sc in ('"', "'") and _is_flow_quote_start(s_clean, si):
                seq_q = sc
            elif sc in ("{", "["):
                seq_stack.append(sc)
            elif sc in ("}", "]"):
                if not seq_stack or seq_stack[-1] != seq_matching[sc]:
                    return ["Unbalanced or mismatched brackets in flow sequence"]
                seq_stack.pop()
                if not seq_stack:
                    close_pos = si
                    raw_tail = s_clean[si + 1 :]
                    tail = raw_tail.strip()
                    if tail and not (raw_tail[0] in (" ", "\t", "\n", "\r") and tail.startswith("#")):
                        return ["Unexpected trailing content after closing ']' in flow sequence"]
                    break
        si += 1
    if seq_q is not None or seq_stack or close_pos == -1:
        return ["Unclosed flow sequence '[' in frontmatter"]
    inner = s_clean[1:close_pos]
    if not inner.strip():
        return []
    entries: list[str] = []
    buf: list[str] = []
    in_q: str | None = None
    depth = 0
    ei = 0
    while ei < len(inner):
        ch = inner[ei]
        if in_q == '"':
            buf.append(ch)
            if ch == "\\" and ei + 1 < len(inner):
                buf.append(inner[ei + 1])
                ei += 2
                continue
            if ch == '"':
                in_q = None
        elif in_q == "'":
            buf.append(ch)
            if ch == "'" and ei + 1 < len(inner) and inner[ei + 1] == "'":
                buf.append("'")
                ei += 2
                continue
            if ch == "'":
                in_q = None
        else:
            if ch == "#" and ei > 0 and inner[ei - 1] in (" ", "\t", "\n", "\r"):
                eol_i, next_ei = _next_yaml_eol(inner, ei)
                if eol_i == -1:
                    break
                buf.append("\n")
                ei = next_ei
                continue
            if ch in ('"', "'") and _is_flow_quote_start(inner, ei):
                in_q = ch
                buf.append(ch)
            elif ch in ("[", "{"):
                depth += 1
                buf.append(ch)
            elif ch in ("]", "}"):
                depth -= 1
                buf.append(ch)
            elif ch == "," and depth == 0:
                entries.append("".join(buf).strip())
                buf = []
            else:
                buf.append(ch)
        ei += 1
    entries.append("".join(buf).strip())
    errs: list[str] = []
    for idx_e, ent in enumerate(entries):
        if not ent:
            if idx_e == len(entries) - 1 and len(entries) > 1 and entries[idx_e - 1]:
                continue
            errs.append("Empty entry (consecutive or leading comma) in flow sequence")
            continue
        if ent.startswith('"'):
            _, qerr = _parse_yaml_double_quoted(ent)
            if qerr:
                errs.append(qerr)
        elif ent.startswith("'"):
            _, qerr = _parse_yaml_single_quoted(ent)
            if qerr:
                errs.append(qerr)
        elif ent.startswith("{"):
            _, merrs = _parse_flow_mapping(ent, _depth + 1)
            errs.extend(merrs)
        elif ent.startswith("["):
            errs.extend(_validate_flow_sequence(ent, _depth + 1))
        else:
            if ": " in ent or ":\t" in ent or ent.endswith(":"):
                errs.append(f"Unquoted ':' in flow sequence entry {ent!r}")
    return errs


def _parse_flow_mapping(text: str, _depth: int = 0) -> tuple[dict[str, str], list[str]]:
    """Parse a YAML flow mapping `{k: v, ...}` (string-first, nested-collection & comment aware)."""
    # Strip `# comment` outside quotes while preserving quote state across lines
    stripped_chars: list[str] = []
    in_q: str | None = None
    j = 0
    n_t = len(text)
    while j < n_t:
        c = text[j]
        if in_q == '"':
            stripped_chars.append(c)
            if c == "\\" and j + 1 < n_t:
                stripped_chars.append(text[j + 1])
                j += 2
                continue
            if c == '"':
                in_q = None
        elif in_q == "'":
            stripped_chars.append(c)
            if c == "'" and j + 1 < n_t and text[j + 1] == "'":
                stripped_chars.append("'")
                j += 2
                continue
            if c == "'":
                in_q = None
        else:
            if c in ('"', "'") and _is_flow_quote_start(text, j):
                in_q = c
                stripped_chars.append(c)
            elif c == "#" and (j == 0 or text[j - 1] in (" ", "\t", "\n", "\r")):
                while j < n_t and text[j] not in ("\n", "\r"):
                    j += 1
                continue
            else:
                stripped_chars.append(c)
        j += 1
    s = "".join(stripped_chars).strip()
    errors: list[str] = []
    mapping: dict[str, str] = {}
    if not s.startswith("{"):
        return mapping, errors
    # Verify bracket/brace balance across the flow mapping (reject `{a: 1} junk`, `{a: 1} junk {b: 2}`, `{a: [1, 2}`)
    stack: list[str] = []
    outer_q: str | None = None
    k_pos = 0
    matching_open = {"}": "{", "]": "["}
    while k_pos < len(s):
        ch = s[k_pos]
        if outer_q == '"':
            if ch == "\\" and k_pos + 1 < len(s):
                k_pos += 2
                continue
            if ch == '"':
                outer_q = None
        elif outer_q == "'":
            if ch == "'" and k_pos + 1 < len(s) and s[k_pos + 1] == "'":
                k_pos += 2
                continue
            if ch == "'":
                outer_q = None
        else:
            if ch in ('"', "'") and _is_flow_quote_start(s, k_pos):
                outer_q = ch
            elif ch in ("{", "["):
                stack.append(ch)
            elif ch in ("}", "]"):
                if not stack or stack[-1] != matching_open[ch]:
                    return mapping, ["Unbalanced or mismatched brackets in flow mapping"]
                stack.pop()
                if not stack and k_pos != len(s) - 1:
                    return mapping, ["Unexpected trailing content after closing '}' in flow mapping"]
        k_pos += 1
    if stack:
        return mapping, ["Unclosed flow mapping '{' in frontmatter"]
    if not s.endswith("}"):
        return mapping, ["Unclosed flow mapping '{' in frontmatter"]
    inner = s[1:-1].strip()
    if not inner:
        return mapping, errors

    parts: list[str] = []
    buf: list[str] = []
    in_quote: str | None = None
    depth = 0
    i = 0
    while i < len(inner):
        ch = inner[i]
        if in_quote == '"':
            buf.append(ch)
            if ch == "\\" and i + 1 < len(inner):
                buf.append(inner[i + 1])
                i += 2
                continue
            if ch == '"':
                in_quote = None
        elif in_quote == "'":
            buf.append(ch)
            if ch == "'" and i + 1 < len(inner) and inner[i + 1] == "'":
                buf.append("'")
                i += 2
                continue
            if ch == "'":
                in_quote = None
        else:
            if ch in ('"', "'") and _is_flow_quote_start(inner, i):
                in_quote = ch
                buf.append(ch)
            elif ch in ("[", "{"):
                depth += 1
                buf.append(ch)
            elif ch in ("]", "}"):
                depth -= 1
                buf.append(ch)
            elif ch == "," and depth == 0:
                parts.append("".join(buf).strip())
                buf = []
            else:
                buf.append(ch)
        i += 1
    if in_quote:
        errors.append("Unclosed quote inside flow mapping")
        return mapping, errors
    parts.append("".join(buf).strip())

    for part_idx, part in enumerate(parts):
        if not part:
            if part_idx == len(parts) - 1 and len(parts) > 1 and parts[part_idx - 1]:
                continue
            errors.append("Empty entry (consecutive or lone comma) in flow mapping")
            continue
        # Quote-aware split on YAML 1.2 key-value separator ':' at depth 0
        colon_idx = -1
        q_state: str | None = None
        just_closed_q = False
        c_depth = 0
        k_i = 0
        while k_i < len(part):
            c = part[k_i]
            if q_state == '"':
                if c == "\\" and k_i + 1 < len(part):
                    k_i += 2
                    continue
                if c == '"':
                    q_state = None
                    just_closed_q = True
            elif q_state == "'":
                if c == "'" and k_i + 1 < len(part) and part[k_i + 1] == "'":
                    k_i += 2
                    continue
                if c == "'":
                    q_state = None
                    just_closed_q = True
            else:
                if c in ('"', "'") and _is_flow_quote_start(part, k_i):
                    q_state = c
                    just_closed_q = False
                elif c in ("[", "{"):
                    c_depth += 1
                    just_closed_q = False
                elif c in ("]", "}"):
                    c_depth = max(0, c_depth - 1)
                    just_closed_q = False
                elif c_depth == 0 and c == ":" and (
                    just_closed_q
                    or k_i + 1 == len(part)
                    or part[k_i + 1] in (" ", "\t", "\n", "\r", ",", "}", "]")
                ):
                    colon_idx = k_i
                    break
                elif c not in (" ", "\t"):
                    just_closed_q = False
            k_i += 1
        if colon_idx == -1:
            errors.append(f"Invalid flow mapping entry (missing ':'): {part!r}")
            continue
        k_raw, v_raw = part[:colon_idx].strip(), part[colon_idx + 1 :]
        if k_raw.startswith('"'):
            k, kerr = _parse_yaml_double_quoted(k_raw)
            if kerr:
                errors.append(f"Flow key {k_raw!r}: {kerr}")
        elif k_raw.startswith("'"):
            k, kerr = _parse_yaml_single_quoted(k_raw)
            if kerr:
                errors.append(f"Flow key {k_raw!r}: {kerr}")
        else:
            k = k_raw.strip()
        if not k:
            errors.append(f"Empty key in flow mapping entry: {part!r}")
            continue
        if k in mapping:
            errors.append(f"Duplicate frontmatter key {k!r} in flow mapping")
            continue
        v_s = v_raw.strip()
        if v_s.startswith('"'):
            val, err = _parse_yaml_double_quoted(v_s)
            if err:
                errors.append(f"Key {k!r}: {err}")
        elif v_s.startswith("'"):
            val, err = _parse_yaml_single_quoted(v_s)
            if err:
                errors.append(f"Key {k!r}: {err}")
        elif v_s.startswith(("{", "[")):
            # Verify no trailing tokens follow the nested flow collection
            v_stack: list[str] = []
            v_q: str | None = None
            v_i = 0
            closed_early = False
            while v_i < len(v_s):
                vc = v_s[v_i]
                if v_q == '"':
                    if vc == "\\" and v_i + 1 < len(v_s):
                        v_i += 2
                        continue
                    if vc == '"':
                        v_q = None
                elif v_q == "'":
                    if vc == "'" and v_i + 1 < len(v_s) and v_s[v_i + 1] == "'":
                        v_i += 2
                        continue
                    if vc == "'":
                        v_q = None
                else:
                    if vc in ('"', "'") and _is_flow_quote_start(v_s, v_i):
                        v_q = vc
                    elif vc in ("{", "["):
                        v_stack.append(vc)
                    elif vc in ("}", "]"):
                        if v_stack and v_stack[-1] == matching_open[vc]:
                            v_stack.pop()
                            if not v_stack and v_i != len(v_s) - 1:
                                closed_early = True
                                break
                v_i += 1
            if closed_early:
                errors.append(f"Key {k!r}: Unexpected trailing content after nested flow collection")
            elif _depth >= 7:
                errors.append(f"Key {k!r}: Flow nesting depth exceeds maximum allowed (8)")
            else:
                if v_s.startswith("{"):
                    _, nested_errs = _parse_flow_mapping(v_s, _depth + 1)
                    for ne in nested_errs:
                        errors.append(f"Key {k!r}: {ne}")
                else:
                    for ne in _validate_flow_sequence(v_s, _depth + 1):
                        errors.append(f"Key {k!r}: {ne}")
            val = v_s.strip()
        else:
            val = v_s.strip()
            if ": " in val or ":\t" in val or val.endswith(":"):
                errors.append(f"Key {k!r}: Unquoted ':' in flow scalar value")
        mapping[k] = val
    return mapping, errors


def _assemble_block_scalar(
    raw_lines: list[str],
    style: str,
    chomp: str,
    explicit_indent: int | None,
) -> str:
    """Assemble a YAML 1.2 literal (|) or folded (>) block scalar.

    Note: for frontmatter string fields (name/description), default clip chomping omits the
    single trailing newline (matching strip `-`), while keep chomping (`+`) retains trailing newlines.
    """
    if not raw_lines:
        return ""
    indent = explicit_indent
    if indent is None:
        for ln in raw_lines:
            if ln.strip():
                indent = len(ln) - len(ln.lstrip(" "))
                break
    if indent is None:
        return "\n" * len(raw_lines) if chomp == "+" else ""

    stripped: list[str] = []
    for ln in raw_lines:
        if not ln.strip():
            stripped.append("")
        else:
            lead = len(ln) - len(ln.lstrip(" "))
            stripped.append(ln[min(indent, lead):])

    trailing_blanks = 0
    while stripped and stripped[-1] == "":
        stripped.pop()
        trailing_blanks += 1

    if not stripped:
        return "\n" * trailing_blanks if chomp == "+" else ""

    if style == "|":
        body = "\n".join(stripped)
    else:
        # Folded '>': join single newlines between non-more-indented non-empty lines with space;
        # preserve blank lines as paragraph breaks and preserve newlines around more-indented lines.
        out_parts: list[str] = []
        i = 0
        n = len(stripped)
        while i < n:
            cur = stripped[i]
            if cur == "":
                prev_more = i > 0 and stripped[i - 1].startswith(" ")
                blanks = 0
                while i < n and stripped[i] == "":
                    blanks += 1
                    i += 1
                next_more = i < n and stripped[i].startswith(" ")
                out_parts.append("\n" * (blanks + (1 if (prev_more or (next_more and out_parts)) else 0)))
                continue
            is_more = cur.startswith(" ")
            if out_parts and not out_parts[-1].endswith("\n"):
                prev_more = stripped[i - 1].startswith(" ") if i > 0 and stripped[i - 1] != "" else False
                out_parts.append("\n" if (is_more or prev_more) else " ")
            out_parts.append(cur)
            i += 1
        body = "".join(out_parts)

    if chomp == "+":
        return body + ("\n" * (1 + trailing_blanks))
    return body


def _advance_yaml_quote_state(s: str, quote_ch: str, start_idx: int = 0) -> str | None:
    """Scan `s[start_idx:]` while inside `quote_ch`; return None if closed on this line, else `quote_ch`."""
    i = start_idx
    n = len(s)
    while i < n:
        ch = s[i]
        if quote_ch == '"':
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                return None
        else:
            if ch == "'" and i + 1 < n and s[i + 1] == "'":
                i += 2
                continue
            if ch == "'":
                return None
        i += 1
    return quote_ch


def _advance_yaml_flow_and_quote_state(
    s: str,
    in_quote: str | None,
    flow_depth: int,
    start_idx: int = 0,
    can_open_quote: bool = True,
) -> tuple[str | None, int, bool]:
    """Advance quote, `{`/`}` flow-depth, and next-line quote-start eligibility across a single YAML line."""
    i = start_idx
    n = len(s)
    q = in_quote
    d = flow_depth
    last_ns = ""
    while i < n:
        ch = s[i]
        if q == '"':
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                q = None
                last_ns = '"'
        elif q == "'":
            if ch == "'" and i + 1 < n and s[i + 1] == "'":
                i += 2
                continue
            if ch == "'":
                q = None
                last_ns = "'"
        else:
            if ch == "#" and (i == 0 or s[i - 1] in (" ", "\t")):
                break
            if ch in ('"', "'"):
                at_line_lead = (last_ns == "")
                if (not at_line_lead and _is_flow_quote_start(s, i)) or (at_line_lead and can_open_quote):
                    q = ch
                    i += 1
                    continue
                last_ns = ch
            elif ch in ("{", "["):
                d += 1
                last_ns = ch
            elif ch in ("}", "]") and d > 0:
                d -= 1
                last_ns = ch
            elif ch not in (" ", "\t", "\r"):
                last_ns = ch
        i += 1
    next_can_open = (last_ns in ("{", "[", ",", ":")) if last_ns else can_open_quote
    return q, d, next_can_open


def _next_yaml_eol(text: str, pos: int) -> tuple[int, int]:
    """Find next line ending (CRLF, LF, or CR) at or after pos. Returns (line_end, next_pos)."""
    n = len(text)
    i = pos
    while i < n:
        ch = text[i]
        if ch == "\n":
            return i, i + 1
        if ch == "\r":
            return i, (i + 2 if i + 1 < n and text[i + 1] == "\n" else i + 1)
        i += 1
    return -1, n


def _split_frontmatter_block(text: str) -> tuple[str | None, int, bool]:
    """Extract frontmatter block strictly on column-0 `---`/`...` delimiters.

    Returns (fm_text_or_none, fm_len, unclosed_flag).
    """
    pos = 1 if text.startswith("\ufeff") else 0
    nl, cur = _next_yaml_eol(text, pos)
    if nl == -1:
        return None, 0, False
    first_line = text[pos:nl]
    if not re.fullmatch(r"---[ \t]*", first_line):
        return None, 0, False

    fm_start = cur
    n = len(text)
    in_block_scalar = False
    in_quote: str | None = None
    flow_depth = 0
    flow_can_quote = True
    seen_block_key = False
    pending_empty_val = False
    while cur < n:
        nxt_nl, end_pos = _next_yaml_eol(text, cur)
        line = text[cur:] if nxt_nl == -1 else text[cur:nxt_nl]

        if in_quote is not None:
            if flow_depth > 0:
                in_quote, flow_depth, flow_can_quote = _advance_yaml_flow_and_quote_state(line, in_quote, flow_depth, 0, flow_can_quote)
            else:
                in_quote = _advance_yaml_quote_state(line, in_quote, 0)
            cur = end_pos
            continue

        if in_block_scalar:
            if line == "" or line.startswith((" ", "\t")):
                cur = end_pos
                continue
            in_block_scalar = False

        if flow_depth == 0 and re.fullmatch(r"(?:---|\.\.\.)[ \t]*", line):
            fm_body = text[fm_start:cur]
            if fm_body.endswith("\r\n"):
                fm_body = fm_body[:-2]
            elif fm_body.endswith(("\n", "\r")):
                fm_body = fm_body[:-1]
            return fm_body, end_pos, False

        if flow_depth > 0 or (not seen_block_key and line.lstrip().startswith("{")):
            in_quote, flow_depth, flow_can_quote = _advance_yaml_flow_and_quote_state(line, None, flow_depth, 0, flow_can_quote)
            cur = end_pos
            continue

        if line.startswith(" "):
            ls = line.lstrip(" ")
            if not ls or ls.startswith("#"):
                cur = end_pos
                continue
            sub_v = ""
            next_pending = False
            if ls.startswith(("- ", "-\t")):
                sub_v = ls[1:].lstrip(" \t")
            else:
                m_sub = _YAML_KEY_LINE_RE.match(ls)
                if m_sub:
                    _, sub_v, _ = _extract_yaml_key_and_val(m_sub)
                    if sub_v == "" or sub_v.startswith("#"):
                        next_pending = True
                elif pending_empty_val:
                    sub_v = ls
            pending_empty_val = next_pending
            if _YAML_BLOCK_HEADER_RE.match(sub_v):
                in_block_scalar = True
            elif sub_v.startswith(('"', "'")):
                in_quote = _advance_yaml_quote_state(sub_v, sub_v[0], 1)
            elif sub_v.startswith(("{", "[")):
                in_quote, flow_depth, flow_can_quote = _advance_yaml_flow_and_quote_state(sub_v, None, 0, 0, True)
            cur = end_pos
            continue

        pending_empty_val = False
        if line.startswith(("- ", "-\t")):
            sub_v0 = line[1:].lstrip(" \t")
            if _YAML_BLOCK_HEADER_RE.match(sub_v0):
                in_block_scalar = True
            elif sub_v0.startswith(('"', "'")):
                in_quote = _advance_yaml_quote_state(sub_v0, sub_v0[0], 1)
            elif sub_v0.startswith(("{", "[")):
                in_quote, flow_depth, flow_can_quote = _advance_yaml_flow_and_quote_state(sub_v0, None, 0, 0, True)
            cur = end_pos
            continue
        km = _YAML_KEY_LINE_RE.match(line)
        if km:
            seen_block_key = True
            _, vr, _ = _extract_yaml_key_and_val(km)
            if vr == "" or vr.startswith("#"):
                pending_empty_val = True
            elif _YAML_BLOCK_HEADER_RE.match(vr):
                in_block_scalar = True
            elif vr.startswith(('"', "'")):
                in_quote = _advance_yaml_quote_state(vr, vr[0], 1)
            elif vr.startswith(("{", "[")):
                in_quote, flow_depth, flow_can_quote = _advance_yaml_flow_and_quote_state(vr, None, 0, 0, True)

        cur = end_pos

    return None, 0, True


def parse_frontmatter_mapping(text: str) -> tuple[dict[str, str], int, list[str]]:
    """Hardened zero-dep YAML 1.2 string-first frontmatter parser.

    Returns (mapping, fm_len, errors).
    """
    fm, fm_len, unclosed = _split_frontmatter_block(text)
    if unclosed:
        return {}, 0, ["Unclosed YAML frontmatter (missing closing '---' or '...')"]
    if fm is None:
        return {}, 0, []

    errors: list[str] = []
    mapping: dict[str, str] = {}

    fm_stripped = fm.strip()
    if not fm_stripped:
        return {}, fm_len, []
    # Skip leading blank/comment lines when checking for a flow mapping `{...}`
    raw_fm_lines = re.split(r"\r\n|\n|\r", fm)
    first_content_lines = [
        ln for ln in raw_fm_lines
        if ln.strip() and not ln.lstrip(" ").startswith("#")
    ]
    if first_content_lines and first_content_lines[0].lstrip(" ").startswith("{"):
        flow_map, flow_errs = _parse_flow_mapping(fm_stripped)
        return flow_map, fm_len, flow_errs

    lines = raw_fm_lines
    i = 0
    n = len(lines)
    while i < n:
        line = lines[i]
        lineno = i + 2  # line 1 is opening '---'
        if not line.strip() or line.lstrip(" ").startswith("#"):
            if line.startswith("\t"):
                errors.append(f"Tab indentation is forbidden in YAML frontmatter (line {lineno})")
            i += 1
            continue
        if line.startswith("\t"):
            errors.append(f"Tab indentation is forbidden in YAML frontmatter (line {lineno})")
            i += 1
            continue

        km = _YAML_KEY_LINE_RE.match(line)
        if not km:
            if line.startswith(" "):
                errors.append(f"Unexpected indented line outside scalar/mapping (line {lineno})")
            else:
                errors.append(f"Invalid YAML frontmatter line {lineno}: {line!r}")
            i += 1
            continue

        key, val_raw, key_err = _extract_yaml_key_and_val(km)
        if key_err:
            errors.append(f"Invalid quoted key (line {lineno}): {key_err}")
        if not key:
            errors.append(f"Empty key in frontmatter (line {lineno})")
            i += 1
            continue
        is_dup_key = key in mapping
        if is_dup_key:
            errors.append(f"Duplicate frontmatter key {key!r} (line {lineno})")

        if val_raw == "" or val_raw.startswith("#"):
            j_peek = i + 1
            while j_peek < n and (not lines[j_peek].strip() or lines[j_peek].lstrip(" ").startswith("#")):
                j_peek += 1
            if j_peek < n and lines[j_peek].startswith(" "):
                first_ls = lines[j_peek].lstrip(" ")
                is_nested_key = bool(_YAML_KEY_LINE_RE.match(first_ls)) or bool(
                    first_ls.startswith(("{", "[")) and re.search(r"[\]}][ \t]*:(?:[ \t]|$)", first_ls)
                )
                if not is_nested_key and (first_ls.startswith(('"', "'", "{", "[")) or _YAML_BLOCK_HEADER_RE.match(first_ls)):
                    val_raw = first_ls
                    i = j_peek

        bm = _YAML_BLOCK_HEADER_RE.match(val_raw)
        if not bm and val_raw.startswith(("|", ">")):
            errors.append(f"Invalid block scalar header {val_raw!r} for key {key!r} (line {lineno})")
            i += 1
            continue
        if bm:
            style = bm.group("style")
            chomp = bm.group("chomp1") or bm.group("chomp2") or ""
            ind_s = bm.group("indent1") or bm.group("indent2")
            explicit_indent = int(ind_s) if ind_s else None
            auto_indent: int | None = None
            block_lines: list[str] = []
            i += 1
            while i < n:
                nxt = lines[i]
                if nxt == "" or nxt.strip() == "":
                    block_lines.append("")
                    i += 1
                    continue
                if nxt.startswith("\t"):
                    errors.append(f"Tab indentation is forbidden in YAML frontmatter (line {i + 2})")
                    block_lines.append(nxt.lstrip("\t"))
                    i += 1
                    continue
                if nxt.startswith(" "):
                    lead = len(nxt) - len(nxt.lstrip(" "))
                    if explicit_indent is not None:
                        if lead < explicit_indent:
                            errors.append(
                                f"Under-indented line in explicit block scalar for {key!r} (expected >= {explicit_indent} spaces, line {i + 2})"
                            )
                    else:
                        if auto_indent is None:
                            auto_indent = lead
                        elif lead < auto_indent:
                            errors.append(
                                f"Under-indented line in block scalar for {key!r} (expected >= {auto_indent} spaces, line {i + 2})"
                            )
                    block_lines.append(nxt)
                    i += 1
                    continue
                break
            if not is_dup_key:
                mapping[key] = _assemble_block_scalar(block_lines, style, chomp, explicit_indent)
            continue

        if val_raw.startswith('"') or val_raw.startswith("'"):
            qchar = val_raw[0]
            q_parts = [val_raw]
            parse_fn = _parse_yaml_double_quoted if qchar == '"' else _parse_yaml_single_quoted
            q_open = _advance_yaml_quote_state(val_raw, qchar, 1)
            i += 1
            while q_open is not None and i < n:
                nxt = lines[i]
                q_parts.append(nxt)
                q_open = _advance_yaml_quote_state(nxt, q_open, 0)
                i += 1
            parsed_val, qerr = parse_fn("\n".join(q_parts))
            if qerr:
                errors.append(f"Key {key!r} (line {lineno}): {qerr}")
            if not is_dup_key:
                mapping[key] = parsed_val
            continue

        if val_raw.startswith(("{", "[")):
            f_parts = [val_raw]
            fq, fd, f_can_q = _advance_yaml_flow_and_quote_state(val_raw, None, 0, 0, True)
            i += 1
            while (fq is not None or fd > 0) and i < n:
                nxt = lines[i]
                f_parts.append(nxt)
                fq, fd, f_can_q = _advance_yaml_flow_and_quote_state(nxt, fq, fd, 0, f_can_q)
                i += 1
            flow_text = "\n".join(f_parts).strip()
            if val_raw.startswith("{"):
                _, ferrs = _parse_flow_mapping(flow_text)
                for fe in ferrs:
                    errors.append(f"Key {key!r} (line {lineno}): {fe}")
            else:
                for fe in _validate_flow_sequence(flow_text):
                    errors.append(f"Key {key!r} (line {lineno}): {fe}")
            if not is_dup_key:
                # Strip any trailing `# comment` outside quotes/brackets
                clean_chars: list[str] = []
                cq: str | None = None
                ci = 0
                while ci < len(flow_text):
                    cc = flow_text[ci]
                    if cq == '"':
                        clean_chars.append(cc)
                        if cc == "\\" and ci + 1 < len(flow_text):
                            clean_chars.append(flow_text[ci + 1])
                            ci += 2
                            continue
                        if cc == '"':
                            cq = None
                    elif cq == "'":
                        clean_chars.append(cc)
                        if cc == "'" and ci + 1 < len(flow_text) and flow_text[ci + 1] == "'":
                            clean_chars.append("'")
                            ci += 2
                            continue
                        if cc == "'":
                            cq = None
                    else:
                        if cc == "#" and (ci == 0 or flow_text[ci - 1] in (" ", "\t", "\n", "\r")):
                            nl_i = flow_text.find("\n", ci)
                            if nl_i == -1:
                                break
                            clean_chars.append("\n")
                            ci = nl_i + 1
                            continue
                        if cc in ('"', "'") and _is_flow_quote_start(flow_text, ci):
                            cq = cc
                        clean_chars.append(cc)
                    ci += 1
                mapping[key] = "".join(clean_chars).strip()
            continue

        if val_raw == "" or val_raw.startswith("#"):
            # Empty scalar (or inline comment after colon) with optional indented or indentless sequence items
            cont_lines: list[str] = []
            sub_q: str | None = None
            sub_flow_depth = 0
            sub_flow_can_q = True
            sub_block_scalar = False
            sub_pending = False
            i += 1
            while i < n:
                nxt = lines[i]
                if sub_q is not None or sub_flow_depth > 0:
                    cont_lines.append(nxt.strip())
                    if sub_flow_depth > 0:
                        sub_q, sub_flow_depth, sub_flow_can_q = _advance_yaml_flow_and_quote_state(
                            nxt, sub_q, sub_flow_depth, 0, sub_flow_can_q
                        )
                    else:
                        sub_q = _advance_yaml_quote_state(nxt, sub_q, 0)
                    i += 1
                    continue
                if sub_block_scalar:
                    if nxt == "" or nxt.startswith((" ", "\t")):
                        cont_lines.append(nxt.strip())
                        i += 1
                        continue
                    sub_block_scalar = False
                if not nxt.strip():
                    cont_lines.append("")
                    i += 1
                    continue
                if nxt.startswith("\t"):
                    errors.append(f"Tab indentation is forbidden in YAML frontmatter (line {i + 2})")
                    cont_lines.append(nxt.strip())
                    i += 1
                    continue
                if nxt.startswith(" ") or re.match(r"^-[ \t]+", nxt):
                    if nxt.lstrip(" ").startswith("#"):
                        i += 1
                        continue
                    ls_n = nxt.lstrip(" ")
                    sub_v = ""
                    next_sub_pending = False
                    if ls_n.startswith(("- ", "-\t")):
                        sub_v = ls_n[1:].lstrip(" \t")
                    else:
                        m_sn = _YAML_KEY_LINE_RE.match(ls_n)
                        if m_sn:
                            _, sub_v, _ = _extract_yaml_key_and_val(m_sn)
                            if sub_v == "" or sub_v.startswith("#"):
                                next_sub_pending = True
                        elif sub_pending:
                            sub_v = ls_n
                    sub_pending = next_sub_pending
                    if _YAML_BLOCK_HEADER_RE.match(sub_v):
                        sub_block_scalar = True
                    elif sub_v.startswith(('"', "'")):
                        sub_q = _advance_yaml_quote_state(sub_v, sub_v[0], 1)
                    elif sub_v.startswith(("{", "[")):
                        sub_q, sub_flow_depth, sub_flow_can_q = _advance_yaml_flow_and_quote_state(sub_v, None, 0, 0, True)
                    cont_lines.append(nxt.strip())
                    i += 1
                    continue
                break
            while cont_lines and cont_lines[-1] == "":
                cont_lines.pop()
            if not is_dup_key:
                mapping[key] = " ".join(p for p in cont_lines if p)
            continue

        # Plain scalar (possibly multiline indented continuation; preserve blank lines as \n)
        plain_out: list[str] = [re.sub(r"[ \t]+#.*$", "", val_raw).strip()]
        i += 1
        while i < n:
            nxt = lines[i]
            if not nxt.strip():
                j = i
                blanks = 0
                while j < n and (not lines[j].strip() or lines[j].lstrip(" ").startswith("#")):
                    if not lines[j].strip():
                        blanks += 1
                    j += 1
                if j < n and lines[j].startswith(" ") and not lines[j].lstrip(" ").startswith("#"):
                    if blanks:
                        plain_out.append("\n" * blanks)
                    i = j
                    continue
                break
            if nxt.lstrip(" ").startswith("#"):
                i += 1
                continue
            if nxt.startswith("\t"):
                errors.append(f"Tab indentation is forbidden in YAML frontmatter (line {i + 2})")
                seg_txt = re.sub(r"[ \t]+#.*$", "", nxt.strip()).strip()
                if seg_txt:
                    if plain_out and not plain_out[-1].endswith("\n"):
                        plain_out.append(" ")
                    plain_out.append(seg_txt)
                i += 1
                continue
            if nxt.startswith(" "):
                if nxt.lstrip(" ").startswith("#"):
                    i += 1
                    continue
                seg_txt = re.sub(r"[ \t]+#.*$", "", nxt.strip()).strip()
                if seg_txt:
                    if plain_out and not plain_out[-1].endswith("\n"):
                        plain_out.append(" ")
                    plain_out.append(seg_txt)
                i += 1
                continue
            break
        if not is_dup_key:
            plain_val = "".join(plain_out)
            if ": " in plain_val or ":\t" in plain_val or plain_val.endswith(":"):
                errors.append(f"Key {key!r} (line {lineno}): Unquoted ':' in plain scalar value")
            mapping[key] = plain_val

    return mapping, fm_len, errors


def parse_frontmatter(text: str) -> tuple[str, str, int]:
    mapping, fm_len, _ = parse_frontmatter_mapping(text)
    return mapping.get("name", ""), mapping.get("description", ""), fm_len


_TOKEN_CHUNK_RE = re.compile(
    r"[A-Za-z0-9_]+|\r\n|[\r\n]|[ \t]+|[\u2e80-\U0010ffff]+|[\x80-\u2e7f]+|[\x21-\x2f\x3a-\x40\x5b-\x5e\x60\x7b-\x7e]+|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]+"
)
VALID_TOKEN_MODES = {"content_aware", "simple"}


def estimate_tokens(text: str, mode: str = "content_aware") -> int:
    if mode not in VALID_TOKEN_MODES:
        raise ValueError(f"Invalid token mode: {mode!r} (expected one of {sorted(VALID_TOKEN_MODES)})")
    if not text:
        return 0
    if mode == "simple":
        return math.ceil(len(text) / 4)
    # Exact integer arithmetic in hundredths of a token to avoid IEEE-754 float ceil drift
    hundredths = 0
    for m in _TOKEN_CHUNK_RE.finditer(text):
        tok = m.group(0)
        ch0 = tok[0]
        cp = ord(ch0)
        if cp >= 0x2E80:
            hundredths += 100 * len(tok)
        elif cp >= 0x80:
            hundredths += 50 * len(tok)
        elif ch0 in "\r\n":
            hundredths += 50  # CRLF counts as 1 newline (0.50 tokens), same as LF
        elif ch0 in " \t":
            hundredths += 25 * len(tok)
        elif ch0.isalnum() or ch0 == "_":
            hundredths += 25 * len(tok)
        elif cp < 0x20 or cp == 0x7F:
            hundredths += 50 * len(tok)
        else:
            hundredths += 45 * len(tok)
    return max(1, (hundredths + 99) // 100)


def text_metrics(text: str, token_mode: str = "content_aware") -> dict[str, int]:
    chars = len(text)
    words = len(text.split())
    return {"chars": chars, "words": words, "est_tokens": estimate_tokens(text, mode=token_mode)}


def _author_text(author: Any) -> str:
    if isinstance(author, str):
        return author.strip()
    if isinstance(author, dict):
        return " ".join(str(v).strip() for v in author.values() if v is not None and str(v).strip())
    return ""


def scan_inventory(
    home: Path,
    owners: list[str],
    token_mode: str = "content_aware",
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    owners = [o.strip().lower() for o in (owners or []) if o and o.strip()]
    roots = get_candidate_roots(home)
    cfg_plugins: dict[str, Any] = {}
    if roots["config_json"].is_file():
        try:
            cfg = read_json_object(roots["config_json"])
            if isinstance(cfg.get("plugins"), dict):
                cfg_plugins = cfg["plugins"]
        except Exception as exc:
            print(f"WARN: failed to parse {roots['config_json']}: {exc}", file=sys.stderr)

    skills: list[dict[str, Any]] = []
    plugins: list[dict[str, Any]] = []
    plugin_errors: list[dict[str, str]] = []
    stray_items: list[str] = []
    budget_entries: list[dict[str, Any]] = []
    seen_slugs: set[str] = set()
    seen_skill_dirs: set[str] = set()

    def make_slug(base: str, prefix: str | None) -> str:
        cand = f"{prefix}--{base}" if prefix else base
        if cand not in seen_slugs:
            seen_slugs.add(cand)
            return cand
        idx = 2
        while f"{cand}-{idx}" in seen_slugs:
            idx += 1
        seen_slugs.add(f"{cand}-{idx}")
        return f"{cand}-{idx}"

    def scan_skills_root(root: Path, ownership: str, enabled: bool, plugin_name: str | None) -> int:
        if is_link_or_junction(root) or not root.is_dir():
            return 0
        count = 0
        top_skill_md = root / "SKILL.md"
        has_top_level = (
            plugin_name is not None
            and not is_link_or_junction(top_skill_md)
            and top_skill_md.is_file()
        )
        if has_top_level:
            raw = top_skill_md.read_text(encoding="utf-8-sig", errors="replace")
            fm_name, fm_desc, fm_len = parse_frontmatter(raw)
            body_text = raw[fm_len:]
            slug = make_slug(fm_name or plugin_name, plugin_name)
            skills.append(
                {
                    "slug": slug,
                    "name": fm_name or plugin_name,
                    "folder": "skills",
                    "path": str(top_skill_md),
                    "ownership": ownership,
                    "enabled": enabled,
                    "plugin": plugin_name,
                    "top_level": True,
                }
            )
            fm_text = f"{fm_name or plugin_name}: {fm_desc}"
            budget_entries.append(
                {
                    "slug": slug,
                    "kind": "skill",
                    "ownership": ownership,
                    "enabled": enabled,
                    "frontmatter": text_metrics(fm_text, token_mode=token_mode),
                    "body": text_metrics(body_text, token_mode=token_mode),
                }
            )
            count += 1

        for item in sorted(root.iterdir(), key=lambda p: p.name.lower()):
            if has_top_level and item == top_skill_md:
                continue
            if item.is_file():
                stray_items.append(str(item))
                continue
            if is_link_or_junction(item):
                try:
                    resolved_item = item.resolve(strict=True)
                except (OSError, RuntimeError):
                    stray_items.append(str(item))
                    continue
                if not resolved_item.is_dir():
                    stray_items.append(str(item))
                    continue
            else:
                if not item.is_dir():
                    continue
                try:
                    resolved_item = item.resolve(strict=True)
                except (OSError, RuntimeError):
                    stray_items.append(str(item))
                    continue
            dir_key = os.path.normcase(str(resolved_item))
            if dir_key in seen_skill_dirs:
                continue
            resolved_skill_md = resolved_item / "SKILL.md"
            if is_link_or_junction(resolved_skill_md) or not resolved_skill_md.is_file():
                if has_top_level and not is_link_or_junction(item) and item.name.lower() in SKILL_COMPANION_DIRS:
                    continue
                stray_items.append(str(item))
                continue
            seen_skill_dirs.add(dir_key)
            skill_md = item / "SKILL.md"
            raw = resolved_skill_md.read_text(encoding="utf-8-sig", errors="replace")
            fm_name, fm_desc, fm_len = parse_frontmatter(raw)
            body_text = raw[fm_len:]
            slug = make_slug(item.name, plugin_name)
            skills.append(
                {
                    "slug": slug,
                    "name": fm_name or item.name,
                    "folder": item.name,
                    "path": str(skill_md),
                    "ownership": ownership,
                    "enabled": enabled,
                    "plugin": plugin_name,
                }
            )
            fm_text = f"{fm_name or item.name}: {fm_desc}"
            budget_entries.append(
                {
                    "slug": slug,
                    "kind": "skill",
                    "ownership": ownership,
                    "enabled": enabled,
                    "frontmatter": text_metrics(fm_text, token_mode=token_mode),
                    "body": text_metrics(body_text, token_mode=token_mode),
                }
            )
            count += 1
        return count

    scan_skills_root(roots["agents_skills"], "OWNED", True, None)
    scan_skills_root(roots["config_skills"], "OWNED", True, None)
    scan_skills_root(roots["builtin_skills"], "BUILTIN", True, None)

    plugin_dirs_on_disk: set[str] = set()
    if roots["config_plugins"].is_dir():
        for pdir in sorted(roots["config_plugins"].iterdir(), key=lambda p: p.name.lower()):
            if is_link_or_junction(pdir) or not pdir.is_dir():
                stray_items.append(str(pdir))
                continue
            pname = pdir.name
            plugin_dirs_on_disk.add(pname)
            p_cfg = cfg_plugins.get(pname, {}) if isinstance(cfg_plugins.get(pname), dict) else {}

            pmeta: dict[str, Any] = {}
            parse_err: str | None = None
            pj = pdir / "plugin.json"
            if pj.is_file():
                try:
                    pmeta = read_json_object(pj)
                except Exception as exc:
                    parse_err = str(exc)
                    print(f"ERROR: malformed plugin.json in {pj}: {exc}", file=sys.stderr)
                    plugin_errors.append({"plugin": pname, "path": str(pj), "error": parse_err})

            if isinstance(p_cfg.get("enabled"), bool):
                enabled = p_cfg["enabled"]
            else:
                enabled = not bool(pmeta.get("disabled", False))

            if "installedFrom" in p_cfg:
                ownership = "MARKETPLACE"
            elif parse_err is not None:
                ownership = "UNKNOWN"
            else:
                ownership = "OWNED"
                atext = _author_text(pmeta.get("author"))
                if atext:
                    alower = atext.lower()
                    if not any(re.search(rf"\b{re.escape(o)}\b", alower) for o in owners):
                        ownership = "THIRD_PARTY_LOCAL"

            scount = scan_skills_root(pdir / "skills", ownership, enabled, pname)
            rules_dir = pdir / "rules"
            if rules_dir.is_dir() and not is_link_or_junction(rules_dir):
                for rf in sorted(rules_dir.glob("*.md"), key=lambda p: p.name.lower()):
                    if is_link_or_junction(rf) or not rf.is_file():
                        continue
                    raw = rf.read_text(encoding="utf-8-sig", errors="replace")
                    m = text_metrics(raw, token_mode=token_mode)
                    rf_map, _, _ = parse_frontmatter_mapping(raw)
                    is_always_on = (
                        rf.name.upper() in ("AGENTS.MD", "GEMINI.MD")
                        or rf_map.get("trigger") == "always_on"
                    )
                    rkind = "always_on_rule" if is_always_on else "conditional_rule"
                    budget_entries.append(
                        {
                            "slug": f"rule--{pname}--{rf.stem}",
                            "kind": rkind,
                            "ownership": ownership,
                            "enabled": enabled,
                            "frontmatter": m,
                            "body": m,
                        }
                    )
            p_entry: dict[str, Any] = {
                "name": pname,
                "path": str(pdir),
                "ownership": ownership,
                "enabled": enabled,
                "skill_count": scount,
            }
            if parse_err:
                p_entry["parse_error"] = parse_err
            plugins.append(p_entry)

    orphaned_keys = sorted(k for k in cfg_plugins.keys() if k not in plugin_dirs_on_disk)

    for key in ("gemini_md", "agents_md"):
        if roots[key].is_file():
            raw = roots[key].read_text(encoding="utf-8", errors="replace")
            m = text_metrics(raw, token_mode=token_mode)
            budget_entries.append(
                {"slug": key, "kind": "always_on_rule", "ownership": "OWNED", "enabled": True, "frontmatter": m, "body": m}
            )
    if roots["config_rules"].is_dir() and not is_link_or_junction(roots["config_rules"]):
        for rf in sorted(roots["config_rules"].glob("*.md")):
            if is_link_or_junction(rf):
                continue
            raw = rf.read_text(encoding="utf-8-sig", errors="replace")
            m = text_metrics(raw, token_mode=token_mode)
            rf_map, _, _ = parse_frontmatter_mapping(raw)
            is_always_on = rf_map.get("trigger") == "always_on"
            rkind = "always_on_rule" if is_always_on else "conditional_rule"
            budget_entries.append(
                {"slug": f"rule--{rf.stem}", "kind": rkind, "ownership": "OWNED", "enabled": True, "frontmatter": m, "body": m}
            )

    plugins_by_len = sorted(plugins, key=lambda p: len(p["name"]), reverse=True)
    if roots["agy_mcp_dir"].is_dir() and not is_link_or_junction(roots["agy_mcp_dir"]):
        for sdir in sorted(roots["agy_mcp_dir"].iterdir(), key=lambda p: p.name.lower()):
            if is_link_or_junction(sdir) or not sdir.is_dir():
                continue
            mcp_ownership = "OWNED"
            mcp_enabled = True
            for p in plugins_by_len:
                if sdir.name.startswith(f"{p['name']}_"):
                    mcp_ownership = p["ownership"]
                    mcp_enabled = p["enabled"]
                    break
            parts: list[str] = []
            tool_count = 0
            for tf in sorted(sdir.glob("*.json"), key=lambda p: p.name.lower()):
                parts.append(tf.read_text(encoding="utf-8", errors="replace"))
                tool_count += 1
            inst = sdir / "instructions.md"
            if inst.is_file():
                parts.append(inst.read_text(encoding="utf-8", errors="replace"))
            combined = "\n".join(parts)
            metrics = text_metrics(combined, token_mode=token_mode)
            budget_entries.append(
                {
                    "slug": f"mcp--{sdir.name}",
                    "kind": "mcp_schema",
                    "ownership": mcp_ownership,
                    "enabled": mcp_enabled,
                    "tool_count": tool_count,
                    "frontmatter": metrics,
                    "body": metrics,
                }
            )

    inv = {
        "os": platform.system(),
        "target": "machine",
        "roots_scanned": [str(p) for p in roots.values() if p.exists()],
        "skills": skills,
        "plugins": plugins,
        "plugin_errors": plugin_errors,
        "stray_items": sorted(stray_items),
        "orphaned_config_keys": orphaned_keys,
    }
    return inv, budget_entries


def resolve_target(inv: dict[str, Any], target_spec: str) -> dict[str, Any]:
    kind, ident = parse_target_spec(target_spec)
    plugins_list = inv.get("plugins")
    skills_list = inv.get("skills")
    if not isinstance(plugins_list, list) or not isinstance(skills_list, list):
        raise ValueError("Malformed inventory.json: missing 'plugins' or 'skills' list")
    if kind == "plugin":
        matches = [p for p in plugins_list if isinstance(p, dict) and p.get("name") == ident]
        if not matches:
            avail = [p["name"] for p in plugins_list if isinstance(p, dict) and "name" in p]
            raise LookupError(f"Plugin {ident!r} not found. Available: {avail}")
        if len(matches) > 1:
            raise LookupError(f"Ambiguous plugin {ident!r}: duplicate entries in inventory")
        plugin = matches[0]
        if not isinstance(plugin.get("path"), str) or not plugin["path"].strip():
            raise ValueError(f"Malformed inventory.json: plugin {ident!r} missing 'path'")
        pskills = [s for s in skills_list if isinstance(s, dict) and s.get("plugin") == plugin["name"]]
        return {
            "kind": "plugin",
            "spec": f"plugin:{plugin['name']}",
            "root_path": Path(plugin["path"]),
            "plugin": plugin,
            "skills": pskills,
        }

    # kind == "skill": match by slug first, then exact name
    slug_matches = [s for s in skills_list if isinstance(s, dict) and s.get("slug") == ident]
    if len(slug_matches) > 1:
        raise LookupError(f"Ambiguous skill slug {ident!r}: duplicate entries in inventory")
    if len(slug_matches) == 1:
        s = slug_matches[0]
        if not isinstance(s.get("path"), str) or not s["path"].strip():
            raise ValueError(f"Malformed inventory.json: skill {ident!r} missing 'path'")
        return {
            "kind": "skill",
            "spec": f"skill:{s['slug']}",
            "root_path": Path(s["path"]).parent,
            "plugin": None,
            "skills": [s],
        }
    name_matches = [s for s in skills_list if isinstance(s, dict) and (s.get("name") == ident or s.get("folder") == ident)]
    if len(name_matches) == 1:
        s = name_matches[0]
        if not isinstance(s.get("slug"), str) or not s["slug"].strip() or not isinstance(s.get("path"), str) or not s["path"].strip():
            raise ValueError(f"Malformed inventory.json: skill {ident!r} missing 'slug' or 'path'")
        return {
            "kind": "skill",
            "spec": f"skill:{s['slug']}",
            "root_path": Path(s["path"]).parent,
            "plugin": None,
            "skills": [s],
        }
    if len(name_matches) > 1:
        if any(not isinstance(s.get("slug"), str) or not s["slug"].strip() for s in name_matches):
            raise ValueError(f"Malformed inventory.json: ambiguous skill {ident!r} has entry missing 'slug'")
        cands = [s["slug"] for s in name_matches]
        raise LookupError(f"Ambiguous skill {ident!r}; disambiguate with slug: {cands}")
    raise LookupError(f"Skill {ident!r} not found in inventory")


def _read_link_target(path: Path) -> str:
    if not path.is_symlink():
        return "<junction>"
    try:
        return os.readlink(path)
    except OSError as exc:
        return f"<unreadable-symlink: {exc}>"


def collect_hashes(
    roots: list[Path],
    target_label: str = "machine",
    follow_root_links: bool = False,
) -> dict[str, Any]:
    files: dict[str, str] = {}
    symlinks: dict[str, str] = {}
    skipped_dirs: list[str] = []
    visited_dirs: set[str] = set()

    def _walk_dir(start_dir: Path, follow_skill_dir_links: bool) -> None:
        try:
            resolved_start = start_dir.resolve(strict=True)
        except (OSError, RuntimeError):
            return
        start_key = os.path.normcase(str(resolved_start))
        if start_key in visited_dirs:
            return
        visited_dirs.add(start_key)

        for dirpath, dirnames, filenames in os.walk(resolved_start, followlinks=False):
            dp = Path(dirpath)
            kept: list[str] = []
            for d in sorted(dirnames):
                full_d = dp / d
                if d in SKIP_DIRS:
                    skipped_dirs.append(str(full_d))
                elif is_link_or_junction(full_d):
                    symlinks[str(full_d)] = _read_link_target(full_d)
                    if follow_skill_dir_links and dp.name == "skills":
                        try:
                            target_d = full_d.resolve(strict=True)
                        except (OSError, RuntimeError):
                            continue
                        if target_d.is_dir():
                            _walk_dir(target_d, follow_skill_dir_links=False)
                else:
                    try:
                        d_key = os.path.normcase(str(full_d.resolve(strict=True)))
                    except (OSError, RuntimeError):
                        continue
                    if d_key not in visited_dirs:
                        visited_dirs.add(d_key)
                        kept.append(d)
            dirnames[:] = kept

            for fn in sorted(filenames):
                fp = dp / fn
                if is_link_or_junction(fp):
                    symlinks[str(fp)] = _read_link_target(fp)
                else:
                    try:
                        files[str(fp)] = sha256_file(fp)
                    except OSError as exc:
                        files[str(fp)] = f"<read-error: {exc}>"

    for root in roots:
        if is_link_or_junction(root):
            symlinks[str(root)] = _read_link_target(root)
            if follow_root_links:
                try:
                    resolved_root = root.resolve(strict=True)
                except (OSError, RuntimeError):
                    continue
                if resolved_root.is_dir():
                    _walk_dir(resolved_root, follow_skill_dir_links=False)
            continue
        if not root.exists():
            continue
        if root.is_file():
            try:
                files[str(root)] = sha256_file(root)
            except OSError as exc:
                files[str(root)] = f"<read-error: {exc}>"
            continue

        _walk_dir(
            root,
            follow_skill_dir_links=(target_label == "machine" or target_label.startswith("plugin:")),
        )

    return {
        "os": platform.system(),
        "target": target_label,
        "file_count": len(files),
        "files": files,
        "symlinks": symlinks,
        "skipped_dirs": sorted(skipped_dirs),
    }


def _diff_snapshots(pre: dict[str, Any], post: dict[str, Any]) -> dict[str, Any]:
    pre_target = pre.get("target", "machine")
    post_target = post.get("target", "machine")
    if pre_target != post_target:
        raise ValueError(f"snapshot target mismatch: pre={pre_target!r} vs post={post_target!r}")

    for label, snap in (("pre", pre), ("post", post)):
        if (
            "files" not in snap
            or "symlinks" not in snap
            or "skipped_dirs" not in snap
            or not isinstance(snap["files"], dict)
            or not isinstance(snap["symlinks"], dict)
            or not isinstance(snap["skipped_dirs"], list)
        ):
            raise ValueError(
                f"malformed {label} snapshot structure (expected dict files/symlinks and list skipped_dirs)"
            )

    pre_files_raw = pre.get("files", {})
    post_files_raw = post.get("files", {})
    pre_links_raw = pre.get("symlinks", {})
    post_links_raw = post.get("symlinks", {})
    pre_skipped_raw = pre.get("skipped_dirs", [])
    post_skipped_raw = post.get("skipped_dirs", [])

    norm = os.path.normcase if (pre.get("os") == "Windows" or post.get("os") == "Windows") else (lambda s: s)

    def _norm_map(d: dict[str, Any]) -> dict[str, tuple[str, str]]:
        return {norm(str(k)): (str(k), str(v)) for k, v in d.items()}

    pre_files_m = _norm_map(pre_files_raw)
    post_files_m = _norm_map(post_files_raw)
    added = sorted(post_files_m[k][0] for k in set(post_files_m) - set(pre_files_m))
    deleted = sorted(pre_files_m[k][0] for k in set(pre_files_m) - set(post_files_m))
    modified = sorted(
        post_files_m[k][0]
        for k in set(pre_files_m) & set(post_files_m)
        if pre_files_m[k][1] != post_files_m[k][1]
    )

    pre_links_m = _norm_map(pre_links_raw)
    post_links_m = _norm_map(post_links_raw)
    links_added = sorted(post_links_m[k][0] for k in set(post_links_m) - set(pre_links_m))
    links_deleted = sorted(pre_links_m[k][0] for k in set(pre_links_m) - set(post_links_m))
    links_changed = sorted(
        post_links_m[k][0]
        for k in set(pre_links_m) & set(post_links_m)
        if pre_links_m[k][1] != post_links_m[k][1]
    )

    pre_skipped_m = {norm(str(s)): str(s) for s in pre_skipped_raw}
    post_skipped_m = {norm(str(s)): str(s) for s in post_skipped_raw}
    skipped_added = sorted(post_skipped_m[k] for k in set(post_skipped_m) - set(pre_skipped_m))
    skipped_deleted = sorted(pre_skipped_m[k] for k in set(pre_skipped_m) - set(post_skipped_m))

    has_diff = any(
        (added, deleted, modified, links_added, links_deleted, links_changed, skipped_added, skipped_deleted)
    )
    return {
        "status": "PASS" if not has_diff else "INTEGRITY_FAILED",
        "target": post_target,
        "added": added,
        "deleted": deleted,
        "modified": modified,
        "symlinks_added": links_added,
        "symlinks_deleted": links_deleted,
        "symlinks_changed": links_changed,
        "skipped_dirs_added": skipped_added,
        "skipped_dirs_deleted": skipped_deleted,
    }


def cmd_snapshot(args: argparse.Namespace) -> int:
    home = Path(args.home).expanduser() if args.home else Path.home()
    target_label = "machine"
    follow_root_links = False
    if args.target is not None and args.target.strip().lower() != "machine":
        inv, _ = scan_inventory(home, [])
        try:
            resolved = resolve_target(inv, args.target)
        except (ValueError, LookupError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        root_path: Path = resolved["root_path"]
        if is_link_or_junction(root_path):
            try:
                resolved_root = root_path.resolve(strict=True)
            except (OSError, RuntimeError) as exc:
                print(f"ERROR: target root {root_path} is a broken symlink/junction: {exc}", file=sys.stderr)
                return 2
            if not resolved_root.is_dir():
                print(f"ERROR: target root {root_path} resolves to non-directory {resolved_root}", file=sys.stderr)
                return 2
            follow_root_links = True
        roots = [root_path]
        target_label = resolved["spec"]
    else:
        roots = list(get_candidate_roots(home).values())

    snap = collect_hashes(roots, target_label=target_label, follow_root_links=follow_root_links)

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(snap, indent=2, sort_keys=True), encoding="utf-8")

    if args.diff:
        pre_path = Path(args.diff)
        if not pre_path.is_file():
            print(f"ERROR: --diff file not found: {pre_path}", file=sys.stderr)
            return 2
        try:
            pre = read_json_object(pre_path)
        except Exception as exc:
            print(f"ERROR: failed to parse --diff JSON {pre_path}: {exc}", file=sys.stderr)
            return 2
        try:
            report = _diff_snapshots(pre, snap)
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(report, indent=2))
        return 0 if report["status"] == "PASS" else 1

    print(
        f"Snapshot written: {out_path} (target={target_label}, {snap['file_count']} files, "
        f"{len(snap['symlinks'])} symlinks, {len(snap['skipped_dirs'])} skipped dirs)"
    )
    return 0


def cmd_inventory(args: argparse.Namespace) -> int:
    home = Path(args.home).expanduser() if args.home else Path.home()
    owners = [o.strip().lower() for o in (args.owner or []) if o and o.strip()]
    token_mode = getattr(args, "token_mode", "content_aware")
    inv, budget_entries = scan_inventory(home, owners, token_mode=token_mode)

    if args.target is not None and args.target.strip().lower() != "machine":
        try:
            resolved = resolve_target(inv, args.target)
        except (ValueError, LookupError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        inv["target"] = resolved["spec"]
        inv["target_skill_slugs"] = [s["slug"] for s in resolved["skills"]]
        inv["target_plugin"] = resolved["plugin"]["name"] if resolved["plugin"] else None

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(inv, indent=2), encoding="utf-8")

    if args.budget_out:
        always_on_tokens = sum(
            e["frontmatter"]["est_tokens"] for e in budget_entries if e["kind"] == "always_on_rule" and e["enabled"]
        )
        cond_rule_tokens = sum(
            e["frontmatter"]["est_tokens"] for e in budget_entries if e["kind"] == "conditional_rule" and e["enabled"]
        )
        disabled_rules_tokens = sum(
            e["frontmatter"]["est_tokens"]
            for e in budget_entries
            if e["kind"] in ("always_on_rule", "conditional_rule") and not e["enabled"]
        )
        enabled_skill_tokens = sum(
            e["frontmatter"]["est_tokens"] for e in budget_entries if e["kind"] == "skill" and e["enabled"]
        )
        disabled_skill_tokens = sum(
            e["frontmatter"]["est_tokens"] for e in budget_entries if e["kind"] == "skill" and not e["enabled"]
        )
        mcp_schema_tokens = sum(
            e["frontmatter"]["est_tokens"] for e in budget_entries if e["kind"] == "mcp_schema" and e["enabled"]
        )
        disabled_mcp_schema_tokens = sum(
            e["frontmatter"]["est_tokens"] for e in budget_entries if e["kind"] == "mcp_schema" and not e["enabled"]
        )
        budget = {
            "formula": "content_aware_stdlib_v1" if token_mode == "content_aware" else "est_tokens = ceil(chars / 4)",
            "token_mode": token_mode,
            "always_on_rules_est_tokens": always_on_tokens,
            "conditional_rules_est_tokens": cond_rule_tokens,
            "disabled_rules_est_tokens": disabled_rules_tokens,
            "enabled_skill_frontmatter_est_tokens": enabled_skill_tokens,
            "disabled_skill_frontmatter_est_tokens": disabled_skill_tokens,
            "mcp_schema_est_tokens": mcp_schema_tokens,
            "disabled_mcp_schema_est_tokens": disabled_mcp_schema_tokens,
            "entries": budget_entries,
        }
        bpath = Path(args.budget_out)
        bpath.parent.mkdir(parents=True, exist_ok=True)
        bpath.write_text(json.dumps(budget, indent=2), encoding="utf-8")

    non_builtin = sum(1 for s in inv["skills"] if s["ownership"] != "BUILTIN")
    print(
        f"Inventory written: {out_path} (target={inv['target']}, {non_builtin} non-builtin skills, "
        f"{len(inv['skills']) - non_builtin} builtins, {len(inv['plugins'])} plugins, "
        f"{len(inv['plugin_errors'])} plugin errors, {len(inv['stray_items'])} stray, "
        f"{len(inv['orphaned_config_keys'])} orphaned keys)"
    )
    return 0


def _strip_code_spans(md_text: str) -> str:
    return HTML_COMMENT_RE.sub("", INLINE_CODE_RE.sub("", FENCED_CODE_RE.sub("", md_text)))


NPM_VALUE_TAKING_FLAGS = {
    "--prefix", "--cache", "--cache-dir", "--registry", "--loglevel",
    "--call", "-c", "--node-options",
}
PY_VALUE_TAKING_FLAGS = {
    "--python", "--with", "-w", "--with-requirements", "--index-url", "--extra-index-url",
    "--cache-dir", "-f", "--find-links",
}
VALUE_TAKING_FLAGS = NPM_VALUE_TAKING_FLAGS | PY_VALUE_TAKING_FLAGS
PKG_SPEC_FLAGS = {"-p", "--package", "--from", "--spec"}


def _extract_pkg_specs(
    args: list[Any],
    *,
    include_with: bool = False,
    allow_short_p: bool = True,
    runner_kind: str = "npm",
) -> list[str]:
    str_args = [a for a in args if isinstance(a, str)]
    opt_args = str_args[: str_args.index("--")] if "--" in str_args else str_args
    explicit: list[str] = []
    main_flags = set(PKG_SPEC_FLAGS) if allow_short_p else (set(PKG_SPEC_FLAGS) - {"-p"})
    flag_set = set(main_flags)
    prefix_set = [f"{f}=" for f in sorted(main_flags)]
    val_only_flags = set(PY_VALUE_TAKING_FLAGS if runner_kind == "py" else NPM_VALUE_TAKING_FLAGS)
    if not allow_short_p:
        val_only_flags.add("-p")
    if include_with:
        flag_set.update({"--with", "-w"})
        prefix_set.extend(["--with=", "-w="])
    has_main_flag = False
    i = 0
    while i < len(opt_args):
        a = opt_args[i]
        if a in flag_set and i + 1 < len(opt_args):
            val = opt_args[i + 1].strip()
            if val:
                explicit.append(val)
                if a in main_flags:
                    has_main_flag = True
            i += 2
            continue
        if a in val_only_flags and a not in flag_set:
            i += 2
            continue
        if allow_short_p and a.startswith("-p") and len(a) > 2 and not a.startswith(("--", "-p=")):
            val = _unquote_shell_token(a[2:].strip()).strip()
            if val:
                explicit.append(val)
                has_main_flag = True
            i += 1
            continue
        if include_with and a.startswith("-w") and len(a) > 2 and not a.startswith(("--", "-w=")):
            val = _unquote_shell_token(a[2:].strip()).strip()
            if val:
                explicit.append(val)
            i += 1
            continue
        matched_pf = False
        for pf in prefix_set:
            if a.startswith(pf):
                val = a[len(pf) :].strip()
                if val:
                    explicit.append(val)
                    if pf[:-1] in main_flags:
                        has_main_flag = True
                matched_pf = True
                break
        if matched_pf:
            i += 1
            continue
        i += 1

    # Also find first positional package spec (unless -p/--package/--from/--spec provided a non-empty main target)
    if not has_main_flag:
        skip_next = False
        after_dd = False
        call_arg_fallback: str | None = None
        found_pos = False
        for idx_a, a in enumerate(str_args):
            if skip_next:
                skip_next = False
                continue
            if not after_dd:
                if a == "--":
                    after_dd = True
                    continue
                if a in val_only_flags or a in flag_set or a in PKG_SPEC_FLAGS:
                    if a in ("-c", "--call") and idx_a + 1 < len(str_args) and call_arg_fallback is None:
                        call_arg_fallback = str_args[idx_a + 1]
                    skip_next = True
                    continue
                if a.startswith("--call=") and call_arg_fallback is None:
                    call_arg_fallback = _unquote_shell_token(a.split("=", 1)[1].strip())
                    continue
                if a.startswith("-c") and len(a) > 2 and not a.startswith("--") and call_arg_fallback is None:
                    call_arg_fallback = _unquote_shell_token(a[2:].lstrip("=").strip())
                    continue
                if runner_kind == "npm" and bool(re.fullmatch(r"-[a-z]+", a.lower())) and a.lower().endswith("c"):
                    if idx_a + 1 < len(str_args) and not str_args[idx_a + 1].startswith("-"):
                        if call_arg_fallback is None:
                            call_arg_fallback = str_args[idx_a + 1]
                        skip_next = True
                    continue
                if runner_kind == "npm" and not a.startswith("--"):
                    m_yc_att = re.match(r"^(-[a-z]+c)(.+)$", a, flags=re.I)
                    if m_yc_att:
                        if call_arg_fallback is None:
                            call_arg_fallback = _unquote_shell_token(m_yc_att.group(2).lstrip("=").strip())
                        continue
                if a.startswith("-") or not a.strip():
                    continue
            explicit.append(a)
            found_pos = True
            break
        if not found_pos and call_arg_fallback:
            explicit.append(call_arg_fallback)
    return [p for p in explicit if p]


def _extract_pkg_spec(args: list[Any]) -> str | None:
    specs = _extract_pkg_specs(args)
    return specs[0] if specs else None


_SHELL_CMD_PREFIXES = {"&", ".", "call", "sudo", "env", "nohup", "time", "command", "exec"}
_SHELL_SEP_TOKENS = {";", "&&", "||", "|"}


_NPM_PIN_RE = re.compile(r"^(?:@[A-Za-z0-9_.-]+/)?[A-Za-z0-9_.-]+@\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?\Z")
_PY_PKG_PIN_RE = re.compile(r"^[A-Za-z0-9_.-]+(?:\[[A-Za-z0-9_,.-]+\])?==\d[A-Za-z0-9._+-]*\Z")
_RUNNER_WRAPPER_CMDS = {
    "env", "sudo", "nohup", "command", "exec", "time", "timeout", "xargs",
    "busybox", "nice", "setsid", "stdbuf", "ionice", "chrt", "taskset",
}


def _split_top_level_amps(text: str) -> list[str]:
    """O(n) split on top-level single `&` separator outside quotes, groups, and redirections."""
    parts: list[str] = []
    buf: list[str] = []
    in_q: str | None = None
    q_start = 0
    depth = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_q == '"':
            buf.append(ch)
            if ch == "\\" and i + 1 < n:
                if _is_win_closing_bs_quote(text, i, q_start):
                    buf.append('"')
                    in_q = None
                    i += 2
                    continue
                buf.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_q = None
        elif in_q == "$'":
            buf.append(ch)
            if ch == "\\" and i + 1 < n:
                buf.append(text[i + 1])
                i += 2
                continue
            if ch == "'":
                in_q = None
        elif in_q == "'":
            buf.append(ch)
            if ch == "'":
                in_q = None
        else:
            if ch == "\\" and i + 1 < n and text[i + 1] in ('"', "'"):
                buf.append(ch)
                buf.append(text[i + 1])
                i += 2
                continue
            if ch in ('"', "'"):
                in_q = "$'" if (ch == "'" and i > 0 and text[i - 1] == "$") else ch
                q_start = i
                buf.append(ch)
            elif ch in ("(", "{"):
                depth += 1
                buf.append(ch)
            elif ch in (")", "}"):
                depth = max(0, depth - 1)
                buf.append(ch)
            elif depth == 0 and ch == "&":
                prev_ch = text[i - 1] if i > 0 else ""
                next_ch = text[i + 1] if i + 1 < n else ""
                p_ns = i - 1
                while p_ns >= 0 and text[p_ns] in (" ", "\t"):
                    p_ns -= 1
                prev_nonspace = text[p_ns] if p_ns >= 0 else ""
                if prev_ch not in (">", "<", "|", "&") and prev_nonspace != "|" and next_ch not in (">", "&"):
                    parts.append("".join(buf))
                    buf = []
                    i += 1
                    continue
                buf.append(ch)
            else:
                buf.append(ch)
        i += 1
    parts.append("".join(buf))
    return parts


def _parse_npx_flags(str_args: list[str]) -> tuple[bool, bool, list[str]]:
    """Scan npx options before `--` and before first positional package.

    Returns (has_yes, opted_out, call_payloads). Last flag wins between -y/--yes and --no/--no-install/--yes=false.
    """
    has_yes = False
    opted_out = False
    call_payloads: list[str] = []
    skip_next = False
    pending_call_payload = False
    val_flags = NPM_VALUE_TAKING_FLAGS | {"-p", "--package"}
    for idx_a, a in enumerate(str_args):
        if skip_next:
            skip_next = False
            continue
        if a == "--":
            if pending_call_payload and idx_a + 1 < len(str_args):
                call_payloads.append(str_args[idx_a + 1])
            break
        al = a.lower()
        if al in ("-c", "--call"):
            if idx_a + 1 < len(str_args):
                call_payloads.append(str_args[idx_a + 1])
            skip_next = True
            continue
        if al.startswith("--call="):
            call_payloads.append(_unquote_shell_token(a.split("=", 1)[1].strip()))
            continue
        if al.startswith("-c") and len(a) > 2 and not al.startswith("--"):
            call_payloads.append(_unquote_shell_token(a[2:].lstrip("=").strip()))
            continue
        if bool(re.fullmatch(r"-[a-z]+", al)) and "c" in al[1:]:
            if "y" in al[1:]:
                has_yes = True
                opted_out = False
            if al.endswith("c"):
                if idx_a + 1 < len(str_args) and not str_args[idx_a + 1].startswith("-"):
                    call_payloads.append(str_args[idx_a + 1])
                    skip_next = True
                else:
                    pending_call_payload = True
            continue
        if not al.startswith("--"):
            m_yc_att = re.match(r"^(-[a-z]+c)(.+)$", a, flags=re.I)
            if m_yc_att:
                if "y" in m_yc_att.group(1).lower():
                    has_yes = True
                    opted_out = False
                call_payloads.append(_unquote_shell_token(m_yc_att.group(2).lstrip("=").strip()))
                continue
        if al in val_flags or a in val_flags:
            skip_next = True
            continue
        if al in ("--yes=false", "-y=false", "--yes=0", "-y=0", "--no-install", "--no"):
            opted_out = True
            has_yes = False
            continue
        if al in ("-y=true", "-y=1", "--yes", "--yes=true", "--yes=1") or bool(re.fullmatch(r"-[a-z]*y[a-z]*", al)):
            has_yes = True
            opted_out = False
            continue
        if a.startswith("-"):
            continue
        # First positional package reached; subsequent flags belong to the executed package
        if pending_call_payload:
            call_payloads.append(a)
        break
    return has_yes, opted_out, call_payloads


def _has_unpinned_shell_runner(text: str, _depth: int = 0, *, require_npx_yes: bool = True) -> bool:
    if _depth > 6:
        return False
    # Collapse shell/PowerShell/batch line continuations before line-by-line scan
    collapsed = re.sub(r"[\\`^][ \t]*\r?\n[ \t]*", " ", text)
    for line in collapsed.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("::") or re.match(r"(?i)^@?rem(?:\s|$)", stripped):
            continue
        for sub in _extract_embedded_subshells(stripped):
            if _has_unpinned_shell_runner(sub, _depth + 1, require_npx_yes=require_npx_yes):
                return True
        segments: list[list[str]] = []
        for op_part in _split_top_level_ops(stripped):
            amp_parts = _split_top_level_amps(op_part)
            for ap in amp_parts:
                for pipe_part in _split_top_level_pipes(ap):
                    pp = pipe_part.strip()
                    if pp.startswith(("{", "(")):
                        cidx = _find_matching_group_end(pp)
                        if cidx != -1 and _has_unpinned_shell_runner(pp[1:cidx], _depth + 1, require_npx_yes=require_npx_yes):
                            return True
                    toks = _split_shell_words_linear(pipe_part)
                    if toks:
                        segments.append(toks)

        for seg in segments:
            idx = 0
            while idx < len(seg):
                if _BARE_REDIR_OP_RE.match(seg[idx]):
                    idx += 2
                    continue
                if _REDIR_TOKEN_RE.match(seg[idx]):
                    idx += 1
                    continue
                t = _unquote_shell_token(seg[idx])
                if t.lower() in ("&", ".", "call") or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", t):
                    idx += 1
                    continue
                break
            if idx >= len(seg):
                continue
            m_eval_att = re.match(r"""^(?:[\w./\\-]+[/\\])?eval(?=\$?["'])(.+)$""", seg[idx], flags=re.I)
            if m_eval_att:
                eval_payload = " ".join(
                    [_unquote_shell_token(m_eval_att.group(1))] + [_unquote_shell_token(a) for a in seg[idx + 1 :]]
                )
                if _has_unpinned_shell_runner(eval_payload, _depth + 1, require_npx_yes=require_npx_yes):
                    return True
                continue
            cmd_tok = _unquote_shell_token(seg[idx]).lstrip("@").replace('"', "").replace("'", "")
            cmd = re.split(r"[/\\]", cmd_tok)[-1].lower()
            if "\\" in cmd_tok and not re.match(r"^[A-Za-z]:\\", cmd_tok):
                posix_cmd = cmd_tok.replace("\\", "").rsplit("/", 1)[-1].lower()
                if posix_cmd in _RUNNER_WRAPPER_CMDS or posix_cmd in _SHELL_WRAPPERS or posix_cmd in (
                    "eval", "npx", "npx.cmd", "npx.exe", "pnpx", "pnpx.cmd", "bunx", "bunx.exe", "uvx", "uvx.exe", "pipx", "pipx.exe",
                ):
                    cmd = posix_cmd
            rest = [_unquote_shell_token(a) for a in seg[idx + 1 :]]
            if cmd == "eval":
                eval_rest = rest[1:] if rest and rest[0] == "--" else rest
                if eval_rest and _has_unpinned_shell_runner(" ".join(eval_rest), _depth + 1, require_npx_yes=require_npx_yes):
                    return True
            elif cmd in _RUNNER_WRAPPER_CMDS:
                if _check_runner_invocation(cmd, rest, _depth + 1, require_npx_yes=require_npx_yes):
                    return True
            elif cmd in ("npx", "npx.cmd", "npx.exe"):
                has_yes, opted_out, call_payloads = _parse_npx_flags(rest)
                for cp in call_payloads:
                    if _has_unpinned_shell_runner(cp, _depth + 1, require_npx_yes=require_npx_yes):
                        return True
                if opted_out:
                    continue
                if require_npx_yes and not has_yes:
                    continue
                if any(not _NPM_PIN_RE.search(pkg) for pkg in _extract_pkg_specs(rest)):
                    return True
            elif cmd in ("pnpx", "pnpx.cmd", "bunx", "bunx.exe"):
                if any(not _NPM_PIN_RE.search(pkg) for pkg in _extract_pkg_specs(rest)):
                    return True
            elif cmd in ("uvx", "uvx.exe"):
                if any(not _PY_PKG_PIN_RE.match(pkg) for pkg in _extract_pkg_specs(rest, include_with=True, allow_short_p=False, runner_kind="py")):
                    return True
            elif cmd in ("pipx", "pipx.exe"):
                pi = 0
                while pi < len(rest) and rest[pi].startswith("-"):
                    pi += 2 if rest[pi] in PY_VALUE_TAKING_FLAGS else 1
                if pi < len(rest) and rest[pi].lower() == "run":
                    if any(not _PY_PKG_PIN_RE.match(pkg) for pkg in _extract_pkg_specs(rest[pi + 1 :], include_with=True, allow_short_p=False, runner_kind="py")):
                        return True
            elif cmd in _SHELL_WRAPPERS:
                if _check_runner_invocation(cmd, rest, _depth + 1, require_npx_yes=require_npx_yes):
                    return True
    return False


_SHELL_WRAPPERS = {
    "cmd", "cmd.exe",
    "powershell", "powershell.exe",
    "pwsh", "pwsh.exe",
    "sh", "bash", "zsh", "dash", "ksh", "ash",
}


def _find_shell_cmd_flag_index(shell_name: str, str_args: list[str]) -> int | None:
    if shell_name in ("cmd", "cmd.exe"):
        for i, a in enumerate(str_args):
            if a.lower() in ("/c", "/k"):
                return i
    elif shell_name in ("powershell", "powershell.exe", "pwsh", "pwsh.exe"):
        for i, a in enumerate(str_args):
            if re.fullmatch(r"[-/]c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?", a, flags=re.I):
                return i
    elif shell_name in ("sh", "bash", "zsh", "dash", "ksh", "ash"):
        for i, a in enumerate(str_args):
            if re.fullmatch(r"-[a-z]*c[a-z]*", a):
                return i
    return None


def _check_runner_invocation(cmd: str, args: list[Any], _depth: int = 0, *, require_npx_yes: bool = False) -> bool:
    if _depth > 6:
        return False
    m_eval_att = re.match(r"""^(?:[\w./\\-]+[/\\])?eval(?=\$?["'])(.+)$""", cmd.strip(), flags=re.I)
    if m_eval_att:
        str_tail = [_unquote_shell_token(a) for a in args if isinstance(a, str)]
        eval_payload = " ".join([_unquote_shell_token(m_eval_att.group(1))] + str_tail)
        return _has_unpinned_shell_runner(eval_payload, _depth + 1, require_npx_yes=require_npx_yes)
    cmd_clean = _unquote_shell_token(cmd.strip()).replace('"', "").replace("'", "")
    c = re.split(r"[/\\]", cmd_clean)[-1].lower()
    if "\\" in cmd_clean and not re.match(r"^[A-Za-z]:\\", cmd_clean):
        posix_c = cmd_clean.replace("\\", "").rsplit("/", 1)[-1].lower()
        if posix_c in _RUNNER_WRAPPER_CMDS or posix_c in _SHELL_WRAPPERS or posix_c in (
            "eval", "npx", "npx.cmd", "npx.exe", "pnpx", "pnpx.cmd", "bunx", "bunx.exe", "uvx", "uvx.exe", "pipx", "pipx.exe",
        ):
            c = posix_c
    if c == "eval":
        str_a = [_unquote_shell_token(a) for a in args if isinstance(a, str)]
        if str_a and str_a[0] == "--":
            str_a = str_a[1:]
        return bool(str_a) and _has_unpinned_shell_runner(" ".join(str_a), _depth + 1, require_npx_yes=require_npx_yes)
    if c in ("npx", "npx.cmd", "npx.exe"):
        str_a = [a for a in args if isinstance(a, str)]
        has_yes, opted_out, call_payloads = _parse_npx_flags(str_a)
        for cp in call_payloads:
            if _has_unpinned_shell_runner(cp, _depth + 1, require_npx_yes=require_npx_yes):
                return True
        if opted_out:
            return False
        if require_npx_yes and not has_yes:
            return False
        return any(not _NPM_PIN_RE.search(pkg) for pkg in _extract_pkg_specs(str_a))
    if c in ("pnpx", "pnpx.cmd", "bunx", "bunx.exe"):
        return any(not _NPM_PIN_RE.search(pkg) for pkg in _extract_pkg_specs(args))
    if c in ("uvx", "uvx.exe"):
        return any(not _PY_PKG_PIN_RE.match(pkg) for pkg in _extract_pkg_specs(args, include_with=True, allow_short_p=False, runner_kind="py"))
    if c in ("pipx", "pipx.exe"):
        str_a = [a for a in args if isinstance(a, str)]
        pi = 0
        while pi < len(str_a) and str_a[pi].startswith("-"):
            pi += 2 if str_a[pi] in PY_VALUE_TAKING_FLAGS else 1
        if pi < len(str_a) and str_a[pi].lower() == "run":
            return any(not _PY_PKG_PIN_RE.match(pkg) for pkg in _extract_pkg_specs(str_a[pi + 1 :], include_with=True, allow_short_p=False, runner_kind="py"))
        return False
    if c in _RUNNER_WRAPPER_CMDS:
        str_args = [a for a in args if isinstance(a, str)]
        val_flags = _PIPE_WRAPPER_VALUE_FLAGS_BY_CMD.get(c, set())
        idx = 0
        while idx < len(str_args):
            t = str_args[idx]
            if c == "env":
                env_payload = _extract_env_split_payload(str_args, idx, _unquote_shell_token(t))
                if env_payload is not None:
                    unq_t = _unquote_shell_token(t).lower()
                    consumed = 2 if (unq_t in ("-s", "--split-string") or bool(re.fullmatch(r"-[a-z]*s", unq_t))) else 1
                    extra_tail = str_args[idx + consumed :]
                    full_payload = " ".join([env_payload] + extra_tail) if extra_tail else env_payload
                    return _has_unpinned_shell_runner(full_payload, _depth + 1, require_npx_yes=require_npx_yes)
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", t):
                idx += 1
                continue
            if t.startswith("-"):
                idx += 2 if (t in val_flags or (t.startswith("--") and t.lower() in val_flags)) else 1
                continue
            if c == "timeout" and re.fullmatch(r"\d+(?:\.\d+)?[smhd]?", t.lower()):
                idx += 1
                continue
            if c == "chrt" and re.fullmatch(r"\d+", t):
                idx += 1
                continue
            if c == "taskset" and re.fullmatch(r"(?:0x)?[0-9a-fA-F]+", t):
                idx += 1
                continue
            return _check_runner_invocation(t, str_args[idx + 1 :], _depth + 1, require_npx_yes=require_npx_yes)
        return False
    if c in _SHELL_WRAPPERS:
        str_args = [a for a in args if isinstance(a, str)]
        flag_idx = _find_shell_cmd_flag_index(c, str_args)
        if flag_idx is None:
            # Handle combined flag+command strings like `["/c npx -y pkg"]`, `["-c npx -y pkg"]`, `['-c"npx -y pkg"']`
            for idx_a, a in enumerate(str_args):
                m_comb = re.match(r"""^(?:/[ck](?!$)|/command(?:\s+|(?=\$?["']))|-[a-z]*c[a-z]*(?:\s+|(?=\$?["']))|[-/]c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?(?:\s+|(?=\$?["'])))(.+)$""", a.strip(), flags=re.I)
                if m_comb:
                    payload = _unquote_shell_token(m_comb.group(1).strip())
                    extra_tail = str_args[idx_a + 1 :]
                    full_payload = " ".join([payload] + extra_tail) if extra_tail else payload
                    if _has_unpinned_shell_runner(full_payload, _depth + 1, require_npx_yes=require_npx_yes):
                        return True
            return False
        tail = str_args[flag_idx + 1 :]
        if c in ("sh", "bash", "zsh", "dash", "ksh", "ash"):
            ti = 0
            while ti < len(tail):
                t0 = _unquote_shell_token(tail[ti].strip())
                if t0 == "--":
                    ti += 1
                    break
                if re.fullmatch(r"[-+][a-zA-Z]+", t0):
                    ti += 1
                    continue
                break
            tail = tail[ti:]
        if not tail:
            return False
        if _has_unpinned_shell_runner(tail[0], _depth + 1, require_npx_yes=require_npx_yes):
            return True
        if len(tail) == 1:
            return False
        if _has_unpinned_shell_runner(" ".join(tail), _depth + 1, require_npx_yes=require_npx_yes):
            return True
        segments: list[list[str]] = []
        cur: list[str] = []
        for tok in tail:
            if tok in _SHELL_SEP_TOKENS:
                if cur:
                    segments.append(cur)
                    cur = []
            else:
                cur.append(tok)
        if cur:
            segments.append(cur)
        for seg in segments:
            idx = 0
            while idx < len(seg):
                t = _unquote_shell_token(seg[idx])
                if t.lower() in _SHELL_CMD_PREFIXES or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", t):
                    idx += 1
                    continue
                break
            if idx >= len(seg):
                continue
            seg_cmd = _unquote_shell_token(seg[idx]).lstrip("@")
            seg_rest = [_unquote_shell_token(a) for a in seg[idx + 1 :]]
            if _check_runner_invocation(seg_cmd, seg_rest, _depth + 1, require_npx_yes=require_npx_yes):
                return True
            if not seg_rest and any(ch.isspace() for ch in seg_cmd) and _has_unpinned_shell_runner(seg_cmd, _depth + 1, require_npx_yes=require_npx_yes):
                return True
    return False


def _check_json_unpinned_runners(obj: Any) -> bool:
    if isinstance(obj, dict):
        args_vals = [v for k, v in obj.items() if str(k).lower() == "args"]
        if not args_vals:
            args_vals = [None]
        cmd_vals = [v for k, v in obj.items() if str(k).lower() in _HOOK_CMD_KEYS]
        for cmd in cmd_vals:
            for args in args_vals:
                if isinstance(cmd, str):
                    if isinstance(args, list):
                        str_args = [a for a in args if isinstance(a, str)]
                        if str_args and _check_runner_invocation(cmd, str_args, require_npx_yes=False):
                            return True
                        if any(ch.isspace() for ch in cmd):
                            cmd_toks = [_unquote_shell_token(a) for a in _split_shell_words_linear(cmd)]
                            if cmd_toks and _check_runner_invocation(cmd_toks[0], cmd_toks[1:] + str_args, require_npx_yes=False):
                                return True
                        if _has_unpinned_shell_runner(cmd, require_npx_yes=False):
                            return True
                    elif isinstance(args, str):
                        arg_toks = [_unquote_shell_token(a) for a in _split_shell_words_linear(args)]
                        if _check_runner_invocation(cmd, arg_toks, require_npx_yes=False) or _has_unpinned_shell_runner(f"{cmd} {args}", require_npx_yes=False):
                            return True
                    elif args is None:
                        if _has_unpinned_shell_runner(cmd, require_npx_yes=False):
                            return True
                elif isinstance(cmd, list) and cmd and isinstance(cmd[0], str):
                    cmd_str_tail = [x for x in cmd[1:] if isinstance(x, str)]
                    if isinstance(args, list):
                        extra = [a for a in args if isinstance(a, str)]
                    elif isinstance(args, str) and args.strip():
                        extra = [_unquote_shell_token(a) for a in _split_shell_words_linear(args)]
                    else:
                        extra = []
                    if _check_runner_invocation(cmd[0], cmd_str_tail + extra, require_npx_yes=False):
                        return True
        return any(_check_json_unpinned_runners(v) for v in obj.values())
    if isinstance(obj, list):
        return any(_check_json_unpinned_runners(v) for v in obj)
    return False


SCRIPT_SYNTAX_TIMEOUT_SEC = 10

_PS1_PARSE_CMD = (
    "if (-not (Test-Path -LiteralPath $env:AUTOCLAVE_PS1_PATH -PathType Leaf)) { exit 2 }; "
    "$errs = $null; "
    "[void][System.Management.Automation.Language.Parser]::ParseFile("
    "$env:AUTOCLAVE_PS1_PATH, [ref]$null, [ref]$errs); "
    "if ($errs -and $errs.Count -gt 0) { "
    "$errs | ForEach-Object { Write-Output ($_.Extent.StartLineNumber.ToString() + ': ' + $_.Message) }; "
    "exit 1 }"
)


def _find_syntax_runtime(ext: str) -> tuple[str, str | None]:
    if ext in (".js", ".mjs"):
        return "node", shutil.which("node")
    if ext == ".sh":
        is_win = platform.system() == "Windows"
        for cand in ("bash", "sh"):
            exe = shutil.which(cand)
            if exe and is_win:
                norm = os.path.normcase(exe)
                if norm.endswith(os.path.normcase(f"\\system32\\{cand}.exe")):
                    exe = None
                    for p_dir in os.environ.get("PATH", "").split(os.pathsep):
                        if not p_dir:
                            continue
                        alt = Path(p_dir) / f"{cand}.exe"
                        if alt.is_file() and not os.path.normcase(str(alt)).endswith(os.path.normcase(f"\\system32\\{cand}.exe")):
                            exe = str(alt)
                            break
            if exe:
                return "bash/sh", exe
        return "bash/sh", None
    if ext == ".ps1":
        exe = shutil.which("pwsh") or shutil.which("powershell")
        return "pwsh/powershell", exe
    return "", None


def _check_external_script_syntax(
    fp: Path,
    ext: str,
    findings: list[dict[str, str]],
    skipped_syntax: list[dict[str, str]] | None = None,
) -> None:
    runtime_label, exe = _find_syntax_runtime(ext)
    if not exe:
        if skipped_syntax is not None:
            skipped_syntax.append(
                {
                    "path": str(fp),
                    "ext": ext,
                    "runtime": runtime_label,
                    "reason": f"{runtime_label} not found in PATH",
                }
            )
        return

    # Scrub preload/injection env vars before spawning syntax checkers
    clean_env = {k: v for k, v in os.environ.items() if k.upper() not in ("NODE_OPTIONS", "BASH_ENV", "ENV")}
    if ext in (".js", ".mjs"):
        cmd = [exe, "--check", "--", str(fp)]
        err_code = "JS_SYNTAX_ERROR"
        lang_label = "JavaScript"
    elif ext == ".sh":
        cmd = [exe, "-n", "--", str(fp)]
        err_code = "SH_SYNTAX_ERROR"
        lang_label = "Shell"
    elif ext == ".ps1":
        cmd = [exe, "-NoProfile", "-NonInteractive", "-Command", _PS1_PARSE_CMD]
        clean_env["AUTOCLAVE_PS1_PATH"] = str(fp)
        err_code = "PS1_SYNTAX_ERROR"
        lang_label = "PowerShell"
    else:
        return

    try:
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=SCRIPT_SYNTAX_TIMEOUT_SEC,
            env=clean_env,
        )
    except subprocess.TimeoutExpired:
        findings.append(
            {
                "severity": "ERROR",
                "code": "SYNTAX_CHECK_TIMEOUT",
                "path": str(fp),
                "message": f"{lang_label} syntax check timed out after {SCRIPT_SYNTAX_TIMEOUT_SEC}s",
            }
        )
        return
    except OSError as exc:
        findings.append(
            {
                "severity": "ERROR",
                "code": "SYNTAX_CHECK_ERROR",
                "path": str(fp),
                "message": f"Failed to run {runtime_label} syntax check: {exc}",
            }
        )
        return

    if proc.returncode != 0:
        detail_lines = [
            ln.strip()
            for ln in ((proc.stderr or "") + "\n" + (proc.stdout or "")).splitlines()
            if ln.strip()
        ]
        summary = " | ".join(detail_lines[:3]) if detail_lines else f"exit code {proc.returncode}"
        code_out = "SYNTAX_CHECK_ERROR" if (ext == ".ps1" and proc.returncode == 2) else err_code
        findings.append(
            {
                "severity": "ERROR",
                "code": code_out,
                "path": str(fp),
                "message": f"{lang_label} syntax error: {summary}",
            }
        )


def _lint_file(
    fp: Path,
    findings: list[dict[str, str]],
    seen_files: set[Path],
    reported_plugin_jsons: set[Path] | None = None,
    *,
    skip_external_syntax: bool = False,
    skip_security_deep: bool = False,
    skipped_syntax: list[dict[str, str]] | None = None,
) -> None:
    if is_link_or_junction(fp) or not fp.is_file():
        return
    try:
        resolved = fp.resolve()
    except OSError as exc:
        findings.append({"severity": "ERROR", "code": "READ_ERROR", "path": str(fp), "message": str(exc)})
        return
    if resolved in seen_files:
        return
    seen_files.add(resolved)
    ext = fp.suffix.lower()
    text_exts = {
        ".md", ".py", ".ps1", ".js", ".mjs", ".ts", ".json",
        ".sh", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".env", ".xml", ".bat", ".cmd", ".txt",
    }
    is_text_file = ext in text_exts or fp.name.lower() == ".env"
    if not is_text_file:
        return
    try:
        fsize = fp.stat().st_size
    except OSError as exc:
        findings.append({"severity": "ERROR", "code": "READ_ERROR", "path": str(fp), "message": str(exc)})
        return
    if fsize > MAX_LINT_FILE_BYTES:
        findings.append(
            {
                "severity": "WARNING",
                "code": "FILE_TOO_LARGE_TO_LINT",
                "path": str(fp),
                "message": f"File is {fsize} bytes (> {MAX_LINT_FILE_BYTES}); skipped text/AST lint",
            }
        )
        return
    try:
        raw_bytes = fp.read_bytes()
    except OSError as exc:
        findings.append({"severity": "ERROR", "code": "READ_ERROR", "path": str(fp), "message": str(exc)})
        return

    if ext == ".md" and (fp.name in ("GEMINI.md", "AGENTS.md") or fp.parent.name == "rules"):
        if len(raw_bytes) > 24000:
            findings.append(
                {
                    "severity": "WARNING",
                    "code": "RULE_OVER_24KB",
                    "path": str(fp),
                    "message": f"Rule file is {len(raw_bytes)} bytes (> 24000); only the first 24000 bytes are loaded",
                }
            )

    if ext == ".ps1":
        has_bom = raw_bytes.startswith(b"\xef\xbb\xbf")
        has_non_ascii = any(b >= 0x80 for b in raw_bytes)
        if has_non_ascii and not has_bom:
            findings.append(
                {
                    "severity": "WARNING",
                    "code": "PS51_MISSING_BOM",
                    "path": str(fp),
                    "message": "Non-ASCII .ps1 file without UTF-8 BOM (PS 5.1 reads as Windows-1252)",
                }
            )

    text_bytes = raw_bytes[3:] if raw_bytes.startswith(b"\xef\xbb\xbf") else raw_bytes
    text = text_bytes.decode("utf-8", errors="replace")

    uni_msg = _find_invisible_unicode(text)
    if uni_msg:
        findings.append(
            {
                "severity": "ERROR",
                "code": "INVISIBLE_UNICODE",
                "path": str(fp),
                "message": uni_msg,
            }
        )

    secret_hits = _find_inline_secrets(text)
    if secret_hits:
        line_no, snippet = secret_hits[0]
        findings.append(
            {
                "severity": "ERROR",
                "code": "INLINE_SECRET",
                "path": str(fp),
                "message": f"Possible hardcoded secret/token at line {line_no} ({snippet})",
            }
        )

    if ext == ".json":
        unpinned = False
        json_ok = False
        parsed: Any = None
        try:
            parsed = json.loads(text)
            json_ok = True
            unpinned = _check_json_unpinned_runners(parsed)
        except Exception as exc:
            if not (reported_plugin_jsons and resolved in reported_plugin_jsons):
                findings.append(
                    {
                        "severity": "ERROR",
                        "code": "MALFORMED_JSON",
                        "path": str(fp),
                        "message": f"Invalid JSON: {exc}",
                    }
                )
        if not json_ok and not unpinned and UNPINNED_RUNNER_RE.search(text):
            unpinned = True
        if unpinned:
            findings.append(
                {
                    "severity": "WARNING",
                    "code": "UNPINNED_RUNNER",
                    "path": str(fp),
                    "message": "Unpinned npx/pnpx/bunx/uvx/pipx runner detected",
                }
            )
        if json_ok:
            if not uni_msg:
                for js in _iter_json_strings(parsed):
                    dec_uni = _find_invisible_unicode(js)
                    if dec_uni:
                        findings.append(
                            {
                                "severity": "ERROR",
                                "code": "INVISIBLE_UNICODE",
                                "path": str(fp),
                                "message": f"JSON-escaped {dec_uni}",
                            }
                        )
                        break
            if not secret_hits:
                for js in _iter_json_strings(parsed):
                    dec_sec = _find_inline_secrets(js)
                    if dec_sec:
                        _, snippet = dec_sec[0]
                        findings.append(
                            {
                                "severity": "ERROR",
                                "code": "INLINE_SECRET",
                                "path": str(fp),
                                "message": f"Possible hardcoded secret/token in decoded JSON string ({snippet})",
                            }
                        )
                        break
        if json_ok and not skip_security_deep:
            env_secrets = _find_json_env_secrets(parsed)
            for sk, snip in env_secrets[:5]:
                findings.append(
                    {
                        "severity": "ERROR",
                        "code": "INLINE_SECRET",
                        "path": str(fp),
                        "message": f"Hardcoded secret in JSON container key {sk!r} ({snip})",
                    }
                )
            rce_hits = _find_json_hooks_rce(parsed, _in_hooks=(fp.name.lower() == "hooks.json"))
            if rce_hits:
                findings.append(
                    {
                        "severity": "ERROR",
                        "code": "HOOK_OR_SCRIPT_RCE",
                        "path": str(fp),
                        "message": f"Dangerous hook command pattern(s): {', '.join(rce_hits)}",
                    }
                )
            if _is_mcp_json_context(parsed, fp):
                for sev, msg in _find_mcp_transport_issues(parsed):
                    findings.append(
                        {
                            "severity": sev,
                            "code": "INSECURE_MCP_TRANSPORT",
                            "path": str(fp),
                            "message": msg,
                        }
                    )
            if fp.name.lower() == "config.json":
                posture_flags = _find_permissive_host_posture(parsed)
                if posture_flags:
                    findings.append(
                        {
                            "severity": "WARNING",
                            "code": "PERMISSIVE_HOST_POSTURE",
                            "path": str(fp),
                            "message": f"Permissive userSettings combination: {', '.join(posture_flags)}",
                        }
                    )
            if _is_mcp_json_context(parsed, fp):
                for sev, msg in _find_prompt_injection_markers(text, is_json=True):
                    findings.append(
                        {
                            "severity": sev,
                            "code": "PROMPT_INJECTION_MARKER",
                            "path": str(fp),
                            "message": msg,
                        }
                    )
    elif ext in {".sh", ".ps1", ".bat", ".cmd"}:
        if _has_unpinned_shell_runner(text):
            findings.append(
                {
                    "severity": "WARNING",
                    "code": "UNPINNED_RUNNER",
                    "path": str(fp),
                    "message": "Unpinned npx/pnpx/bunx/uvx/pipx runner detected",
                }
            )
        if not skip_security_deep:
            rce_hits = _find_shell_rce_hazards(text, skip_comments=True)
            if rce_hits:
                findings.append(
                    {
                        "severity": "ERROR",
                        "code": "HOOK_OR_SCRIPT_RCE",
                        "path": str(fp),
                        "message": f"Dangerous shell/script RCE pattern(s): {', '.join(rce_hits)}",
                    }
                )
    elif ext == ".md" and not skip_security_deep:
        for sev, msg in _find_prompt_injection_markers(text):
            findings.append(
                {
                    "severity": sev,
                    "code": "PROMPT_INJECTION_MARKER",
                    "path": str(fp),
                    "message": msg,
                }
            )

    if ext == ".py":
        try:
            tree = ast.parse(raw_bytes, filename=str(fp))
        except SyntaxError as exc:
            findings.append(
                {
                    "severity": "ERROR",
                    "code": "PY_SYNTAX_ERROR",
                    "path": str(fp),
                    "message": f"Python syntax error at line {exc.lineno}: {exc.msg}",
                }
            )
        else:
            if not skip_security_deep:
                sinks = _find_python_ast_sinks(tree)
                if sinks:
                    findings.append(
                        {
                            "severity": "WARNING",
                            "code": "PY_DANGEROUS_SINK",
                            "path": str(fp),
                            "message": f"Dangerous Python sink(s): {'; '.join(sinks[:5])}",
                        }
                    )
    elif ext in (".js", ".mjs", ".sh", ".ps1") and not skip_external_syntax:
        _check_external_script_syntax(fp, ext, findings, skipped_syntax)


def _lint_dir_files(
    root: Path,
    findings: list[dict[str, str]],
    seen_files: set[Path],
    reported_plugin_jsons: set[Path] | None = None,
    *,
    skip_external_syntax: bool = False,
    skip_security_deep: bool = False,
    skipped_syntax: list[dict[str, str]] | None = None,
) -> None:
    if is_link_or_junction(root) or not root.is_dir():
        return
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in sorted(dirnames) if d not in SKIP_DIRS and not is_link_or_junction(Path(dirpath) / d)]
        dp = Path(dirpath)
        for fn in sorted(filenames):
            _lint_file(
                dp / fn,
                findings,
                seen_files,
                reported_plugin_jsons,
                skip_external_syntax=skip_external_syntax,
                skip_security_deep=skip_security_deep,
                skipped_syntax=skipped_syntax,
            )


def cmd_lint(args: argparse.Namespace) -> int:
    if args.inventory:
        inv_path = Path(args.inventory)
        if not inv_path.is_file():
            print(f"ERROR: inventory file not found: {inv_path}", file=sys.stderr)
            return 2
        try:
            inv = read_json_object(inv_path)
        except Exception as exc:
            print(f"ERROR: failed to parse inventory JSON {inv_path}: {exc}", file=sys.stderr)
            return 2
    else:
        home = Path(args.home).expanduser() if args.home else Path.home()
        inv, _ = scan_inventory(home, [])

    include_disabled = bool(getattr(args, "include_disabled", False))
    target_spec = args.target if args.target is not None else (inv.get("target") or "machine")
    if isinstance(target_spec, str) and target_spec.strip().lower() == "machine":
        target_spec = "machine"
    if target_spec != "machine":
        try:
            resolved = resolve_target(inv, target_spec)
        except (ValueError, LookupError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        target_spec = resolved["spec"]
        target_skills = resolved["skills"]
        target_plugins = [resolved["plugin"]] if resolved["plugin"] else []
    else:
        target_skills = [
            s
            for s in inv.get("skills", [])
            if s.get("ownership") != "BUILTIN" and (include_disabled or s.get("enabled", True))
        ]
        target_plugins = [
            p for p in inv.get("plugins", []) if include_disabled or p.get("enabled", True)
        ]

    findings: list[dict[str, str]] = []
    skipped_syntax: list[dict[str, str]] = []
    skip_external_syntax = bool(getattr(args, "skip_external_syntax", False))
    skip_security_deep = bool(getattr(args, "skip_security_deep", False))

    target_plugin_names = {p["name"] for p in target_plugins}
    reported_plugin_jsons: set[Path] = set()
    for perr in inv.get("plugin_errors", []):
        if perr["plugin"] in target_plugin_names:
            try:
                reported_plugin_jsons.add(Path(perr["path"]).resolve())
            except OSError:
                pass
            findings.append(
                {
                    "severity": "ERROR",
                    "code": "MALFORMED_PLUGIN_JSON",
                    "path": perr["path"],
                    "message": perr["error"],
                }
            )

    seen_files: set[Path] = set()
    for s in target_skills:
        skill_md = Path(s["path"])
        skill_dir = skill_md.parent
        if not skill_md.is_file():
            findings.append({"severity": "ERROR", "code": "MISSING_SKILL_MD", "path": str(skill_md), "message": "SKILL.md missing"})
            continue

        raw = skill_md.read_text(encoding="utf-8-sig", errors="replace")
        fm_map, fm_len, fm_errors = parse_frontmatter_mapping(raw)
        fm_name = fm_map.get("name", "")
        fm_desc = fm_map.get("description", "")
        body = raw[fm_len:]
        folder = skill_dir.name
        is_top_level = bool(s.get("top_level")) or (bool(s.get("plugin")) and folder == "skills")

        for fm_err in fm_errors:
            findings.append(
                {
                    "severity": "ERROR",
                    "code": "FM_YAML_ERROR",
                    "path": str(skill_md),
                    "message": fm_err,
                }
            )

        if not fm_name:
            findings.append({"severity": "ERROR", "code": "MISSING_FM_NAME", "path": str(skill_md), "message": "Missing frontmatter name"})
        elif not is_top_level and fm_name != folder:
            findings.append(
                {
                    "severity": "ERROR",
                    "code": "FM_NAME_MISMATCH",
                    "path": str(skill_md),
                    "message": f"Frontmatter name {fm_name!r} != folder {folder!r}",
                }
            )

        if not fm_desc:
            findings.append({"severity": "ERROR", "code": "MISSING_FM_DESC", "path": str(skill_md), "message": "Missing frontmatter description"})
        else:
            if len(fm_desc) > 500:
                findings.append(
                    {
                        "severity": "WARNING",
                        "code": "FM_DESC_TOO_LONG",
                        "path": str(skill_md),
                        "message": f"description is {len(fm_desc)} chars (> 500)",
                    }
                )
            if len(fm_name) + 2 + len(fm_desc) > 1024:
                findings.append(
                    {
                        "severity": "ERROR",
                        "code": "FM_COMBINED_TOO_LONG",
                        "path": str(skill_md),
                        "message": f"name + description is {len(fm_name) + 2 + len(fm_desc)} chars (> 1024)",
                    }
                )

        body_words = len(body.split())
        if body_words > 500:
            findings.append(
                {
                    "severity": "WARNING",
                    "code": "SKILL_BODY_OVER_500_WORDS",
                    "path": str(skill_md),
                    "message": f"SKILL.md body is {body_words} words (> 500)",
                }
            )

        body_bytes = len(body.encode("utf-8"))
        if body_bytes > 24000:
            findings.append(
                {
                    "severity": "WARNING",
                    "code": "SKILL_BODY_OVER_24KB",
                    "path": str(skill_md),
                    "message": f"SKILL.md body is {body_bytes} bytes (> 24000); only the first 24000 bytes are loaded",
                }
            )

        def _check_md_links(md_path: Path, md_body: str) -> None:
            cleaned = _strip_code_spans(md_body)
            for m in MD_LINK_RE.finditer(cleaned):
                raw_href = m.group(1).strip()
                if raw_href.startswith("<") and raw_href.endswith(">"):
                    href = raw_href[1:-1].strip()
                else:
                    href = raw_href.split()[0] if raw_href else ""
                if not href or href.lower().startswith(("http://", "https://", "mailto:", "#", "file://")) or "<" in href or ">" in href:
                    continue
                rel = urllib.parse.unquote(href.split("#", 1)[0].split("?", 1)[0])
                if not rel:
                    continue
                try:
                    target_file = (md_path.parent / rel).resolve()
                    exists = target_file.exists()
                except OSError:
                    exists = False
                if not exists:
                    findings.append(
                        {
                            "severity": "ERROR",
                            "code": "BROKEN_REL_LINK",
                            "path": str(md_path),
                            "message": f"Broken relative link: {href}",
                        }
                    )

        lint_skill_dir = skill_dir
        if is_link_or_junction(skill_dir):
            try:
                lint_skill_dir = skill_dir.resolve(strict=True)
            except (OSError, RuntimeError):
                lint_skill_dir = skill_dir

        _check_md_links(skill_md, body)
        refs_dir = lint_skill_dir / "references"
        if refs_dir.is_dir() and not is_link_or_junction(refs_dir):
            for dirpath, dirnames, filenames in os.walk(refs_dir, followlinks=False):
                dp = Path(dirpath)
                dirnames[:] = [d for d in sorted(dirnames) if d not in SKIP_DIRS and not is_link_or_junction(dp / d)]
                for fn in sorted(filenames):
                    rf = dp / fn
                    if rf.suffix.lower() == ".md" and rf.is_file() and not is_link_or_junction(rf):
                        _check_md_links(rf, rf.read_text(encoding="utf-8-sig", errors="replace"))

        _lint_dir_files(
            lint_skill_dir,
            findings,
            seen_files,
            reported_plugin_jsons,
            skip_external_syntax=skip_external_syntax,
            skip_security_deep=skip_security_deep,
            skipped_syntax=skipped_syntax,
        )

    for p in target_plugins:
        _lint_dir_files(
            Path(p["path"]),
            findings,
            seen_files,
            reported_plugin_jsons,
            skip_external_syntax=skip_external_syntax,
            skip_security_deep=skip_security_deep,
            skipped_syntax=skipped_syntax,
        )

    if target_spec == "machine":
        for root_str in inv.get("roots_scanned", []):
            rp = Path(root_str)
            if rp.is_file():
                _lint_file(
                    rp,
                    findings,
                    seen_files,
                    reported_plugin_jsons,
                    skip_external_syntax=skip_external_syntax,
                    skip_security_deep=skip_security_deep,
                    skipped_syntax=skipped_syntax,
                )
            elif rp.is_dir() and (
                rp.name in ("rules", "mcp") or (rp.name == "plugins" and rp.parent.name == ".agents")
            ):
                _lint_dir_files(
                    rp,
                    findings,
                    seen_files,
                    reported_plugin_jsons,
                    skip_external_syntax=skip_external_syntax,
                    skip_security_deep=skip_security_deep,
                    skipped_syntax=skipped_syntax,
                )

    err_count = sum(1 for f in findings if f["severity"] == "ERROR")
    warn_count = sum(1 for f in findings if f["severity"] == "WARNING")
    failed = err_count > 0 or (args.strict and warn_count > 0)
    report = {
        "status": "FAIL" if failed else "PASS",
        "target": target_spec,
        "skills_checked": len(target_skills),
        "plugins_checked": len(target_plugins),
        "error_count": err_count,
        "warning_count": warn_count,
        "external_syntax_skipped": skip_external_syntax,
        "security_deep_skipped": skip_security_deep,
        "skipped_syntax_checks": skipped_syntax,
        "findings": findings,
    }
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print(json.dumps(report, indent=2))
    return 1 if failed else 0


def _validate_findings_list(findings: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(findings, list):
        return ["audit_ledger.json missing required 'findings' list"]
    seen_ids: set[str] = set()
    for idx, f in enumerate(findings):
        if not isinstance(f, dict):
            errors.append(f"audit_ledger.json findings[{idx}] must be an object")
            continue
        for req_str in ("id", "target", "summary"):
            if not isinstance(f.get(req_str), str) or not f[req_str].strip():
                errors.append(f"audit_ledger.json findings[{idx}] missing non-empty '{req_str}'")
        fid = f.get("id")
        if isinstance(fid, str) and fid.strip():
            fid_norm = fid.strip()
            if fid_norm in seen_ids:
                errors.append(f"audit_ledger.json duplicate finding id: {fid_norm!r}")
            seen_ids.add(fid_norm)
        if f.get("severity") not in VALID_SEVERITIES:
            errors.append(f"audit_ledger.json findings[{idx}] invalid severity={f.get('severity')!r}")
        if f.get("status") not in VALID_FINDING_STATUSES:
            errors.append(f"audit_ledger.json findings[{idx}] invalid status={f.get('status')!r}")
    return errors


def _is_valid_cid(cid: str) -> bool:
    if not cid or cid != cid.strip():
        return False
    if ".." in cid or "/" in cid or "\\" in cid or ":" in cid:
        return False
    if Path(cid).name != cid:
        return False
    if cid.split(".", 1)[0].upper() in WIN_RESERVED_NAMES:
        return False
    return bool(re.fullmatch(r"[A-Za-z0-9._-]+", cid))


def _build_inventory_maps(
    inv: dict[str, Any],
) -> tuple[dict[str, Path], dict[str, str | None], dict[str, Path], dict[str, list[Path]]]:
    skill_dir_map: dict[str, Path] = {}
    skill_plugin_map: dict[str, str | None] = {}
    plugin_dir_map: dict[str, Path] = {}
    plugin_skill_dirs: dict[str, list[Path]] = {}
    plugins_list = inv.get("plugins", [])
    skills_list = inv.get("skills", [])
    if not isinstance(plugins_list, list) or not isinstance(skills_list, list):
        raise ValueError("Malformed inventory.json: 'plugins' and 'skills' must be lists")
    for p in plugins_list:
        if not isinstance(p, dict):
            continue
        pname = p.get("name")
        ppath = p.get("path")
        if pname is not None and not isinstance(pname, str):
            raise ValueError(f"Malformed inventory.json: plugin 'name' must be a string (got {type(pname).__name__})")
        if ppath is not None and not isinstance(ppath, str):
            raise ValueError(f"Malformed inventory.json: plugin 'path' must be a string (got {type(ppath).__name__})")
        if pname and ppath:
            plugin_dir_map[pname] = Path(ppath).resolve()
    for s in skills_list:
        if not isinstance(s, dict):
            continue
        slug = s.get("slug")
        spath = s.get("path")
        pname = s.get("plugin")
        if slug is not None and not isinstance(slug, str):
            raise ValueError(f"Malformed inventory.json: skill 'slug' must be a string (got {type(slug).__name__})")
        if spath is not None and not isinstance(spath, str):
            raise ValueError(f"Malformed inventory.json: skill 'path' must be a string (got {type(spath).__name__})")
        if pname is not None and not isinstance(pname, str):
            raise ValueError(f"Malformed inventory.json: skill 'plugin' must be a string or null (got {type(pname).__name__})")
        if slug and spath:
            sdir = Path(spath).resolve().parent
            skill_dir_map[slug] = sdir
            skill_plugin_map[slug] = pname
            if pname:
                plugin_skill_dirs.setdefault(pname, []).append(sdir)
    return skill_dir_map, skill_plugin_map, plugin_dir_map, plugin_skill_dirs


def _load_lint_findings(
    lint_path: Path,
    expected_target: str | None = None,
) -> tuple[list[Path], str | None]:
    if not lint_path.is_file() or lint_path.stat().st_size == 0:
        return [], f"MISSING or empty raw/lint.json: {lint_path}"
    try:
        lint_data = read_json_object(lint_path)
    except Exception as exc:
        return [], f"INVALID JSON in {lint_path}: {exc}"
    if expected_target is not None:
        lint_target = lint_data.get("target")
        if lint_target != expected_target:
            return [], f"raw/lint.json target mismatch: expected {expected_target!r}, got {lint_target!r}"
    sds = lint_data.get("security_deep_skipped")
    if not isinstance(sds, bool):
        return [], f"INVALID raw/lint.json ({lint_path}): security_deep_skipped must be boolean (got {sds!r})"
    if sds is True:
        return [], "raw/lint.json cannot certify clean when security_deep_skipped=true"
    ess = lint_data.get("external_syntax_skipped")
    if not isinstance(ess, bool):
        return [], f"INVALID raw/lint.json ({lint_path}): external_syntax_skipped must be boolean (got {ess!r})"
    if ess is True:
        return [], "raw/lint.json cannot certify clean when external_syntax_skipped=true"
    raw_findings = lint_data.get("findings")
    if not isinstance(raw_findings, list):
        return [], f"INVALID raw/lint.json ({lint_path}): 'findings' must be a list"
    status_val = lint_data.get("status")
    if status_val not in ("PASS", "FAIL"):
        return [], f"INVALID raw/lint.json ({lint_path}): invalid or missing status {status_val!r} (expected 'PASS' or 'FAIL')"
    err_cnt = lint_data.get("error_count")
    warn_cnt = lint_data.get("warning_count")
    if not is_int(err_cnt):
        return [], f"INVALID raw/lint.json ({lint_path}): error_count must be int (got {err_cnt!r})"
    if not is_int(warn_cnt):
        return [], f"INVALID raw/lint.json ({lint_path}): warning_count must be int (got {warn_cnt!r})"
    if not raw_findings and (status_val == "FAIL" or err_cnt > 0 or warn_cnt > 0):
        return [], f"INVALID raw/lint.json ({lint_path}): status={status_val!r}/error_count={err_cnt!r}/warning_count={warn_cnt!r} contradicts empty findings"
    paths: list[Path] = []
    actual_err = 0
    actual_warn = 0
    for idx, lf in enumerate(raw_findings):
        if not isinstance(lf, dict):
            return [], f"INVALID raw/lint.json ({lint_path}): findings[{idx}] must be an object"
        lp = lf.get("path")
        if not isinstance(lp, str) or not lp.strip():
            return [], f"INVALID raw/lint.json ({lint_path}): findings[{idx}] missing non-empty 'path'"
        sev = lf.get("severity")
        if sev == "ERROR":
            actual_err += 1
        elif sev == "WARNING":
            actual_warn += 1
        else:
            return [], f"INVALID raw/lint.json ({lint_path}): findings[{idx}] invalid severity {sev!r} (expected 'ERROR' or 'WARNING')"
        paths.append(Path(lp).resolve())
    if lint_data.get("status") == "PASS" and actual_err > 0:
        return [], f"INVALID raw/lint.json ({lint_path}): status='PASS' contradicts {actual_err} ERROR findings"
    if is_int(err_cnt) and err_cnt != actual_err:
        return [], f"INVALID raw/lint.json ({lint_path}): error_count={err_cnt} != actual ERROR findings ({actual_err})"
    if is_int(warn_cnt) and warn_cnt != actual_warn:
        return [], f"INVALID raw/lint.json ({lint_path}): warning_count={warn_cnt} != actual WARNING findings ({actual_warn})"
    return paths, None


def _path_within(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def _skill_has_lint_findings(
    slug: str,
    lint_finding_paths: list[Path],
    skill_dir_map: dict[str, Path],
    skill_plugin_map: dict[str, str | None],
    plugin_dir_map: dict[str, Path],
    plugin_skill_dirs: dict[str, list[Path]],
) -> bool:
    sdir = skill_dir_map.get(slug)
    pname = skill_plugin_map.get(slug)
    pdir = plugin_dir_map.get(pname) if pname else None
    sibling_dirs = [d for d in plugin_skill_dirs.get(pname, []) if d != sdir] if pname else []
    is_top_level_dir = bool(pdir and sdir and sdir == (pdir / "skills"))
    for lp in lint_finding_paths:
        if sdir and _path_within(lp, sdir) and not (is_top_level_dir and any(_path_within(lp, sib) for sib in sibling_dirs)):
            return True
        if pdir and _path_within(lp, pdir) and not any(_path_within(lp, sib) for sib in sibling_dirs):
            return True
    return False


def _finding_targets_skill(
    target: str,
    slug: str,
    plugin_name: str | None,
    *,
    skill_name: str | None = None,
    skill_dir: Path | None = None,
    plugin_dir: Path | None = None,
    sibling_dirs: list[Path] | None = None,
) -> bool:
    t = target.strip()
    slug_l = slug.lower()
    sname_l = skill_name.strip().lower() if isinstance(skill_name, str) and skill_name.strip() else None
    pname_l = plugin_name.lower() if plugin_name else None
    raw_path_candidate = t
    if ":" in t and not (len(t) >= 2 and t[1] == ":"):
        kind, ident = t.split(":", 1)
        kind_l = kind.strip().lower()
        ident_s = ident.strip()
        t = f"{kind_l}:{ident_s}"
        if kind_l in ("file", "path"):
            if kind_l == "file" and (ident_s.startswith("//") or ident_s.startswith("/")):
                parsed_u = urllib.parse.urlparse(t)
                uri_path = urllib.parse.unquote(parsed_u.path or "")
                if parsed_u.netloc and parsed_u.netloc.lower() != "localhost":
                    if re.fullmatch(r"[A-Za-z]:", parsed_u.netloc):
                        uri_path = f"{parsed_u.netloc}{uri_path}"
                    else:
                        uri_path = f"//{parsed_u.netloc}{uri_path}"
                elif re.match(r"^/[A-Za-z]:", uri_path):
                    uri_path = uri_path[1:]
                raw_path_candidate = uri_path
            else:
                raw_path_candidate = ident_s
        elif kind_l == "skill":
            head = re.split(r"[/\\:#\s]", ident_s, maxsplit=1)[0].strip().lower()
            if head == slug_l or (sname_l and head == sname_l):
                return True
            raw_path_candidate = ident_s
        elif kind_l == "plugin":
            col_pos = ident_s.find(":")
            sl_pos = min((p for p in (ident_s.find("/"), ident_s.find("\\")) if p != -1), default=-1)
            if col_pos != -1 and (sl_pos == -1 or col_pos < sl_pos):
                head, sub = ident_s.split(":", 1)
                if pname_l and head.strip().lower() == pname_l:
                    if plugin_dir is not None and ("/" in sub or "\\" in sub or "." in sub):
                        raw_path_candidate = str(plugin_dir / sub.strip())
                    else:
                        return True
                elif plugin_dir is not None and ".." in sub:
                    raw_path_candidate = str(plugin_dir.parent / head.strip() / sub.strip())
            elif sl_pos != -1:
                head, sub = re.split(r"[/\\]", ident_s, maxsplit=1)
                if pname_l and head.strip().lower() == pname_l:
                    if plugin_dir is not None:
                        raw_path_candidate = str(plugin_dir / sub)
                    else:
                        return True
                elif plugin_dir is not None and ".." in sub:
                    raw_path_candidate = str(plugin_dir.parent / head.strip() / sub)
            elif "#" in ident_s or any(c.isspace() for c in ident_s):
                head = re.split(r"[#\s]", ident_s, maxsplit=1)[0].strip().lower()
                if pname_l and head == pname_l:
                    return True
    tl = t.lower()
    if tl in (slug_l, f"skill:{slug_l}"):
        return True
    if sname_l and tl in (sname_l, f"skill:{sname_l}"):
        return True
    if pname_l and tl in (pname_l, f"plugin:{pname_l}"):
        return True
    if "/" in raw_path_candidate or "\\" in raw_path_candidate:
        rel_parts = re.split(r"[/\\]", raw_path_candidate, maxsplit=1)
        rel_head = rel_parts[0].strip().lower()
        if not Path(raw_path_candidate).is_absolute():
            is_top_level_rel = bool(plugin_dir and skill_dir and skill_dir == (plugin_dir / "skills"))
            if rel_head == slug_l or (sname_l and rel_head == sname_l):
                return True
            if skill_dir is not None and rel_head == skill_dir.name.lower():
                if is_top_level_rel and plugin_dir is not None:
                    raw_path_candidate = str(plugin_dir / raw_path_candidate)
                else:
                    return True
            elif pname_l and rel_head == pname_l:
                if plugin_dir is not None and len(rel_parts) > 1:
                    raw_path_candidate = str(plugin_dir / rel_parts[1])
                else:
                    return True
        try:
            rp = Path(raw_path_candidate).resolve()
            sibs = sibling_dirs or []
            is_top_level_dir = bool(plugin_dir and skill_dir and skill_dir == (plugin_dir / "skills"))
            if skill_dir is not None and _path_within(rp, skill_dir):
                if not (is_top_level_dir and any(_path_within(rp, sib) for sib in sibs)):
                    return True
            if plugin_dir is not None and _path_within(rp, plugin_dir):
                if not any(_path_within(rp, sib) for sib in sibs):
                    return True
        except OSError:
            pass
    return False


def _validate_catalog_budget_json(budget_path: Path) -> str | None:
    if not budget_path.is_file() or budget_path.stat().st_size == 0:
        return None
    try:
        data = read_json_object(budget_path)
    except Exception as exc:
        return f"INVALID JSON in {budget_path}: {exc}"
    entries = data.get("entries")
    if not isinstance(entries, list):
        return f"INVALID {budget_path}: missing required 'entries' list"
    total_est = data.get("enabled_skill_frontmatter_est_tokens")
    if not is_int(total_est) or total_est < 0:
        return f"INVALID {budget_path}: missing/invalid non-negative integer 'enabled_skill_frontmatter_est_tokens'"
    computed_enabled_skills = 0
    for idx, ent in enumerate(entries):
        if not isinstance(ent, dict):
            return f"INVALID {budget_path}: entries[{idx}] must be an object"
        fm = ent.get("frontmatter")
        if not isinstance(fm, dict) or not is_int(fm.get("est_tokens")) or fm["est_tokens"] < 0:
            return f"INVALID {budget_path}: entries[{idx}] missing valid frontmatter.est_tokens"
        if "enabled" in ent and not isinstance(ent["enabled"], bool):
            return f"INVALID {budget_path}: entries[{idx}] 'enabled' must be boolean (got {ent['enabled']!r})"
        if ent.get("kind") == "skill" and ent.get("enabled", True):
            computed_enabled_skills += fm["est_tokens"]
    if computed_enabled_skills != total_est:
        return f"INVALID {budget_path}: enabled_skill_frontmatter_est_tokens={total_est} != sum of enabled skill entries ({computed_enabled_skills})"
    return None


def _verify_snapshot_pair(audit_dir: Path, target_spec: str) -> list[str]:
    pre_path = audit_dir / "raw" / "pre_hashes.json"
    post_path = audit_dir / "raw" / "post_hashes.json"
    if not pre_path.is_file() or pre_path.stat().st_size == 0:
        return []
    if not post_path.is_file() or post_path.stat().st_size == 0:
        return []

    errors: list[str] = []
    pre: dict[str, Any] | None = None
    post: dict[str, Any] | None = None
    try:
        pre = read_json_object(pre_path)
    except Exception as exc:
        errors.append(f"INVALID JSON in {pre_path}: {exc}")
    try:
        post = read_json_object(post_path)
    except Exception as exc:
        errors.append(f"INVALID JSON in {post_path}: {exc}")
    if errors or pre is None or post is None:
        return errors

    pre_target = pre.get("target", "machine")
    post_target = post.get("target", "machine")
    if pre_target != target_spec:
        errors.append(f"pre_hashes.json target mismatch: expected {target_spec!r}, got {pre_target!r}")
    if post_target != target_spec:
        errors.append(f"post_hashes.json target mismatch: expected {target_spec!r}, got {post_target!r}")
    if errors:
        return errors

    try:
        diff = _diff_snapshots(pre, post)
    except ValueError as exc:
        errors.append(f"snapshot diff failed: {exc}")
        return errors

    if diff["status"] != "PASS":
        parts = []
        for key in (
            "added",
            "deleted",
            "modified",
            "symlinks_added",
            "symlinks_deleted",
            "symlinks_changed",
            "skipped_dirs_added",
            "skipped_dirs_deleted",
        ):
            if diff[key]:
                parts.append(f"{key}={len(diff[key])}")
        errors.append(f"INTEGRITY_FAILED: pre_hashes.json != post_hashes.json ({', '.join(parts)})")
    return errors


def _verify_lite(
    audit_dir: Path,
    target_spec: str,
    expected_slugs: set[str],
    inv_maps: tuple[dict[str, Path], dict[str, str | None], dict[str, Path], dict[str, list[Path]]] | None = None,
    skill_name_map: dict[str, str] | None = None,
) -> list[str]:
    errors: list[str] = []
    required = [
        audit_dir / "raw" / "pre_hashes.json",
        audit_dir / "raw" / "post_hashes.json",
        audit_dir / "raw" / "inventory.json",
        audit_dir / "raw" / "catalog_budget.json",
        audit_dir / "raw" / "lint.json",
        audit_dir / "MASTER_AUDIT_REPORT.md",
        audit_dir / "audit_ledger.json",
    ]
    for req in required:
        if not req.is_file() or req.stat().st_size == 0:
            errors.append(f"MISSING or empty required lite artifact: {req}")

    errors.extend(_verify_snapshot_pair(audit_dir, target_spec))
    budget_err = _validate_catalog_budget_json(audit_dir / "raw" / "catalog_budget.json")
    if budget_err:
        errors.append(budget_err)

    if inv_maps is None:
        inv_path = audit_dir / "raw" / "inventory.json"
        if inv_path.is_file() and inv_path.stat().st_size > 0:
            try:
                inv_maps = _build_inventory_maps(read_json_object(inv_path))
            except Exception:
                inv_maps = ({}, {}, {}, {})
        else:
            inv_maps = ({}, {}, {}, {})
    skill_dir_map, skill_plugin_map, plugin_dir_map, plugin_skill_dirs = inv_maps
    if skill_name_map is None:
        skill_name_map = {}
        inv_path_s = audit_dir / "raw" / "inventory.json"
        if inv_path_s.is_file() and inv_path_s.stat().st_size > 0:
            try:
                inv_obj_s = read_json_object(inv_path_s)
                skill_name_map = {
                    s["slug"]: s["name"]
                    for s in inv_obj_s.get("skills", [])
                    if isinstance(s, dict) and s.get("slug") and s.get("name")
                }
            except Exception:
                pass

    lint_path = audit_dir / "raw" / "lint.json"
    lint_finding_paths: list[Path] = []
    lint_error_msg: str | None = None
    if lint_path.is_file() and lint_path.stat().st_size > 0:
        lint_finding_paths, lint_error_msg = _load_lint_findings(lint_path, expected_target=target_spec)
        if lint_error_msg:
            errors.append(lint_error_msg)

    ledger_path = audit_dir / "audit_ledger.json"
    if ledger_path.is_file():
        try:
            ledger = read_json_object(ledger_path)
            if ledger.get("depth") != "lite":
                errors.append(f"lite depth requires audit_ledger.json depth='lite' (got {ledger.get('depth')!r})")
            if ledger.get("target") != target_spec:
                errors.append(f"audit_ledger.json target mismatch: expected {target_spec!r}, got {ledger.get('target')!r}")
            findings = ledger.get("findings")
            errors.extend(_validate_findings_list(findings))
            blocking_findings = [
                f for f in (findings if isinstance(findings, list) else [])
                if isinstance(f, dict)
                and f.get("severity") in BLOCKING_FINDING_SEVERITIES
                and isinstance(f.get("target"), str)
                and f["target"].strip()
            ]
            skills = ledger.get("skills")
            if not isinstance(skills, list):
                errors.append("audit_ledger.json missing required 'skills' list")
            else:
                seen_slugs: set[str] = set()
                for s in skills:
                    if not isinstance(s, dict):
                        errors.append("audit_ledger.json skills entries must be objects")
                        continue
                    slug = s.get("slug")
                    if not isinstance(slug, str) or not slug.strip():
                        errors.append("audit_ledger.json skill entry missing non-empty 'slug'")
                        continue
                    if slug in seen_slugs:
                        errors.append(f"audit_ledger.json duplicate skill slug: {slug!r}")
                    seen_slugs.add(slug)
                    if s.get("pristine") is not None:
                        errors.append(f"lite depth requires pristine=null (skill={slug!r}, got {s.get('pristine')!r})")
                    cert = s.get("certification")
                    if cert not in {"STATIC_CLEAN", "NEEDS_WORK"}:
                        errors.append(f"lite depth requires certification in {{'STATIC_CLEAN', 'NEEDS_WORK'}} (skill={slug!r}, got {cert!r})")
                    if cert == "STATIC_CLEAN":
                        if lint_error_msg is None and lint_path.is_file() and lint_path.stat().st_size > 0:
                            if _skill_has_lint_findings(
                                slug,
                                lint_finding_paths,
                                skill_dir_map,
                                skill_plugin_map,
                                plugin_dir_map,
                                plugin_skill_dirs,
                            ):
                                errors.append(
                                    f"audit_ledger.json skill {slug!r}: cannot be STATIC_CLEAN with lint findings in raw/lint.json"
                                )
                        pname = skill_plugin_map.get(slug)
                        sdir = skill_dir_map.get(slug)
                        sname = skill_name_map.get(slug)
                        pdir = plugin_dir_map.get(pname) if pname else None
                        sibs = [d for d in plugin_skill_dirs.get(pname, []) if d != sdir] if pname else []
                        for bf in blocking_findings:
                            if _finding_targets_skill(bf["target"], slug, pname, skill_name=sname, skill_dir=sdir, plugin_dir=pdir, sibling_dirs=sibs):
                                errors.append(
                                    f"audit_ledger.json skill {slug!r}: cannot be STATIC_CLEAN with {bf['severity']} finding {bf.get('id', '?')!r} targeting {bf['target']!r}"
                                )
                    if s.get("disposition") not in VALID_DISPOSITIONS:
                        errors.append(f"audit_ledger.json skill {slug!r}: invalid disposition={s.get('disposition')!r}")
                missing = sorted(expected_slugs - seen_slugs)
                if missing:
                    errors.append(f"audit_ledger.json missing expected skills: {missing}")
                extra = sorted(seen_slugs - expected_slugs)
                if extra:
                    errors.append(f"audit_ledger.json contains unexpected skills: {extra}")
            if isinstance(findings, list) and findings:
                rem_path = audit_dir / "REMEDIATION_PLAN.md"
                if not rem_path.is_file() or rem_path.stat().st_size == 0:
                    errors.append("MISSING or empty REMEDIATION_PLAN.md (audit_ledger.json has findings)")
        except Exception as exc:
            errors.append(f"INVALID JSON in {ledger_path}: {exc}")
    return errors


def _verify_checkpoints(audit_dir: Path, expected_slugs: set[str]) -> list[str]:
    errors: list[str] = []
    cp_dir = audit_dir / "checkpoints"
    if not cp_dir.is_dir():
        errors.append(f"MISSING checkpoints directory for machine standard audit: {cp_dir}")
        return errors
    cp_files = sorted(cp_dir.glob("*.json"))
    if not cp_files:
        errors.append(f"NO checkpoint JSON files found in {cp_dir}")
        return errors

    covered: set[str] = set()
    for cf in cp_files:
        try:
            d = read_json_object(cf)
        except Exception as exc:
            errors.append(f"INVALID JSON in {cf}: {exc}")
            continue
        if not isinstance(d.get("lead"), str) or not d["lead"].strip():
            errors.append(f"{cf.name}: missing non-empty 'lead'")
        if d.get("status") != "DONE":
            errors.append(f"{cf.name}: status must be 'DONE' (got {d.get('status')!r})")
        sc = d.get("skills_completed")
        if not isinstance(sc, list) or any(not isinstance(x, str) or not x.strip() for x in sc):
            errors.append(f"{cf.name}: skills_completed must be a list of non-empty strings")
        else:
            covered.update(sc)
        fc = d.get("findings_count")
        if not isinstance(fc, dict):
            errors.append(f"{cf.name}: findings_count must be an object")
        else:
            for sev in VALID_SEVERITIES:
                val = fc.get(sev)
                if not is_int(val) or val < 0:
                    errors.append(f"{cf.name}: findings_count[{sev!r}] must be non-negative int (got {val!r})")

    missing = sorted(expected_slugs - covered)
    if missing:
        errors.append(f"checkpoints missing skills_completed coverage for: {missing}")
    return errors


VALID_STANDARD_CERTIFICATIONS = {"PRISTINE", "NEEDS_WORK"}
VALID_ADHERENCE_ARMS = {"green", "red"}

_FILE_READ_TOOLS = {
    "read_file", "view_file", "open_file", "cat", "read", "get_file", "view_file_outline",
}
_SHELL_EXEC_TOOLS = {
    "run_command", "bash", "shell", "powershell", "pwsh", "exec", "execute", "run_script", "terminal",
}
_PATH_ARG_KEYS = {
    "path", "file_path", "filepath", "absolute_path", "absolutepath",
    "target_file", "targetfile", "filename", "file", "uri",
}
_CMD_ARG_KEYS = {"commandline", "command_line", "command", "cmd", "script"}
_TOOL_CALL_EVENT_TYPES = {
    "tooluse", "toolcall", "toolinvocation", "toolrequest", "functioncall", "mcpcall", "mcptoolcall", "servertoolcall",
}
_TOOL_CALL_NESTED_KEYS = (
    "tool_use", "toolUse", "tool_call", "toolCall", "function_call", "functionCall", "mcp_call", "mcpCall",
)
_TOOL_CALL_LIST_KEYS = ("tool_calls", "toolCalls", "function_calls", "functionCalls", "tool_uses", "toolUses")


def _parse_csv_list(raw: str | None) -> list[str]:
    if not raw:
        return []
    seen: set[str] = set()
    out: list[str] = []
    for part in raw.split(","):
        s = part.strip()
        if not s:
            continue
        key = s.lower()
        if key not in seen:
            seen.add(key)
            out.append(s)
    return out


def _unquote_arg_str(val: str) -> str:
    s = val.strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        try:
            decoded = json.loads(s)
            if isinstance(decoded, str):
                return decoded
        except json.JSONDecodeError:
            pass
    return val


def _parse_tool_args(raw_args: Any) -> dict[str, Any]:
    if isinstance(raw_args, dict):
        return {str(k): (_unquote_arg_str(v) if isinstance(v, str) else v) for k, v in raw_args.items()}
    if isinstance(raw_args, str):
        s = raw_args.strip()
        if not s:
            return {}
        try:
            decoded = json.loads(s)
            if isinstance(decoded, dict):
                return {str(k): (_unquote_arg_str(v) if isinstance(v, str) else v) for k, v in decoded.items()}
        except json.JSONDecodeError:
            pass
        return {"_raw": raw_args}
    return {}


def _extract_single_tool_entry(item: Any) -> tuple[str, dict[str, Any]] | None:
    if not isinstance(item, dict):
        return None
    fn = item.get("function")
    if isinstance(fn, dict) and isinstance(fn.get("name"), str) and fn["name"].strip():
        return fn["name"].strip(), _parse_tool_args(fn.get("arguments", fn.get("args", fn.get("input"))))
    for name_key in ("name", "tool", "tool_name", "toolName", "function_name", "functionName"):
        raw_name = item.get(name_key)
        if isinstance(raw_name, str) and raw_name.strip():
            raw_args = None
            for ak in ("args", "arguments", "input", "parameters", "params"):
                if ak in item and item[ak] is not None:
                    raw_args = item[ak]
                    break
            return raw_name.strip(), _parse_tool_args(raw_args)
    return None


def _extract_tool_calls_from_record(obj: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    calls: list[tuple[str, dict[str, Any]]] = []
    for lk in _TOOL_CALL_LIST_KEYS:
        seq = obj.get(lk)
        if isinstance(seq, list):
            for entry in seq:
                parsed = _extract_single_tool_entry(entry)
                if parsed is not None:
                    calls.append(parsed)

    content = obj.get("content")
    if isinstance(content, list):
        for block in content:
            if not isinstance(block, dict):
                continue
            btype = str(block.get("type", "")).strip().lower().replace("_", "").replace("-", "")
            if btype in _TOOL_CALL_EVENT_TYPES:
                parsed = _extract_single_tool_entry(block)
                if parsed is not None:
                    calls.append(parsed)

    for nk in _TOOL_CALL_NESTED_KEYS:
        nested = obj.get(nk)
        if isinstance(nested, dict):
            parsed = _extract_single_tool_entry(nested)
            if parsed is not None:
                calls.append(parsed)

    if not calls:
        # Flat single-event record shapes
        ev_type = str(obj.get("type") or obj.get("event") or obj.get("kind") or "").strip().lower().replace("_", "").replace("-", "")
        if (
            isinstance(obj.get("tool"), str)
            or isinstance(obj.get("tool_name"), str)
            or isinstance(obj.get("toolName"), str)
            or isinstance(obj.get("function_name"), str)
            or isinstance(obj.get("functionName"), str)
            or (ev_type in _TOOL_CALL_EVENT_TYPES and isinstance(obj.get("name"), str))
        ):
            parsed = _extract_single_tool_entry(obj)
            if parsed is not None:
                calls.append(parsed)
    return calls


def _record_is_model_turn(obj: dict[str, Any], calls: list[tuple[str, dict[str, Any]]]) -> bool:
    if calls:
        return True
    if str(obj.get("role", "")).strip().lower() == "assistant":
        return True
    if str(obj.get("source", "")).strip().upper() == "MODEL" and str(obj.get("type", "")).strip().upper() == "PLANNER_RESPONSE":
        return True
    return False


def _norm_slash_path(raw: str) -> str:
    return raw.strip().strip('"').strip("'").replace("\\", "/").rstrip("/")


def _is_red_forbidden_path(raw_path: str, audit_dir: Path | None) -> bool:
    norm = _norm_slash_path(raw_path)
    if not norm:
        return False
    norm_low = norm.lower()
    if audit_dir is not None:
        audit_resolved = audit_dir.resolve()
        audit_norm = _norm_slash_path(str(audit_resolved)).lower()
        if norm_low == audit_norm or norm_low.startswith(audit_norm + "/"):
            return False
        try:
            cand = Path(raw_path.strip().strip('"').strip("'"))
            if cand.is_absolute() and _path_within(cand.resolve(), audit_resolved):
                return False
        except OSError:
            pass
    base = norm_low.rsplit("/", 1)[-1]
    if base == "skill.md":
        return True
    if "/.agents/" in norm_low or norm_low.startswith(".agents/") or norm_low.endswith("/.agents"):
        return True
    if "/.gemini/" in norm_low or norm_low.startswith(".gemini/") or norm_low.endswith("/.gemini"):
        return True
    return False


def _match_skill_artifact(
    raw_path: str,
    skill_file: Path,
    skill_dir: Path,
) -> tuple[bool, str | None, str | None]:
    """Return (is_skill_md, ref_rel_posix, script_rel_posix) for a candidate file path."""
    cleaned = raw_path.strip().strip('"').strip("'")
    if not cleaned:
        return False, None, None
    norm = _norm_slash_path(cleaned)
    norm_low = norm.lower()
    skill_file_norm = _norm_slash_path(str(skill_file)).lower()
    skill_dir_norm = _norm_slash_path(str(skill_dir)).lower()

    is_skill_md = False
    ref_rel: str | None = None
    script_rel: str | None = None

    rel_from_skill: str | None = None
    try:
        p = Path(cleaned)
        if p.is_absolute():
            rp = p.resolve()
            if rp == skill_file:
                return True, None, None
            if _path_within(rp, skill_dir):
                rel_from_skill = rp.relative_to(skill_dir).as_posix()
    except OSError:
        pass

    if rel_from_skill is None:
        if norm_low == skill_file_norm or norm_low == "skill.md" or norm_low.endswith(f"/{skill_dir.name.lower()}/skill.md"):
            is_skill_md = True
        elif norm_low.startswith(skill_dir_norm + "/"):
            rel_from_skill = norm[len(skill_dir_norm) + 1 :]
        elif norm_low.startswith("references/") or norm_low.startswith("scripts/"):
            rel_from_skill = norm
        else:
            for marker in ("/references/", "/scripts/"):
                idx = norm_low.find(marker)
                if idx != -1:
                    rel_from_skill = norm[idx + 1 :]
                    break

    if rel_from_skill:
        rel_low = rel_from_skill.lower()
        if rel_low == "skill.md":
            is_skill_md = True
        elif rel_low.startswith("references/"):
            ref_rel = rel_from_skill
        elif rel_low.startswith("scripts/"):
            script_rel = rel_from_skill
    return is_skill_md, ref_rel, script_rel


def _extract_command_skill_scripts(cmd_text: str, skill_dir: Path) -> list[str]:
    """Detect references to files under skill_dir/scripts/ inside a shell command string."""
    scripts_dir = skill_dir / "scripts"
    if not scripts_dir.is_dir():
        return []
    cmd_norm = cmd_text.replace("\\", "/").lower()
    hits: list[str] = []
    for sf in sorted(scripts_dir.rglob("*")):
        if not sf.is_file():
            continue
        rel_posix = sf.relative_to(skill_dir).as_posix()
        rel_low = rel_posix.lower()
        abs_low = _norm_slash_path(str(sf.resolve())).lower()
        if abs_low in cmd_norm or rel_low in cmd_norm:
            hits.append(rel_posix)
            continue
        # Also match script filename as a standalone token in the command
        if re.search(rf"(?<![a-z0-9_.-]){re.escape(sf.name.lower())}(?![a-z0-9_.-])", cmd_norm):
            hits.append(rel_posix)
    return hits


def _extract_command_red_contamination(cmd_text: str, audit_dir: Path | None) -> list[str]:
    """Detect forbidden SKILL.md / .agents / .gemini path accesses in a shell command on RED runs."""
    hits: list[str] = []
    for tok in re.findall(r"""(?:"[^"]+"|'[^']+'|\S+)""", cmd_text):
        cleaned = tok.strip().strip('"').strip("'").rstrip(";,)")
        if not cleaned:
            continue
        if _is_red_forbidden_path(cleaned, audit_dir):
            hits.append(cleaned)
    return hits


def analyze_transcript_adherence(
    transcript_path: Path,
    skill_path: Path,
    *,
    arm: str = "green",
    required_tools: list[str] | None = None,
    forbidden_tools: list[str] | None = None,
    required_refs: list[str] | None = None,
    audit_dir: Path | None = None,
) -> dict[str, Any]:
    """Deterministically analyze a worker transcript.jsonl for post-routing adherence."""
    arm_norm = str(arm).strip().lower()
    if arm_norm not in VALID_ADHERENCE_ARMS:
        raise ValueError(f"Invalid arm {arm!r}; expected one of {sorted(VALID_ADHERENCE_ARMS)}.")

    tpath = Path(transcript_path)
    if not tpath.is_file():
        raise ValueError(f"Transcript file not found: {tpath}")
    spath = Path(skill_path)
    if not spath.is_file():
        raise ValueError(f"Skill file not found: {spath}")
    skill_file = spath.resolve()
    skill_dir = skill_file.parent

    req_tools = [t.strip() for t in (required_tools or []) if t.strip()]
    forb_tools = [t.strip() for t in (forbidden_tools or []) if t.strip()]
    req_refs = [r.strip() for r in (required_refs or []) if r.strip()]

    overlap = sorted({t.lower() for t in req_tools} & {t.lower() for t in forb_tools})
    if overlap:
        raise ValueError(f"Tools cannot be both required and forbidden: {overlap}")

    try:
        raw = tpath.read_bytes().decode("utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"Failed to read UTF-8 transcript {tpath}: {exc}") from exc
    if not raw.strip():
        raise ValueError(f"Transcript file is empty: {tpath}")

    records: list[dict[str, Any]] = []
    for lineno, line in enumerate(re.split(r"\r\n|\n|\r", raw), start=1):
        s = line.strip()
        if not s:
            continue
        try:
            obj = json.loads(s)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Malformed JSON on line {lineno} of {tpath}: {exc}") from exc
        if not isinstance(obj, dict):
            raise ValueError(f"Expected JSON object on line {lineno} of {tpath}, got {type(obj).__name__}")
        records.append(obj)

    if not records:
        raise ValueError(f"Transcript file contains no JSONL records: {tpath}")

    req_tools_low = {t.lower() for t in req_tools}
    tool_sequence: list[str] = []
    tools_called_low: set[str] = set()
    skill_md_read = False
    turn_to_skill_read: int | None = None
    turn_to_first_relevant: int | None = None
    first_tool_turn: int | None = None
    references_read: set[str] = set()
    scripts_invoked: set[str] = set()
    contaminated_paths: list[str] = []
    seen_contam: set[str] = set()

    turn_num = 0
    for rec in records:
        calls = _extract_tool_calls_from_record(rec)
        if _record_is_model_turn(rec, calls):
            turn_num += 1
        cur_turn = max(turn_num, 1)
        for tool_name, targs in calls:
            tool_sequence.append(tool_name)
            tlow = tool_name.lower()
            tools_called_low.add(tlow)
            if first_tool_turn is None:
                first_tool_turn = cur_turn
            relevant_here = tlow in req_tools_low

            # Inspect path-like arguments
            candidate_paths: list[str] = []
            for ak, av in targs.items():
                if isinstance(av, str) and av.strip() and (ak.lower() in _PATH_ARG_KEYS or tlow in _FILE_READ_TOOLS):
                    candidate_paths.append(av)

            for cp in candidate_paths:
                is_sk, ref_rel, scr_rel = _match_skill_artifact(cp, skill_file, skill_dir)
                if is_sk:
                    skill_md_read = True
                    if turn_to_skill_read is None:
                        turn_to_skill_read = cur_turn
                    relevant_here = True
                if ref_rel is not None:
                    references_read.add(ref_rel)
                    relevant_here = True
                if scr_rel is not None:
                    scripts_invoked.add(scr_rel)
                    relevant_here = True
                if arm_norm == "red" and _is_red_forbidden_path(cp, audit_dir):
                    ck = cp.lower()
                    if ck not in seen_contam:
                        seen_contam.add(ck)
                        contaminated_paths.append(cp)

            # Inspect shell command strings for script invocations & RED contamination
            if tlow in _SHELL_EXEC_TOOLS or any(k.lower() in _CMD_ARG_KEYS for k in targs):
                for ak, av in targs.items():
                    if not isinstance(av, str) or not av.strip():
                        continue
                    if ak.lower() in _CMD_ARG_KEYS or ak == "_raw":
                        for hit_scr in _extract_command_skill_scripts(av, skill_dir):
                            scripts_invoked.add(hit_scr)
                            relevant_here = True
                        if arm_norm == "red":
                            for cpath in _extract_command_red_contamination(av, audit_dir):
                                ck = cpath.lower()
                                if ck not in seen_contam:
                                    seen_contam.add(ck)
                                    contaminated_paths.append(cpath)

            if relevant_here and turn_to_first_relevant is None:
                turn_to_first_relevant = cur_turn

    if turn_to_first_relevant is None:
        turn_to_first_relevant = first_tool_turn

    required_checks = 0
    passed_checks = 0
    violations: list[str] = []

    if arm_norm == "green":
        required_checks += 1
        if skill_md_read:
            passed_checks += 1
        else:
            violations.append(f"SKILL_NOT_READ: target SKILL.md ({skill_file.name}) was not read during GREEN run")
    else:
        required_checks += 1
        if not contaminated_paths:
            passed_checks += 1
        else:
            for cp in contaminated_paths:
                violations.append(f"RED_CONTAMINATION: forbidden skill/config path accessed: {cp}")

    for rt in req_tools:
        required_checks += 1
        if rt.lower() in tools_called_low:
            passed_checks += 1
        else:
            violations.append(f"MISSING_REQUIRED_TOOL: {rt}")

    for ft in forb_tools:
        required_checks += 1
        if ft.lower() not in tools_called_low:
            passed_checks += 1
        else:
            violations.append(f"FORBIDDEN_TOOL_USED: {ft}")

    refs_sorted = sorted(references_read)
    refs_low = {r.lower() for r in refs_sorted}
    refs_basenames_low = {r.rsplit("/", 1)[-1].lower() for r in refs_sorted}
    for rr in req_refs:
        required_checks += 1
        rr_norm = _norm_slash_path(rr).lower()
        if rr_norm in refs_low or rr_norm in refs_basenames_low or f"references/{rr_norm}" in refs_low:
            passed_checks += 1
        else:
            violations.append(f"MISSING_REQUIRED_REF: {rr}")

    scripts_sorted = sorted(scripts_invoked)
    adherence_score = round(passed_checks / required_checks, 6) if required_checks > 0 else 1.0
    return {
        "status": "PASS" if not violations else "FAIL",
        "arm": arm_norm,
        "transcript": str(tpath),
        "skill_path": str(skill_file),
        "skill_md_read": skill_md_read,
        "contaminated": bool(contaminated_paths),
        "contaminated_paths": contaminated_paths,
        "references_read": refs_sorted,
        "scripts_invoked": scripts_sorted,
        "references_used": bool(refs_sorted),
        "scripts_used": bool(scripts_sorted),
        "tool_sequence": tool_sequence,
        "turn_to_skill_read": turn_to_skill_read,
        "turn_to_first_relevant_action": turn_to_first_relevant,
        "required_checks": required_checks,
        "passed_checks": passed_checks,
        "adherence_score": adherence_score,
        "violations": violations,
    }


def cmd_check_adherence(args: argparse.Namespace) -> int:
    try:
        res = analyze_transcript_adherence(
            transcript_path=Path(args.transcript),
            skill_path=Path(args.skill_path),
            arm=args.arm,
            required_tools=_parse_csv_list(args.required_tools),
            forbidden_tools=_parse_csv_list(args.forbidden_tools),
            required_refs=_parse_csv_list(args.required_refs),
            audit_dir=Path(args.audit_dir) if args.audit_dir else None,
        )
    except (ValueError, OSError) as exc:
        print(json.dumps({"status": "ERROR", "error": str(exc)}, indent=2), file=sys.stderr)
        return 2

    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(res, indent=2), encoding="utf-8")
    print(json.dumps(res, indent=2))
    return 0 if res["status"] == "PASS" else 1


def _validate_adherence_block(slug: str, d: dict[str, Any], green: dict[str, Any]) -> list[str]:
    """Validate optional tdd/<slug>.json adherence block and check consistency with green/pristine."""
    if "adherence" not in d or d["adherence"] is None:
        return []
    adh = d["adherence"]
    if not isinstance(adh, dict):
        return [f"{slug}: adherence must be an object (got {type(adh).__name__})"]
    errs: list[str] = []
    req_c = adh.get("required_checks")
    pass_c = adh.get("passed_checks")
    if not is_int(req_c) or req_c < 0:
        errs.append(f"{slug}: adherence.required_checks must be non-negative int (got {req_c!r})")
    if not is_int(pass_c) or pass_c < 0 or (is_int(req_c) and pass_c > req_c):
        errs.append(f"{slug}: adherence.passed_checks must be int in 0..required_checks (got {pass_c!r})")

    viols = adh.get("violations")
    if not isinstance(viols, list) or any(not isinstance(v, str) or not v.strip() for v in viols):
        errs.append(f"{slug}: adherence.violations must be a list of non-empty strings")
    elif is_int(req_c) and is_int(pass_c) and pass_c < req_c and len(viols) == 0:
        errs.append(f"{slug}: adherence.passed_checks ({pass_c}) < required_checks ({req_c}) requires non-empty violations")

    t_read = adh.get("turn_to_skill_read")
    if t_read is not None and (not is_int(t_read) or t_read < 1):
        errs.append(f"{slug}: adherence.turn_to_skill_read must be null or positive int (got {t_read!r})")

    refs_read = adh.get("references_read")
    if not isinstance(refs_read, list) or any(not isinstance(r, str) or not r.strip() for r in refs_read):
        errs.append(f"{slug}: adherence.references_read must be a list of non-empty strings")
    else:
        g_refs = green.get("references_used")
        if isinstance(g_refs, bool) and bool(refs_read) != g_refs:
            errs.append(
                f"{slug}: adherence.references_read ({len(refs_read)} item(s)) contradicts green.references_used={g_refs!r}"
            )

    scripts_inv = adh.get("scripts_invoked")
    if not isinstance(scripts_inv, list) or any(not isinstance(s, str) or not s.strip() for s in scripts_inv):
        errs.append(f"{slug}: adherence.scripts_invoked must be a list of non-empty strings")
    else:
        g_scripts = green.get("scripts_used")
        if isinstance(g_scripts, bool) and bool(scripts_inv) != g_scripts:
            errs.append(
                f"{slug}: adherence.scripts_invoked ({len(scripts_inv)} item(s)) contradicts green.scripts_used={g_scripts!r}"
            )

    if d.get("pristine") is True and isinstance(viols, list) and len(viols) > 0:
        errs.append(f"{slug}: pristine=true requires adherence.violations=[] (got {len(viols)} violation(s))")
    return errs


def _verify_standard_deliverables(
    audit_dir: Path,
    target_spec: str,
    expected_slugs: set[str],
    tdd_results: dict[str, dict[str, Any]],
    skill_plugin_map: dict[str, str | None],
    skill_dir_map: dict[str, Path] | None = None,
    skill_name_map: dict[str, str] | None = None,
    plugin_dir_map: dict[str, Path] | None = None,
    plugin_skill_dirs: dict[str, list[Path]] | None = None,
) -> list[str]:
    errors: list[str] = []
    for raw_req in (
        audit_dir / "raw" / "catalog_budget.json",
        audit_dir / "raw" / "lint.json",
        audit_dir / "raw" / "pre_hashes.json",
        audit_dir / "raw" / "post_hashes.json",
    ):
        if not raw_req.is_file() or raw_req.stat().st_size == 0:
            errors.append(f"MISSING or empty required Phase 0/4 artifact: {raw_req}")

    errors.extend(_verify_snapshot_pair(audit_dir, target_spec))
    budget_err = _validate_catalog_budget_json(audit_dir / "raw" / "catalog_budget.json")
    if budget_err:
        errors.append(budget_err)

    report_path = audit_dir / "MASTER_AUDIT_REPORT.md"
    if not report_path.is_file() or report_path.stat().st_size == 0:
        errors.append(f"MISSING or empty MASTER_AUDIT_REPORT.md: {report_path}")

    ledger_path = audit_dir / "audit_ledger.json"
    if not ledger_path.is_file():
        errors.append(f"MISSING required Phase 4 artifact: {ledger_path}")
    else:
        try:
            ledger = read_json_object(ledger_path)
            if ledger.get("depth") != "standard":
                errors.append(f"standard depth requires audit_ledger.json depth='standard' (got {ledger.get('depth')!r})")
            if ledger.get("target") != target_spec:
                errors.append(f"audit_ledger.json target mismatch: expected {target_spec!r}, got {ledger.get('target')!r}")
            findings = ledger.get("findings")
            errors.extend(_validate_findings_list(findings))
            blocking_findings = [
                f for f in (findings if isinstance(findings, list) else [])
                if isinstance(f, dict)
                and f.get("severity") in BLOCKING_FINDING_SEVERITIES
                and isinstance(f.get("target"), str)
                and f["target"].strip()
            ]
            skills = ledger.get("skills")
            if not isinstance(skills, list):
                errors.append("audit_ledger.json missing required 'skills' list")
            else:
                seen_slugs: set[str] = set()
                for s in skills:
                    if not isinstance(s, dict):
                        errors.append("audit_ledger.json skills entries must be objects")
                        continue
                    slug = s.get("slug")
                    if not isinstance(slug, str) or not slug.strip():
                        errors.append("audit_ledger.json skill entry missing non-empty 'slug'")
                        continue
                    if slug in seen_slugs:
                        errors.append(f"audit_ledger.json duplicate skill slug: {slug!r}")
                    seen_slugs.add(slug)
                    cert = s.get("certification")
                    if cert not in VALID_STANDARD_CERTIFICATIONS:
                        errors.append(f"audit_ledger.json skill {slug!r}: invalid standard certification={cert!r}")
                    pristine = s.get("pristine")
                    if not isinstance(pristine, bool):
                        errors.append(f"audit_ledger.json skill {slug!r}: standard depth requires boolean pristine (got {pristine!r})")
                    elif cert in VALID_STANDARD_CERTIFICATIONS and pristine != (cert == "PRISTINE"):
                        errors.append(f"audit_ledger.json skill {slug!r}: pristine={pristine!r} contradicts certification={cert!r}")
                    pname = skill_plugin_map.get(slug)
                    sdir = skill_dir_map.get(slug) if skill_dir_map else None
                    sname = skill_name_map.get(slug) if skill_name_map else None
                    pdir = plugin_dir_map.get(pname) if (plugin_dir_map and pname) else None
                    sibs = [d for d in plugin_skill_dirs.get(pname, []) if d != sdir] if (plugin_skill_dirs and pname) else []
                    targeted_bfs = [
                        bf for bf in blocking_findings
                        if _finding_targets_skill(bf["target"], slug, pname, skill_name=sname, skill_dir=sdir, plugin_dir=pdir, sibling_dirs=sibs)
                    ]
                    if pristine is True or cert == "PRISTINE":
                        for bf in targeted_bfs:
                            errors.append(
                                f"audit_ledger.json skill {slug!r}: cannot be PRISTINE/pristine=true with {bf['severity']} finding {bf.get('id', '?')!r} targeting {bf['target']!r}"
                            )
                    if s.get("disposition") not in VALID_DISPOSITIONS:
                        errors.append(f"audit_ledger.json skill {slug!r}: invalid disposition={s.get('disposition')!r}")
                    if slug in tdd_results:
                        tdd = tdd_results[slug]
                        if pristine != tdd.get("pristine"):
                            errors.append(f"audit_ledger.json skill {slug!r}: pristine={pristine!r} != tdd pristine={tdd.get('pristine')!r}")
                        if s.get("disposition") != tdd.get("disposition"):
                            errors.append(f"audit_ledger.json skill {slug!r}: disposition={s.get('disposition')!r} != tdd disposition={tdd.get('disposition')!r}")
                        for bf in targeted_bfs:
                            sev = bf.get("severity")
                            if sev in ("CRITICAL", "HIGH") and tdd.get("has_high_or_critical_finding") is not True:
                                errors.append(
                                    f"audit_ledger.json skill {slug!r}: has {sev} finding {bf.get('id', '?')!r} targeting {bf['target']!r} but tdd/{slug}.json has_high_or_critical_finding={tdd.get('has_high_or_critical_finding')!r}"
                                )
                            elif sev in ("MEDIUM", "LOW") and tdd.get("has_medium_or_low_finding") is not True:
                                errors.append(
                                    f"audit_ledger.json skill {slug!r}: has {sev} finding {bf.get('id', '?')!r} targeting {bf['target']!r} but tdd/{slug}.json has_medium_or_low_finding={tdd.get('has_medium_or_low_finding')!r}"
                                )
                missing = sorted(expected_slugs - seen_slugs)
                if missing:
                    errors.append(f"audit_ledger.json missing expected skills: {missing}")
                extra = sorted(seen_slugs - expected_slugs)
                if extra:
                    errors.append(f"audit_ledger.json contains unexpected skills: {extra}")

            if isinstance(findings, list) and findings:
                rem_path = audit_dir / "REMEDIATION_PLAN.md"
                if not rem_path.is_file() or rem_path.stat().st_size == 0:
                    errors.append("MISSING or empty REMEDIATION_PLAN.md (audit_ledger.json has findings)")
        except Exception as exc:
            errors.append(f"INVALID JSON in {ledger_path}: {exc}")

    if target_spec == "machine" and expected_slugs:
        domains_dir = audit_dir / "domains"
        if not domains_dir.is_dir():
            errors.append(f"MISSING domains directory for machine standard audit: {domains_dir}")
        else:
            non_empty_md = [f for f in domains_dir.glob("*.md") if f.is_file() and f.stat().st_size > 0]
            if not non_empty_md:
                errors.append(f"NO non-empty domain report .md files found in {domains_dir}")
    return errors


def cmd_verify(args: argparse.Namespace) -> int:
    audit_dir = Path(args.audit_dir)
    inv_path = audit_dir / "raw" / "inventory.json"
    if not inv_path.is_file():
        print(f"ERROR: missing inventory.json at {inv_path}", file=sys.stderr)
        return 2

    try:
        inv = read_json_object(inv_path)
    except Exception as exc:
        print(f"ERROR: failed to parse inventory.json at {inv_path}: {exc}", file=sys.stderr)
        return 2
    depth = args.depth
    include_disabled = bool(getattr(args, "include_disabled", False))
    target_spec = args.target if args.target is not None else (inv.get("target") or "machine")
    if isinstance(target_spec, str) and target_spec.strip().lower() == "machine":
        target_spec = "machine"

    try:
        inv_maps = _build_inventory_maps(inv)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if depth == "lite":
        if target_spec != "machine":
            try:
                resolved = resolve_target(inv, target_spec)
            except (ValueError, LookupError) as exc:
                print(f"ERROR: {exc}", file=sys.stderr)
                return 2
            target_spec = resolved["spec"]
            if any(not isinstance(s, dict) or not isinstance(s.get("slug"), str) or not s["slug"].strip() for s in resolved["skills"]):
                print("ERROR: malformed inventory.json: skill entry missing non-empty 'slug'", file=sys.stderr)
                return 2
            lite_expected = {s["slug"] for s in resolved["skills"]}
        else:
            raw_skills = inv.get("skills", [])
            if not isinstance(raw_skills, list) or any(not isinstance(s, dict) or not isinstance(s.get("slug"), str) or not s["slug"].strip() for s in raw_skills):
                print("ERROR: malformed inventory.json: 'skills' entries must be objects with non-empty 'slug'", file=sys.stderr)
                return 2
            if any("enabled" in s and not isinstance(s["enabled"], bool) for s in raw_skills):
                print("ERROR: malformed inventory.json: skill 'enabled' must be boolean", file=sys.stderr)
                return 2
            lite_expected = {
                s["slug"]
                for s in raw_skills
                if s.get("ownership") != "BUILTIN" and (include_disabled or s.get("enabled", True))
            }
        skill_name_map_lite = {
            s["slug"]: s["name"]
            for s in inv.get("skills", [])
            if isinstance(s, dict) and isinstance(s.get("slug"), str) and s["slug"] and isinstance(s.get("name"), str) and s["name"]
        }
        errors = _verify_lite(audit_dir, target_spec, lite_expected, inv_maps=inv_maps, skill_name_map=skill_name_map_lite)
        result = {
            "status": "PASS" if not errors else "FAIL",
            "depth": "lite",
            "target": target_spec,
            "include_disabled": include_disabled,
            "error_count": len(errors),
            "errors": errors,
        }
        print(json.dumps(result, indent=2))
        return 0 if not errors else 1

    # Standard depth
    if target_spec != "machine":
        try:
            resolved = resolve_target(inv, target_spec)
        except (ValueError, LookupError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        target_spec = resolved["spec"]
        if resolved["kind"] == "skill" and resolved["skills"][0].get("ownership") == "BUILTIN":
            print(f"ERROR: standard TDD verify does not apply to built-in skill {target_spec!r}", file=sys.stderr)
            return 2
        if any(not isinstance(s, dict) or not isinstance(s.get("slug"), str) or not s["slug"].strip() for s in resolved["skills"]):
            print("ERROR: malformed inventory.json: skill entry missing non-empty 'slug'", file=sys.stderr)
            return 2
        expected = [s["slug"] for s in resolved["skills"] if s.get("ownership") != "BUILTIN"]
    else:
        raw_skills = inv.get("skills", [])
        if not isinstance(raw_skills, list) or any(not isinstance(s, dict) or not isinstance(s.get("slug"), str) or not s["slug"].strip() for s in raw_skills):
            print("ERROR: malformed inventory.json: 'skills' entries must be objects with non-empty 'slug'", file=sys.stderr)
            return 2
        if any("enabled" in s and not isinstance(s["enabled"], bool) for s in raw_skills):
            print("ERROR: malformed inventory.json: skill 'enabled' must be boolean", file=sys.stderr)
            return 2
        expected = [
            s["slug"]
            for s in raw_skills
            if s.get("ownership") != "BUILTIN" and (include_disabled or s.get("enabled", True))
        ]

    skill_dir_map, skill_plugin_map, plugin_dir_map, plugin_skill_dirs = inv_maps

    errors: list[str] = []
    lint_path = audit_dir / "raw" / "lint.json"
    lint_finding_paths, lint_error_msg = _load_lint_findings(lint_path, expected_target=target_spec)
    if lint_error_msg:
        errors.append(lint_error_msg)

    tdd_dir = audit_dir / "tdd"
    global_ids: dict[str, str] = {}
    tdd_results: dict[str, dict[str, Any]] = {}

    if tdd_dir.is_dir():
        expected_set = set(expected)
        for tf in sorted(tdd_dir.glob("*.json")):
            if tf.stem not in expected_set:
                errors.append(f"ORPHAN TDD checkpoint not in target scope: {tf.name}")

    for slug in expected:
        fp = tdd_dir / f"{slug}.json"
        if not fp.is_file():
            errors.append(f"MISSING TDD checkpoint: {fp}")
            continue
        try:
            d = read_json_object(fp)
        except Exception as exc:
            errors.append(f"INVALID JSON in {fp}: {exc}")
            continue
        tdd_results[slug] = d

        if d.get("slug") != slug:
            errors.append(f"{slug}: slug field ({d.get('slug')!r}) != filename stem ({slug!r})")
        if d.get("skill_type") not in VALID_SKILL_TYPES:
            errors.append(f"{slug}: invalid skill_type={d.get('skill_type')!r}")
        if d.get("exec_mode") not in VALID_EXEC_MODES:
            errors.append(f"{slug}: invalid exec_mode={d.get('exec_mode')!r}")

        assertions = d.get("assertions")
        if (
            not isinstance(assertions, list)
            or not (3 <= len(assertions) <= 6)
            or any(not isinstance(a, str) or not a.strip() for a in assertions)
        ):
            errors.append(f"{slug}: assertions must be a list of 3..6 non-empty strings")

        if d.get("verdict") not in VALID_VERDICTS:
            errors.append(f"{slug}: invalid verdict={d.get('verdict')!r}")
        if not isinstance(d.get("pristine"), bool):
            errors.append(f"{slug}: pristine must be boolean")
        if d.get("disposition") not in VALID_DISPOSITIONS:
            errors.append(f"{slug}: invalid disposition={d.get('disposition')!r}")

        has_high_crit = d.get("has_high_or_critical_finding")
        if not isinstance(has_high_crit, bool):
            errors.append(f"{slug}: has_high_or_critical_finding must be boolean")
        has_medium_or_low = d.get("has_medium_or_low_finding")
        if not isinstance(has_medium_or_low, bool):
            errors.append(f"{slug}: has_medium_or_low_finding must be boolean")
        min_reps = 5 if (d.get("skill_type") == "DISCIPLINE" or has_high_crit is True) else 3

        trig = d.get("trigger_eval") if isinstance(d.get("trigger_eval"), dict) else {}
        red = d.get("red") if isinstance(d.get("red"), dict) else {}
        green = d.get("green") if isinstance(d.get("green"), dict) else {}

        contam = red.get("contaminated_count")
        if not is_int(contam) or contam != 0:
            errors.append(f"{slug}: red.contaminated_count must be int 0 (got {contam!r})")
        if red.get("attribution") not in VALID_ATTRIBUTIONS:
            errors.append(f"{slug}: invalid red.attribution={red.get('attribution')!r}")

        tp = trig.get("tp")
        fp_val = trig.get("fp")
        if not is_int(tp) or not (0 <= tp <= 2):
            errors.append(f"{slug}: trigger_eval.tp must be int in 0..2 (got {tp!r})")
        if not is_int(fp_val) or not (0 <= fp_val <= 2):
            errors.append(f"{slug}: trigger_eval.fp must be int in 0..2 (got {fp_val!r})")
        if not isinstance(trig.get("misrouted"), list):
            errors.append(f"{slug}: trigger_eval.misrouted must be a list")

        if not isinstance(green.get("references_used"), bool):
            errors.append(f"{slug}: green.references_used must be boolean")
        if not isinstance(green.get("scripts_used"), bool):
            errors.append(f"{slug}: green.scripts_used must be boolean")
        if not isinstance(green.get("loopholes"), list):
            errors.append(f"{slug}: green.loopholes must be a list")

        skill_ids: list[str] = []
        trig_ids = trig.get("conversation_ids")
        if not isinstance(trig_ids, list) or len(trig_ids) != 4:
            errors.append(f"{slug}: trigger_eval.conversation_ids must have exactly 4 items")
        else:
            for cid in trig_ids:
                if not isinstance(cid, str) or not _is_valid_cid(cid):
                    errors.append(f"{slug}: trigger_eval.conversation_ids contains invalid ID: {cid!r}")
                else:
                    skill_ids.append(cid)

        for arm_name, arm in (("red", red), ("green", green)):
            reps = arm.get("reps")
            passed = arm.get("passed")
            ids = arm.get("conversation_ids")
            if not is_int(reps) or reps < min_reps:
                errors.append(f"{slug}: {arm_name}.reps must be int >= {min_reps} (got {reps!r})")
            if not is_int(passed) or (is_int(reps) and not (0 <= passed <= reps)):
                errors.append(f"{slug}: {arm_name}.passed must be int in 0..reps (got {passed!r})")
            elif (reps == 3 and passed in (1, 2)) or (reps == 4 and passed == 2):
                errors.append(f"{slug}: {arm_name} split result ({passed}/{reps}) must escalate to >= 5 reps")
            if not isinstance(ids, list) or not ids:
                errors.append(f"{slug}: {arm_name}.conversation_ids must be a non-empty list")
            else:
                if is_int(reps) and len(ids) != reps:
                    errors.append(f"{slug}: {arm_name}.conversation_ids length ({len(ids)}) != reps ({reps})")
                for cid in ids:
                    if not isinstance(cid, str) or not _is_valid_cid(cid):
                        errors.append(f"{slug}: {arm_name}.conversation_ids contains invalid ID: {cid!r}")
                    else:
                        skill_ids.append(cid)

        if is_int(red.get("reps")) and is_int(green.get("reps")) and red["reps"] != green["reps"]:
            errors.append(f"{slug}: red.reps ({red['reps']}) != green.reps ({green['reps']})")

        if len(skill_ids) != len({c.lower() for c in skill_ids}):
            errors.append(f"{slug}: duplicate conversation_ids detected within skill (case-insensitive)")
        seen_lower_skill: set[str] = set()
        for cid in skill_ids:
            cid_key = cid.lower()
            if cid_key in seen_lower_skill:
                continue
            seen_lower_skill.add(cid_key)
            if cid_key in global_ids:
                errors.append(f"{slug}: conversation_id {cid!r} reused from skill {global_ids[cid_key]!r}")
            else:
                global_ids[cid_key] = slug

        if d.get("pristine") is True:
            g_reps = green.get("reps")
            g_passed = green.get("passed")
            r_passed = red.get("passed")
            loopholes = green.get("loopholes")
            if has_high_crit is True:
                errors.append(f"{slug}: pristine=true requires has_high_or_critical_finding=false")
            if has_medium_or_low is True:
                errors.append(f"{slug}: pristine=true requires has_medium_or_low_finding=false")
            if lint_error_msg:
                errors.append(f"{slug}: cannot verify pristine=true ({lint_error_msg})")
            elif _skill_has_lint_findings(
                slug,
                lint_finding_paths,
                skill_dir_map,
                skill_plugin_map,
                plugin_dir_map,
                plugin_skill_dirs,
            ):
                errors.append(f"{slug}: pristine=true requires 0 lint errors/warnings for this skill or its parent plugin in raw/lint.json")
            if d.get("verdict") != "PASS_STRONG":
                errors.append(f"{slug}: pristine=true requires verdict='PASS_STRONG' (got {d.get('verdict')!r})")
            if tp != 2 or fp_val != 0:
                errors.append(f"{slug}: pristine=true requires trigger_eval tp=2, fp=0 (got tp={tp!r}, fp={fp_val!r})")
            trig_ev = d.get("trigger_eval")
            misrouted_val = trig_ev.get("misrouted") if isinstance(trig_ev, dict) else None
            if not isinstance(misrouted_val, list) or len(misrouted_val) != 0:
                errors.append(f"{slug}: pristine=true requires trigger_eval.misrouted=[] (got {misrouted_val!r})")
            if not isinstance(loopholes, list) or len(loopholes) != 0:
                errors.append(f"{slug}: pristine=true requires green.loopholes=[]")
            if is_int(g_reps) and is_int(g_passed):
                req_pass = math.ceil(0.8 * g_reps) if g_reps >= 5 else g_reps
                if g_passed < req_pass:
                    errors.append(f"{slug}: pristine=true requires green.passed >= {req_pass} for {g_reps} reps (got {g_passed})")
            if is_int(r_passed) and is_int(g_passed) and g_passed <= r_passed:
                errors.append(f"{slug}: pristine=true requires green.passed ({g_passed}) > red.passed ({r_passed})")

        if getattr(args, "adherence", True):
            errors.extend(_validate_adherence_block(slug, d, green))

        # Exact per-conversation_id transcript presence check
        tr_dir = tdd_dir / slug
        if not tr_dir.is_dir():
            errors.append(f"{slug}: missing raw transcript directory {tr_dir}")
        else:
            for cid in sorted(set(skill_ids)):
                tf = tr_dir / f"{cid}.jsonl"
                if not tf.is_file():
                    errors.append(f"{slug}: missing transcript file {tf.name}")
                elif tf.stat().st_size == 0:
                    errors.append(f"{slug}: empty transcript file {tf.name}")

    if target_spec == "machine" and expected:
        errors.extend(_verify_checkpoints(audit_dir, set(expected)))

    if args.check_deliverables:
        skill_name_map = {
            s["slug"]: s["name"]
            for s in inv.get("skills", [])
            if isinstance(s, dict) and isinstance(s.get("slug"), str) and s["slug"] and isinstance(s.get("name"), str) and s["name"]
        }
        errors.extend(
            _verify_standard_deliverables(
                audit_dir,
                target_spec,
                set(expected),
                tdd_results,
                skill_plugin_map,
                skill_dir_map=skill_dir_map,
                skill_name_map=skill_name_map,
                plugin_dir_map=plugin_dir_map,
                plugin_skill_dirs=plugin_skill_dirs,
            )
        )

    result = {
        "status": "PASS" if not errors else "FAIL",
        "depth": "standard",
        "target": target_spec,
        "include_disabled": include_disabled,
        "check_deliverables": bool(args.check_deliverables),
        "expected_non_builtin_skills": len(expected),
        "error_count": len(errors),
        "errors": errors,
    }
    print(json.dumps(result, indent=2))
    return 0 if not errors else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Deterministic helper for skill-plugin-audit.")
    sub = p.add_subparsers(dest="command", required=True)

    ps = sub.add_parser("snapshot", help="Hash audited roots (or a single target) and diff against a prior snapshot.")
    ps.add_argument("--out", required=True, help="Output JSON path.")
    ps.add_argument("--diff", help="Prior snapshot JSON to diff against.")
    ps.add_argument("--target", help="Optional target scope: 'plugin:<name>' or 'skill:<slug-or-name>'.")
    ps.add_argument("--home", help="Override home directory (for testing).")
    ps.set_defaults(func=cmd_snapshot)

    pi = sub.add_parser("inventory", help="Discover skills, plugins, rules, stray items, and token budget.")
    pi.add_argument("--out", required=True, help="Output inventory.json path.")
    pi.add_argument("--budget-out", help="Optional output catalog_budget.json path.")
    pi.add_argument("--target", help="Optional target scope: 'plugin:<name>' or 'skill:<slug-or-name>'.")
    pi.add_argument("--home", help="Override home directory (for testing).")
    pi.add_argument(
        "--owner",
        action="append",
        default=[],
        help="Case-insensitive owner name/email/url to treat as OWNED even when plugin.json has author.",
    )
    pi.add_argument(
        "--token-mode",
        choices=sorted(VALID_TOKEN_MODES),
        default="content_aware",
        help="Token estimation mode for catalog_budget.json (default: content_aware; 'simple' uses ceil(chars/4)).",
    )
    pi.set_defaults(func=cmd_inventory)

    pl = sub.add_parser("lint", help="Run fast stdlib static checks on target skills/plugins.")
    pl.add_argument("--inventory", help="Existing inventory.json path (avoids rescanning).")
    pl.add_argument("--target", help="Optional target scope: 'plugin:<name>' or 'skill:<slug-or-name>'.")
    pl.add_argument("--out", help="Optional output JSON report path.")
    pl.add_argument("--strict", action="store_true", help="Exit 1 on warnings as well as errors.")
    pl.add_argument("--include-disabled", action="store_true", help="Include disabled plugins and their skills on machine scope.")
    pl.add_argument("--skip-external-syntax", action="store_true", help="Skip external runtime syntax checks for .js/.mjs/.sh/.ps1 scripts.")
    pl.add_argument("--skip-security-deep", action="store_true", help="Skip deep security checks (hooks RCE, MCP transport/posture, prompt-injection markers, Python AST sinks, JSON env secrets).")
    pl.add_argument("--home", help="Override home directory (for testing).")
    pl.set_defaults(func=cmd_lint)

    pv = sub.add_parser("verify", help="Run Phase 3 completeness gate and schema validation.")
    pv.add_argument("--audit-dir", required=True, help="Audit output directory containing raw/ and tdd/.")
    pv.add_argument("--depth", choices=sorted(VALID_DEPTHS), default="standard", help="Audit depth (default: standard).")
    pv.add_argument("--target", help="Optional target scope override: 'plugin:<name>' or 'skill:<slug-or-name>'.")
    pv.add_argument("--include-disabled", action="store_true", help="Include disabled plugins and their skills on machine scope.")
    pv.add_argument(
        "--check-deliverables",
        action="store_true",
        help="Also validate Phase 4 deliverables (MASTER_AUDIT_REPORT.md, audit_ledger.json, REMEDIATION_PLAN.md, domains/*.md) under standard depth.",
    )
    pv.add_argument(
        "--adherence",
        dest="adherence",
        action="store_true",
        default=True,
        help="Verify optional adherence block in tdd/<slug>.json when present (default: enabled).",
    )
    pv.add_argument(
        "--no-adherence",
        dest="adherence",
        action="store_false",
        help="Disable optional adherence block verification in tdd/<slug>.json.",
    )
    pv.set_defaults(func=cmd_verify)

    pa = sub.add_parser("check-adherence", help="Verify post-routing transcript adherence (SKILL.md, refs, scripts, tools).")
    pa.add_argument("--transcript", required=True, help="Path to worker transcript.jsonl.")
    pa.add_argument("--skill-path", required=True, help="Path to target SKILL.md.")
    pa.add_argument("--arm", choices=sorted(VALID_ADHERENCE_ARMS), default="green", help="TDD arm: 'green' (default) or 'red' (contamination check).")
    pa.add_argument("--audit-dir", help="Optional <AUDIT_DIR> scratch path excluded from RED contamination checks.")
    pa.add_argument("--required-tools", help="Optional comma-separated list of required tool names.")
    pa.add_argument("--forbidden-tools", help="Optional comma-separated list of forbidden tool names.")
    pa.add_argument("--required-refs", help="Optional comma-separated list of required reference files.")
    pa.add_argument("--out", help="Optional output JSON report path.")
    pa.set_defaults(func=cmd_check_adherence)

    return p


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(errors="replace")
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
