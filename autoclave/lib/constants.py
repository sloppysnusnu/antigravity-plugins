#!/usr/bin/env python3
"""Shared constants and low-level path/hash/harness helpers for autoclave."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import sys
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
MD_LINK_RE = re.compile(r"(?<!!)\[(?:[^\[\]]|\[[^\[\]]*\])+\]\((<[^>]+>(?:\s+[^)]*)?|(?:[^()\s]|\((?:[^()\s]|\([^()\s]*\))*\))+(?:\s+[^)]*)?)\)")
FENCED_CODE_RE = re.compile(
    r"(?m)^[ \t]{0,3}(?:(`{3,})[^\n]*\r?\n(?:.*?\r?\n)??[ \t]{0,3}\1`*|(~{3,})[^\n]*\r?\n(?:.*?\r?\n)??[ \t]{0,3}\2~*)[ \t]*(?:\r?\n|\Z)",
    flags=re.S,
)
INLINE_CODE_RE = re.compile(r"(?<!`)(`+)(?!`)(?:(?!\1)[^\r\n])*?\1(?!`)")
HTML_COMMENT_RE = re.compile(r"<!--.*?-->", flags=re.S)


def iter_html_comment_spans(text: str, pos: int = 0) -> list[tuple[int, int]]:
    """Linear-time HTML comment `(start, end)` finder (immune to O(N^2) unclosed `<!--`)."""
    spans: list[tuple[int, int]] = []
    n = len(text)
    while pos < n:
        s = text.find("<!--", pos)
        if s == -1:
            break
        e = text.find("-->", s + 4)
        if e == -1:
            break
        end = e + 3
        spans.append((s, end))
        pos = end
    return spans


def sub_html_comments(text: str, repl) -> str:
    """Linear-time replacement of `<!--...-->` spans (accepts string or callable(text_slice))."""
    spans = iter_html_comment_spans(text)
    if not spans:
        return text
    out: list[str] = []
    pos = 0
    is_call = callable(repl)
    for s, e in spans:
        if s > pos:
            out.append(text[pos:s])
        out.append(repl(text[s:e]) if is_call else repl)
        pos = e
    if pos < len(text):
        out.append(text[pos:])
    return "".join(out)

SUPPORTED_HARNESSES: tuple[str, ...] = (
    "antigravity",
    "claude-code",
    "cursor",
    "codex",
    "gemini-cli",
)

# Declarative table of (root_key, relative_parts_under_base) per harness.
HARNESS_HOME_ROOTS: dict[str, tuple[tuple[str, tuple[str, ...]], ...]] = {
    "antigravity": (
        ("agents_skills", (".agents", "skills")),
        ("config_skills", (".gemini", "config", "skills")),
        ("config_plugins", (".gemini", "config", "plugins")),
        ("builtin_skills", (".gemini", "antigravity", "builtin", "skills")),
        ("config_rules", (".gemini", "config", "rules")),
        ("agents_rules", (".agents", "rules")),
        ("agents_plugins", (".agents", "plugins")),
        ("gemini_md", (".gemini", "GEMINI.md")),
        ("agents_md", (".gemini", "AGENTS.md")),
        ("config_json", (".gemini", "config", "config.json")),
        ("config_hooks_json", (".gemini", "config", "hooks.json")),
        ("agents_hooks_json", (".agents", "hooks.json")),
        ("config_skills_json", (".gemini", "config", "skills.json")),
        ("config_plugins_json", (".gemini", "config", "plugins.json")),
        ("config_rules_json", (".gemini", "config", "rules.json")),
        ("mcp_config", (".gemini", "config", "mcp_config.json")),
        ("agy_mcp_config", (".gemini", "antigravity", "mcp_config.json")),
        ("agy_mcp_dir", (".gemini", "antigravity", "mcp")),
    ),
    "claude-code": (
        ("claude_skills", (".claude", "skills")),
        ("claude_plugins", (".claude", "plugins")),
        ("claude_md", (".claude", "CLAUDE.md")),
        ("claude_settings_json", (".claude", "settings.json")),
        ("claude_json", (".claude.json",)),
    ),
    "cursor": (
        ("cursor_skills", (".cursor", "skills")),
        ("cursor_rules", (".cursor", "rules")),
        ("cursor_mcp_json", (".cursor", "mcp.json")),
        ("cursor_hooks_json", (".cursor", "hooks.json")),
    ),
    "codex": (
        ("codex_skills", (".codex", "skills")),
        ("codex_agents_skills", (".agents", "skills")),
        ("codex_config_toml", (".codex", "config.toml")),
        ("codex_agents_md", (".codex", "AGENTS.md")),
    ),
    "gemini-cli": (
        ("gemini_extensions", (".gemini", "extensions")),
        ("gemini_skills", (".gemini", "skills")),
        ("gemini_cli_md", (".gemini", "GEMINI.md")),
        ("gemini_settings_json", (".gemini", "settings.json")),
    ),
}

HARNESS_WORKSPACE_ROOTS: dict[str, tuple[tuple[str, tuple[str, ...]], ...]] = {
    "antigravity": (
        ("ws_agents_skills", (".agents", "skills")),
        ("ws_agents_rules", (".agents", "rules")),
        ("ws_agents_plugins", (".agents", "plugins")),
        ("ws_underscore_agents_plugins", ("_agents", "plugins")),
        ("ws_agents_hooks_json", (".agents", "hooks.json")),
    ),
    "claude-code": (
        ("ws_claude_skills", (".claude", "skills")),
        ("ws_claude_commands", (".claude", "commands")),
        ("ws_claude_settings_json", (".claude", "settings.json")),
        ("ws_claude_md", ("CLAUDE.md",)),
        ("ws_claude_mcp_json", (".mcp.json",)),
    ),
    "cursor": (
        ("ws_cursor_skills", (".cursor", "skills")),
        ("ws_cursor_rules", (".cursor", "rules")),
        ("ws_cursor_mcp_json", (".cursor", "mcp.json")),
        ("ws_cursor_hooks_json", (".cursor", "hooks.json")),
        ("ws_cursorrules", (".cursorrules",)),
        ("ws_cursor_agents_md", ("AGENTS.md",)),
    ),
    "codex": (
        ("ws_codex_skills", (".codex", "skills")),
        ("ws_codex_agents_skills", (".agents", "skills")),
        ("ws_codex_agents_md", ("AGENTS.md",)),
    ),
    "gemini-cli": (
        ("ws_gemini_skills", (".gemini", "skills")),
        ("ws_gemini_md", ("GEMINI.md",)),
        ("ws_gemini_settings_json", (".gemini", "settings.json")),
    ),
}


def parse_harnesses(raw: str | tuple[str, ...] | list[str] | None) -> tuple[str, ...]:
    """Validate and normalize harness selection (CSV, sequence, or 'all')."""
    if raw is None:
        return ("antigravity",)
    if isinstance(raw, str):
        tokens = [tok.strip().lower() for tok in raw.split(",")]
    else:
        tokens = [str(tok).strip().lower() for tok in raw]
    if not tokens or any(not tok for tok in tokens):
        raise ValueError(
            f"Invalid --harness {raw!r}: expected non-empty CSV of "
            f"{', '.join(SUPPORTED_HARNESSES)} or 'all'."
        )
    has_all = False
    selected: list[str] = []
    for tok in tokens:
        if tok == "all":
            has_all = True
        elif tok in SUPPORTED_HARNESSES:
            if tok not in selected:
                selected.append(tok)
        else:
            raise ValueError(
                f"Unknown harness {tok!r}. Supported: {', '.join(SUPPORTED_HARNESSES)}, all"
            )
    if has_all:
        return SUPPORTED_HARNESSES
    return tuple(selected)


def _norm_resolved_path(path: Path) -> str:
    try:
        resolved = path.resolve(strict=False)
    except OSError:
        resolved = path
    return os.path.normcase(str(resolved))


def get_candidate_roots(
    home: Path,
    harnesses: tuple[str, ...] | list[str] | str = ("antigravity",),
    workspace: Path | None = None,
) -> dict[str, Path]:
    parsed = parse_harnesses(harnesses)
    ws = Path(workspace).expanduser() if workspace is not None else None
    roots: dict[str, Path] = {}
    seen_paths: set[str] = set()

    def _add(key: str, path: Path) -> None:
        norm = _norm_resolved_path(path)
        if norm in seen_paths:
            return
        seen_paths.add(norm)
        roots[key] = path

    for h in parsed:
        for key, parts in HARNESS_HOME_ROOTS.get(h, ()):
            _add(key, home.joinpath(*parts))
        if ws is not None:
            for key, parts in HARNESS_WORKSPACE_ROOTS.get(h, ()):
                _add(key, ws.joinpath(*parts))
    return roots


def is_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def read_json_object(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict):
        raise ValueError(f"JSON root must be an object in {path}")
    return data


def strip_jsonc(text: str) -> str:
    """Strip // line comments, /* ... */ block comments, and trailing commas outside string literals."""
    no_comments: list[str] = []
    i = 0
    n = len(text)
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            no_comments.append(ch)
            if ch == "\\" and i + 1 < n:
                no_comments.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            no_comments.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == "/":
                i += 2
                while i < n and text[i] not in ("\n", "\r"):
                    i += 1
                continue
            if nxt == "*":
                end = text.find("*/", i + 2)
                if end == -1:
                    raise ValueError("Unterminated block comment in JSONC")
                nl_chars = [c for c in text[i : end + 2] if c in ("\n", "\r")]
                if nl_chars:
                    no_comments.extend(nl_chars)
                else:
                    no_comments.append(" ")
                i = end + 2
                continue
        no_comments.append(ch)
        i += 1

    cleaned = "".join(no_comments)
    out: list[str] = []
    i = 0
    n = len(cleaned)
    in_str = False
    while i < n:
        ch = cleaned[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(cleaned[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == ",":
            prev_ns = out[-1] if out else ""
            for k in range(len(out) - 1, -1, -1):
                if out[k] not in (" ", "\t", "\r", "\n"):
                    prev_ns = out[k]
                    break
            else:
                prev_ns = ""
            j = i + 1
            while j < n and cleaned[j] in (" ", "\t", "\r", "\n"):
                j += 1
            if j < n and cleaned[j] in ("}", "]") and prev_ns not in ("{", "[", ",", ""):
                i += 1
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def read_jsonc_object(path: Path) -> dict[str, Any]:
    raw = path.read_text(encoding="utf-8-sig")
    data = json.loads(strip_jsonc(raw))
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


def _is_loopback_host(host: str) -> bool:
    h = host.strip().lower().strip("[]")
    if h in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _strip_ext_path_prefix(raw: str) -> str:
    """Strip Windows extended-length device prefixes (`\\\\?\\`, `//?/`, `\\\\?\\UNC\\`)."""
    m_unc = re.match(r"(?i)^[/\\]{2}[?.][/\\]unc[/\\](.*)$", raw)
    if m_unc:
        return "\\\\" + m_unc.group(1)
    if re.match(r"^[/\\]{2}[?.][/\\]", raw):
        return raw[4:]
    return raw


def _path_within(child: Path, parent: Path) -> bool:
    try:
        c = Path(os.path.normpath(_strip_ext_path_prefix(str(child))))
        p = Path(os.path.normpath(_strip_ext_path_prefix(str(parent))))
        c.relative_to(p)
        return True
    except ValueError:
        return False

