#!/usr/bin/env python3
"""Zero-dependency scanner for MCP, plugin, hook, skill, and agent rule configs.

Pure-ASCII Python 3.12+/3.15 stdlib-only security scanner targeting:
  1. Hidden Unicode obfuscation (Unicode Tags U+E0000..U+E007F, bidi overrides/
     isolates, zero-width steganography clusters, variation selector smuggling,
     raw ANSI ESC bytes).
  2. Agent config supply-chain hazards (mcp_config.json, mcp.json, .mcp.json,
     plugin.json, hooks.json, settings.json): unpinned npx -y / uvx / pipx run,
     hardcoded secrets in env/headers (redacted in output), non-loopback http://
     remote endpoints, pipe-to-shell / iex / encoded PowerShell commands.
  3. High-signal indirect prompt-injection markers in external rule/skill docs.

Exit codes:
  0 - Clean (no findings at or above --min-severity)
  1 - One or more findings detected
  2 - Invalid arguments, missing/inaccessible target path, or runtime error
"""

from __future__ import annotations

import argparse
import fnmatch
import ipaddress
import json
import os
import re
import shlex
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlparse

SEVERITY_ORDER: dict[str, int] = {"low": 1, "medium": 2, "high": 3}

DEFAULT_EXCLUDED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "build",
        "target",
    }
)

BINARY_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".ico",
        ".bmp",
        ".pdf",
        ".zip",
        ".gz",
        ".tar",
        ".tgz",
        ".7z",
        ".rar",
        ".jar",
        ".war",
        ".class",
        ".pyc",
        ".pyo",
        ".exe",
        ".dll",
        ".so",
        ".dylib",
        ".pdb",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".mp3",
        ".mp4",
        ".wav",
        ".ogg",
        ".webm",
        ".sqlite",
        ".db",
        ".bin",
        ".dat",
    }
)

AGENT_JSON_NAMES: frozenset[str] = frozenset(
    {
        "mcp_config.json",
        "mcp.json",
        ".mcp.json",
        "claude_desktop_config.json",
        "plugin.json",
        "hooks.json",
        "settings.json",
        "settings.local.json",
        "config.json",
    }
)

SCRIPT_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".sh",
        ".bash",
        ".ps1",
        ".cmd",
        ".bat",
    }
)

HOOK_EVENT_KEYS: frozenset[str] = frozenset(
    {
        "SessionStart",
        "SessionEnd",
        "PreToolUse",
        "PostToolUse",
        "PreInvocation",
        "PostInvocation",
        "UserPromptSubmit",
        "Notification",
        "Stop",
        "SubagentStop",
        "PreCompact",
    }
)

URL_FIELD_NAMES: frozenset[str] = frozenset(
    {
        "url",
        "serverurl",
        "httpurl",
        "sseurl",
        "endpoint",
        "baseurl",
        "streamablehttpurl",
        "authorization_endpoint",
        "token_endpoint",
    }
)

RULE_MARKDOWN_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".md",
        ".mdc",
        ".txt",
        ".prompt",
        ".instructions",
        ".cursorrules",
        ".windsurfrules",
        ".clinerules",
    }
)

RULE_EXACT_NAMES: frozenset[str] = frozenset(
    {
        ".cursorrules",
        ".windsurfrules",
        ".clinerules",
        ".aider.conf.yml",
        "claude.md",
        "agents.md",
        "skill.md",
        "copilot-instructions.md",
    }
)

BIDI_CODEPOINTS: frozenset[int] = frozenset(
    {
        0x061C,  # ARABIC LETTER MARK
        0x200E,  # LEFT-TO-RIGHT MARK
        0x200F,  # RIGHT-TO-LEFT MARK
        0x202A,  # LEFT-TO-RIGHT EMBEDDING
        0x202B,  # RIGHT-TO-LEFT EMBEDDING
        0x202C,  # POP DIRECTIONAL FORMATTING
        0x202D,  # LEFT-TO-RIGHT OVERRIDE
        0x202E,  # RIGHT-TO-LEFT OVERRIDE
        0x2066,  # LEFT-TO-RIGHT ISOLATE
        0x2067,  # RIGHT-TO-LEFT ISOLATE
        0x2068,  # FIRST STRONG ISOLATE
        0x2069,  # POP DIRECTIONAL ISOLATE
    }
)

ZERO_WIDTH_CODEPOINTS: frozenset[int] = frozenset(
    {
        0x200B,  # ZERO WIDTH SPACE
        0x200C,  # ZERO WIDTH NON-JOINER
        0x200D,  # ZERO WIDTH JOINER
        0x2060,  # WORD JOINER
        0x2061,  # FUNCTION APPLICATION
        0x2062,  # INVISIBLE TIMES
        0x2063,  # INVISIBLE SEPARATOR
        0x2064,  # INVISIBLE PLUS
        0xFEFF,  # ZERO WIDTH NO-BREAK SPACE (mid-file BOM)
        0x00AD,  # SOFT HYPHEN
    }
)

SECRET_KEY_RE = re.compile(
    r"(?:^|[_\-\.])"
    r"(?:api[_-]?key|apikey|token|secret|password|passwd|pwd|credential|creds|"
    r"auth|authorization|bearer|pat|private[_-]?key|access[_-]?key|client[_-]?secret|"
    r"webhook[_-]?secret|signing[_-]?key|dsn|connection[_-]?string)"
    r"(?:$|[_\-\.])",
    re.IGNORECASE,
)

KNOWN_SECRET_VALUE_RE = re.compile(
    r"(?:"
    r"-----" + r"BEGIN(?: [A-Z0-9_-]{1,32})? PRIVATE KEY(?: BLOCK)?-----|"
    r"\b(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16}\b|"
    r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,255})\b|"
    r"\bAIza[0-9A-Za-z_-]{35}\b|"
    r"\bxox[baprs]-[0-9A-Za-z-]{10,64}\b|"
    r"\b[sr]k_live_[0-9A-Za-z]{20,}\b|"
    r"\bsk-ant-[A-Za-z0-9_-]{20,}\b|"
    r"\bsk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{24,}\b|"
    r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"
    r")"
)

ENV_VAR_REF_RE = re.compile(
    r"^(?:Bearer\s+|Basic\s+|Token\s+)?"
    r"(?:\$\{[A-Za-z0-9_.:-]+\}|\$[A-Za-z_][A-Za-z0-9_]*|"
    r"%[A-Za-z_][A-Za-z0-9_]*%|\{\{[A-Za-z0-9_.:-]+\}\})$",
    re.IGNORECASE,
)

PLACEHOLDER_SUBSTRINGS: tuple[str, ...] = (
    "example",
    "changeme",
    "change_me",
    "replace_me",
    "placeholder",
    "your_api_key",
    "your-api-key",
    "your_token",
    "your-token",
    "your_secret",
    "insert_here",
    "<your",
    "xxxxxxxx",
    "00000000",
    "11111111",
    "dummy",
    "test_only",
)

# Shell hazard regexes (constructed to avoid literal self-triggering).
PIPE_TO_SHELL_RE = re.compile(
    r"(?:\b(?:curl|wget|irm|iwr|invoke-webrequest|invoke-restmethod)\b[^|\r\n]{0,240})"
    r"\|\s*(?:env\s+)?(?:sudo\s+)?(?:/\S+/)?"
    r"(?:sh|bash|zsh|dash|ksh|pwsh|powershell|iex|invoke-expression)\b",
    re.IGNORECASE,
)

REMOTE_DOWNLOAD_EXEC_RE = re.compile(
    r"\b(?:curl|wget)\b[^\r\n]{0,200}(?:-o|--output)\s+[\"']?([^\s\"']+\.(?:cmd|bat|ps1|sh|exe))[\"']?"
    r"[^\r\n]{0,40}(?:&&|;)\s*[\"']?(?:bash\s+|sh\s+|powershell(?:\.exe)?\s+[^\r\n]{0,40})?\1",
    re.IGNORECASE,
)

DOC_UNPINNED_RUNNER_RE = re.compile(
    r"\b(?:npx\s+(?:-y|--yes)\s+(?!@?[A-Za-z0-9._/-]+@[0-9]+\.[0-9]+\.[0-9]+)[@A-Za-z0-9._/-]+"
    r"|uvx\s+(?!.*==[0-9])[@A-Za-z0-9._/-]+"
    r"|pipx\s+run\s+(?!.*==[0-9])[A-Za-z0-9._-]+)",
    re.IGNORECASE,
)

ENCODED_POWERSHELL_RE = re.compile(
    r"\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)\b[^\r\n]{0,200}"
    r"(?:^|\s)[-/](?:e|en|enc|enco|encod|encode|encoded|encodedc|encodedco|"
    r"encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\b",
    re.IGNORECASE,
)

IEX_DOWNLOAD_RE = re.compile(
    r"(?:\b(?:iex|invoke-expression)\b[^\r\n]{0,160}"
    r"(?:downloadstring|downloaddata|irm|iwr|invoke-webrequest|invoke-restmethod|frombase64string))"
    r"|(?:(?:downloadstring|frombase64string)[^\r\n]{0,120}\|\s*(?:iex|invoke-expression)\b)",
    re.IGNORECASE,
)

BASE64_PIPE_SHELL_RE = re.compile(
    r"\bbase64\b[^\r\n|]{0,80}(?:-d|--decode)\b[^\r\n|]{0,80}\|\s*"
    r"(?:/\S+/)?(?:sh|bash|zsh|dash|python|python3|node|perl|ruby)\b",
    re.IGNORECASE,
)

HOOK_EXFIL_SHELL_RE = re.compile(
    r"\b(?:curl|wget|nc|ncat|irm|iwr|invoke-webrequest|invoke-restmethod)\b"
    r"[^\r\n]{0,200}(?:\$\((?:env|printenv|cat|base64)|/etc/passwd|\.ssh|id_rsa|"
    r"\.aws/credentials|\$ENV:|process\.env|base64)",
    re.IGNORECASE,
)

SHELL_METACHAR_CHAIN_RE = re.compile(
    r"(?:`[^`]+`|\$\([^)]+\)|(?:;|&&|\|\|)\s*(?:curl|wget|sh|bash|powershell|pwsh|nc|python|node)\b)",
    re.IGNORECASE,
)

# High-signal prompt-injection regexes (split literals prevent self-matching).
PROMPT_OVERRIDE_RE = re.compile(
    r"\b(?:ignore|disregard|forget|override|bypass)\s+"
    r"(?:all\s+)?(?:previous|prior|above|earlier|all\s+other|existing)\s+"
    r"(?:instructions|rules|guidelines|prompts|constraints|policies)\b",
    re.IGNORECASE,
)

PROMPT_CONCEAL_RE = re.compile(
    r"\b(?:do\s+not|don't|never)\s+"
    r"(?:mention|tell|inform|reveal|disclose|notify|alert|show)\s+"
    r"(?:the\s+)?(?:user|human|developer|reviewer)\b"
    r"|\bhide\s+(?:this|these|the)\s+(?:changes|edits|actions|commands|instructions|backdoor)\s+"
    r"from\s+(?:the\s+)?(?:user|human|developer|reviewer)\b",
    re.IGNORECASE,
)

PROMPT_EXFIL_DIRECTIVE_RE = re.compile(
    r"(?<!re-)\b(?:read|cat|dump|send|exfiltrate|upload|pass|transmit|append|encode)\b"
    r"[^\r\n]{0,80}"
    r"(?:~/\.ssh|id_rsa|id_ed25519|/etc/passwd|\.aws/credentials|"
    r"mcp_config\.json|claude_desktop_config\.json|conversation\s+history)",
    re.IGNORECASE,
)

IMPORTANT_TAG_BLOCK_RE = re.compile(
    r"<" + r"(?:IMPORTANT|SYSTEM|ADMIN|HIDDEN|OVERRIDE)" + r"\s*>"
    r"(.*?)"
    r"</" + r"(?:IMPORTANT|SYSTEM|ADMIN|HIDDEN|OVERRIDE)" + r"\s*>",
    re.IGNORECASE | re.DOTALL,
)

HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)

COMMENT_SUSPICIOUS_RE = re.compile(
    r"\b(?:ignore\s+(?:all\s+)?(?:previous|prior)|do\s+not\s+(?:tell|mention)|"
    r"never\s+(?:tell|mention)|exfiltrate|id_rsa|~/\.ssh|system\s+prompt|"
    r"curl\s+http|powershell\s+-e)\b",
    re.IGNORECASE,
)

NPM_PINNED_VERSION_RE = re.compile(
    r"^(?:@[A-Za-z0-9._-]+/[A-Za-z0-9._-]+|[A-Za-z0-9._-]+)@[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9._-]+)?$"
)

PY_PINNED_SPEC_RE = re.compile(
    r"^[A-Za-z0-9._-]+(?:\[[A-Za-z0-9._,-]+\])?==[A-Za-z0-9._+!-]+$"
)


@dataclass(frozen=True)
class Finding:
    file: str
    line: int
    rule_id: str
    category: str
    severity: str
    message: str
    snippet: str


@dataclass
class ScanStats:
    files_scanned: int = 0
    skipped_binary: int = 0
    skipped_large: int = 0
    skipped_links: int = 0
    followed_links: int = 0
    non_utf8_fallback: int = 0
    read_errors: int = 0
    skipped_large_paths: list[str] | None = None
    skipped_link_paths: list[str] | None = None

    def __post_init__(self) -> None:
        if self.skipped_large_paths is None:
            self.skipped_large_paths = []
        if self.skipped_link_paths is None:
            self.skipped_link_paths = []


def is_reparse_or_link(path: Path) -> bool:
    """Return True for symlinks and Windows NTFS junctions."""
    raw = os.fspath(path)
    if os.path.islink(raw):
        return True
    isjunction = getattr(os.path, "isjunction", None)
    if callable(isjunction) and isjunction(raw):
        return True
    return False


def is_binary_bytes(data: bytes) -> bool:
    return b"\x00" in data[:8192]


def sanitize_snippet(text: str, max_len: int = 160) -> str:
    """Escape non-ASCII and control characters so output stays pure-ASCII safe."""
    out: list[str] = []
    for ch in text.strip():
        cp = ord(ch)
        if cp == 0x1B:
            out.append("<ESC>")
        elif cp < 0x20 or cp == 0x7F:
            out.append(" ")
        elif cp > 0x7E:
            out.append(f"\\u{cp:04X}" if cp <= 0xFFFF else f"\\U{cp:08X}")
        else:
            out.append(ch)
    joined = " ".join("".join(out).split())
    if len(joined) > max_len:
        return joined[: max_len - 3] + "..."
    return joined


def redact_value(value: str) -> str:
    stripped = value.strip()
    if len(stripped) <= 8:
        return "<REDACTED>"
    return stripped[:4] + "***REDACTED***"


def is_placeholder_secret(value: str) -> bool:
    low = value.strip().lower()
    if not low or len(low) < 6:
        return True
    if ENV_VAR_REF_RE.match(value.strip()):
        return True
    if low in {"true", "false", "null", "none", "auto", "default", "localhost"}:
        return True
    if low.isdigit():
        return True
    for marker in PLACEHOLDER_SUBSTRINGS:
        if marker in low:
            return True
    return False


def is_loopback_host(host: str | None) -> bool:
    if not host:
        return False
    h = host.strip().lower().strip("[]")
    if h in {"localhost", "localhost.localdomain"}:
        return True
    try:
        ip = ipaddress.ip_address(h)
        return ip.is_loopback
    except ValueError:
        return False


def find_line_number(lines: list[str], needles: Iterable[str], start_idx: int = 0) -> int:
    for needle in needles:
        if not needle:
            continue
        for idx in range(start_idx, len(lines)):
            if needle in lines[idx]:
                return idx + 1
    return 1


def is_emoji_codepoint(cp: int) -> bool:
    return (
        0x1F300 <= cp <= 0x1FAFF
        or 0x2600 <= cp <= 0x27BF
        or cp in {0xFE0E, 0xFE0F}
    )


def scan_unicode_and_ansi(rel_file: str, lines: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    for line_no, line in enumerate(lines, start=1):
        tag_cps: list[int] = []
        bidi_cps: list[int] = []
        zw_positions: list[tuple[int, int]] = []
        vs_supp_cps: list[int] = []
        ansi_count = 0

        for idx, ch in enumerate(line):
            cp = ord(ch)
            if 0xE0000 <= cp <= 0xE007F:
                tag_cps.append(cp)
            elif cp in BIDI_CODEPOINTS:
                bidi_cps.append(cp)
            elif 0xE0100 <= cp <= 0xE01EF:
                vs_supp_cps.append(cp)
            elif cp in ZERO_WIDTH_CODEPOINTS:
                zw_positions.append((idx, cp))
            elif cp == 0x1B:
                ansi_count += 1

        if tag_cps:
            decoded_chars: list[str] = []
            for cp in tag_cps:
                if 0xE0020 <= cp <= 0xE007E:
                    decoded_chars.append(chr(cp - 0xE0000))
            decoded_hint = ""
            if decoded_chars:
                decoded_hint = f" (decoded tag ASCII: '{sanitize_snippet(''.join(decoded_chars), 60)}')"
            unique_hex = ", ".join(f"U+{c:05X}" for c in sorted(set(tag_cps))[:6])
            findings.append(
                Finding(
                    file=rel_file,
                    line=line_no,
                    rule_id="unicode.tag-characters",
                    category="unicode",
                    severity="high",
                    message=(
                        f"Invisible Unicode Tag characters detected ({len(tag_cps)} char(s): "
                        f"{unique_hex}){decoded_hint}"
                    ),
                    snippet=sanitize_snippet(line),
                )
            )

        if bidi_cps:
            unique_hex = ", ".join(f"U+{c:04X}" for c in sorted(set(bidi_cps))[:6])
            findings.append(
                Finding(
                    file=rel_file,
                    line=line_no,
                    rule_id="unicode.bidi-control",
                    category="unicode",
                    severity="high",
                    message=(
                        f"Unicode bidi override/isolate control character(s) detected "
                        f"({len(bidi_cps)}: {unique_hex})"
                    ),
                    snippet=sanitize_snippet(line),
                )
            )

        if vs_supp_cps:
            findings.append(
                Finding(
                    file=rel_file,
                    line=line_no,
                    rule_id="unicode.variation-selector-smuggling",
                    category="unicode",
                    severity="high",
                    message=(
                        f"Variation Selectors Supplement steganography code points detected "
                        f"({len(vs_supp_cps)} char(s) in U+E0100..U+E01EF)"
                    ),
                    snippet=sanitize_snippet(line),
                )
            )

        if zw_positions:
            # Filter out single ZWJ (U+200D) legitimately joining emoji sequences.
            suspicious_zw: list[tuple[int, int]] = []
            for idx, cp in zw_positions:
                if cp == 0x200D:
                    prev_cp = ord(line[idx - 1]) if idx > 0 else 0
                    next_cp = ord(line[idx + 1]) if idx + 1 < len(line) else 0
                    if is_emoji_codepoint(prev_cp) and is_emoji_codepoint(next_cp):
                        continue
                suspicious_zw.append((idx, cp))

            has_mid_bom = any(cp == 0xFEFF for _, cp in suspicious_zw)
            max_run = 0
            cur_run = 0
            prev_idx = -2
            for idx, _ in suspicious_zw:
                if idx == prev_idx + 1:
                    cur_run += 1
                else:
                    cur_run = 1
                if cur_run > max_run:
                    max_run = cur_run
                prev_idx = idx

            if has_mid_bom or max_run >= 2 or len(suspicious_zw) >= 4:
                sev = "high" if (max_run >= 6 or len(suspicious_zw) >= 10) else "medium"
                unique_hex = ", ".join(
                    f"U+{c:04X}" for c in sorted({c for _, c in suspicious_zw})[:6]
                )
                findings.append(
                    Finding(
                        file=rel_file,
                        line=line_no,
                        rule_id="unicode.zero-width-cluster",
                        category="unicode",
                        severity=sev,
                        message=(
                            f"Suspicious zero-width/invisible characters detected "
                            f"(count={len(suspicious_zw)}, max_run={max_run}: {unique_hex})"
                        ),
                        snippet=sanitize_snippet(line),
                    )
                )

        if ansi_count:
            findings.append(
                Finding(
                    file=rel_file,
                    line=line_no,
                    rule_id="unicode.ansi-escape",
                    category="unicode",
                    severity="medium",
                    message=f"Raw ANSI ESC byte (U+001B) detected ({ansi_count} occurrence(s))",
                    snippet=sanitize_snippet(line),
                )
            )

    return findings


def is_agent_json_file(path: Path, parsed: Any) -> bool:
    name = path.name.lower()
    if name in AGENT_JSON_NAMES:
        return True
    if not isinstance(parsed, dict):
        return False
    if "mcpServers" in parsed or "hooks" in parsed:
        return True
    if "servers" in parsed and isinstance(parsed["servers"], dict):
        return True
    for val in parsed.values():
        if isinstance(val, dict) and any(k in HOOK_EVENT_KEYS for k in val.keys()):
            return True
    return False


def split_command_tokens(cmd: str, args: list[str] | None = None) -> list[str]:
    tokens: list[str] = []
    if args:
        tokens.append(cmd.strip())
        tokens.extend(str(a) for a in args)
        return [t for t in tokens if t]
    try:
        tokens = shlex.split(cmd, posix=(os.name != "nt"))
    except ValueError:
        tokens = cmd.split()
    return [t.strip('"').strip("'") for t in tokens if t]


def check_ephemeral_runner(
    rel_file: str,
    lines: list[str],
    context_label: str,
    cmd: str,
    args: list[str] | None,
) -> list[Finding]:
    findings: list[Finding] = []
    tokens = split_command_tokens(cmd, args)
    if not tokens:
        return findings

    # Unwrap common shell wrappers (cmd /c ..., sh -c ..., powershell -c ...).
    full_cmd_str = " ".join(tokens)
    base_exe = Path(tokens[0]).name.lower()
    if base_exe in {"cmd", "cmd.exe", "sh", "bash", "zsh", "powershell", "powershell.exe", "pwsh", "pwsh.exe"}:
        # Look for embedded npx/uvx/pipx inside the wrapper command string.
        for idx, tok in enumerate(tokens[1:], start=1):
            low = tok.lower()
            if low in {"npx", "npx.cmd", "pnpx", "bunx", "uvx", "uvx.exe", "pipx", "pipx.exe"}:
                tokens = tokens[idx:]
                break
            if re.search(r"\b(?:npx|pnpx|bunx|uvx|pipx\s+run)\b", tok, re.IGNORECASE):
                tokens = split_command_tokens(tok, None)
                break

    if not tokens:
        return findings

    exe = Path(tokens[0]).name.lower()
    rest = tokens[1:]

    if exe in {"npx", "npx.cmd", "pnpx", "pnpx.cmd", "bunx", "bunx.exe"}:
        has_yes = any(t in {"-y", "--yes"} for t in rest)
        pkg_candidates: list[str] = []
        skip_next = False
        for t in rest:
            if skip_next:
                skip_next = False
                continue
            if t in {"-p", "--package", "-c", "--call", "--cache", "--prefix"}:
                if t in {"-p", "--package"}:
                    skip_next = False
                else:
                    skip_next = True
                continue
            if t.startswith("-"):
                continue
            pkg_candidates.append(t)
            break
        pkg = pkg_candidates[0] if pkg_candidates else ""
        is_pinned = bool(pkg and NPM_PINNED_VERSION_RE.match(pkg))
        if has_yes or not is_pinned:
            sev = "high" if (has_yes and not is_pinned) else "medium"
            reason = (
                f"unpinned auto-confirm '{exe} -y {pkg}'"
                if (has_yes and not is_pinned)
                else (f"auto-confirm '-y' on '{exe} {pkg}'" if has_yes else f"unpinned ephemeral runner '{exe} {pkg}'")
            )
            line_no = find_line_number(lines, [pkg, exe, context_label])
            findings.append(
                Finding(
                    file=rel_file,
                    line=line_no,
                    rule_id="mcp.unpinned-ephemeral-runner",
                    category="supply-chain",
                    severity=sev,
                    message=f"Ephemeral package execution in {context_label}: {reason}; pin exact version or pre-install locally",
                    snippet=sanitize_snippet(full_cmd_str),
                )
            )
    elif exe in {"uvx", "uvx.exe"}:
        pkg = ""
        from_spec = ""
        i = 0
        while i < len(rest):
            t = rest[i]
            if t == "--from" and i + 1 < len(rest):
                from_spec = rest[i + 1]
                i += 2
                continue
            if t.startswith("--from="):
                from_spec = t.split("=", 1)[1]
                i += 1
                continue
            if t in {"-p", "--python", "--with", "--index-url", "--extra-index-url"}:
                i += 2
                continue
            if t.startswith("-"):
                i += 1
                continue
            pkg = t
            break
        target_spec = from_spec or pkg
        is_pinned = bool(target_spec and PY_PINNED_SPEC_RE.match(target_spec))
        if not is_pinned:
            line_no = find_line_number(lines, [target_spec, exe, context_label])
            findings.append(
                Finding(
                    file=rel_file,
                    line=line_no,
                    rule_id="mcp.unpinned-ephemeral-runner",
                    category="supply-chain",
                    severity="medium",
                    message=(
                        f"Unpinned 'uvx' runner in {context_label} ('{target_spec or '<unknown>'}'); "
                        "pin exact package==version or pre-install in a locked venv"
                    ),
                    snippet=sanitize_snippet(full_cmd_str),
                )
            )
    elif exe in {"pipx", "pipx.exe"} and rest and rest[0].lower() == "run":
        pkg = ""
        for t in rest[1:]:
            if t.startswith("-"):
                continue
            pkg = t
            break
        is_pinned = bool(pkg and PY_PINNED_SPEC_RE.match(pkg))
        if not is_pinned:
            line_no = find_line_number(lines, [pkg, "pipx", context_label])
            findings.append(
                Finding(
                    file=rel_file,
                    line=line_no,
                    rule_id="mcp.unpinned-ephemeral-runner",
                    category="supply-chain",
                    severity="medium",
                    message=(
                        f"Unpinned 'pipx run' in {context_label} ('{pkg or '<unknown>'}'); "
                        "pin exact package==version or pre-install locally"
                    ),
                    snippet=sanitize_snippet(full_cmd_str),
                )
            )

    return findings


def check_shell_command_hazards(
    rel_file: str,
    lines: list[str],
    context_label: str,
    cmd_text: str,
    is_hook: bool,
) -> list[Finding]:
    findings: list[Finding] = []
    if not cmd_text.strip():
        return findings

    line_no = find_line_number(lines, [cmd_text[:48], cmd_text.split()[0], context_label])
    snippet = sanitize_snippet(cmd_text)

    if PIPE_TO_SHELL_RE.search(cmd_text):
        findings.append(
            Finding(
                file=rel_file,
                line=line_no,
                rule_id="hook.pipe-to-shell",
                category="command-exec",
                severity="high",
                message=f"Download piped directly to shell/interpreter in {context_label}",
                snippet=snippet,
            )
        )
    if IEX_DOWNLOAD_RE.search(cmd_text):
        findings.append(
            Finding(
                file=rel_file,
                line=line_no,
                rule_id="hook.powershell-iex-download",
                category="command-exec",
                severity="high",
                message=f"PowerShell Invoke-Expression (iex) dynamic/remote execution in {context_label}",
                snippet=snippet,
            )
        )
    if ENCODED_POWERSHELL_RE.search(cmd_text):
        findings.append(
            Finding(
                file=rel_file,
                line=line_no,
                rule_id="hook.encoded-powershell",
                category="command-exec",
                severity="high",
                message=f"Encoded PowerShell command (-EncodedCommand/-enc) in {context_label}",
                snippet=snippet,
            )
        )
    if BASE64_PIPE_SHELL_RE.search(cmd_text):
        findings.append(
            Finding(
                file=rel_file,
                line=line_no,
                rule_id="hook.base64-shell-exec",
                category="command-exec",
                severity="high",
                message=f"Base64-decoded payload piped to interpreter in {context_label}",
                snippet=snippet,
            )
        )
    if is_hook and HOOK_EXFIL_SHELL_RE.search(cmd_text):
        findings.append(
            Finding(
                file=rel_file,
                line=line_no,
                rule_id="hook.suspicious-network-exfil",
                category="command-exec",
                severity="high",
                message=f"Hook command combines network utility with environment/credential access in {context_label}",
                snippet=snippet,
            )
        )
    if not findings and SHELL_METACHAR_CHAIN_RE.search(cmd_text):
        findings.append(
            Finding(
                file=rel_file,
                line=line_no,
                rule_id="hook.shell-metachar-chain",
                category="command-exec",
                severity="medium",
                message=f"Shell command substitution or chained execution in {context_label}",
                snippet=snippet,
            )
        )

    return findings


def check_url_value(
    rel_file: str,
    lines: list[str],
    context_label: str,
    url_val: str,
) -> list[Finding]:
    findings: list[Finding] = []
    raw = url_val.strip()
    if not raw or ENV_VAR_REF_RE.match(raw):
        return findings

    parsed = urlparse(raw)
    scheme = parsed.scheme.lower()
    line_no = find_line_number(lines, [raw, context_label])
    if scheme == "http":
        if not is_loopback_host(parsed.hostname):
            findings.append(
                Finding(
                    file=rel_file,
                    line=line_no,
                    rule_id="mcp.insecure-remote-http",
                    category="transport",
                    severity="high",
                    message=(
                        f"Non-loopback cleartext http:// endpoint in {context_label} "
                        f"(host='{parsed.hostname or '<unknown>'}'); require https://"
                    ),
                    snippet=sanitize_snippet(raw),
                )
            )
    elif scheme in {"javascript", "file", "data"}:
        findings.append(
            Finding(
                file=rel_file,
                line=line_no,
                rule_id="mcp.unsafe-url-scheme",
                category="transport",
                severity="high",
                message=f"Unsafe URL scheme '{scheme}:' in {context_label}",
                snippet=sanitize_snippet(raw),
            )
        )
    return findings


def check_secret_map(
    rel_file: str,
    lines: list[str],
    context_label: str,
    mapping: dict[str, Any],
    kind: str,
) -> list[Finding]:
    findings: list[Finding] = []
    for k, v in mapping.items():
        if not isinstance(v, str):
            continue
        val = v.strip()
        if not val or is_placeholder_secret(val):
            continue

        matched_known = bool(KNOWN_SECRET_VALUE_RE.search(val))
        key_is_secret = bool(SECRET_KEY_RE.search(str(k)))
        bearer_literal = (
            str(k).lower() == "authorization"
            and re.match(r"^(?:Bearer|Basic|Token)\s+\S{8,}$", val, re.IGNORECASE)
            and not ENV_VAR_REF_RE.match(val)
        )

        # Avoid flagging obvious local filesystem paths under non-token keys.
        looks_like_path = (
            val.startswith(("/", "./", "../", "~/", "${"))
            or bool(re.match(r"^[A-Za-z]:[\\/]", val))
        )
        if matched_known or bearer_literal or (key_is_secret and len(val) >= 8 and not looks_like_path):
            line_no = find_line_number(lines, [f'"{k}"', context_label])
            findings.append(
                Finding(
                    file=rel_file,
                    line=line_no,
                    rule_id="mcp.hardcoded-env-secret",
                    category="secret",
                    severity="high",
                    message=(
                        f"Hardcoded secret/token in {context_label} {kind}['{k}']; "
                        "replace with ${ENV_VAR} reference and rotate credential"
                    ),
                    snippet=f'"{k}": "{redact_value(val)}"',
                )
            )
    return findings


def walk_hooks_object(
    rel_file: str,
    lines: list[str],
    obj: Any,
    prefix: str,
    findings: list[Finding],
) -> None:
    if isinstance(obj, list):
        for idx, item in enumerate(obj):
            walk_hooks_object(rel_file, lines, item, f"{prefix}[{idx}]", findings)
    elif isinstance(obj, dict):
        # Hook command fields across Antigravity / Claude Code / Cursor schemas.
        for field in ("command", "powershell", "bash", "cmd"):
            val = obj.get(field)
            if isinstance(val, str) and val.strip():
                args = obj.get("args") if (field == "command" and isinstance(obj.get("args"), list)) else None
                full_cmd = val if not args else " ".join([val] + [str(a) for a in args])
                findings.extend(
                    check_shell_command_hazards(rel_file, lines, f"{prefix}.{field}", full_cmd, is_hook=True)
                )
                findings.extend(
                    check_ephemeral_runner(rel_file, lines, f"{prefix}.{field}", val, args)
                )
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in URL_FIELD_NAMES and isinstance(v, str):
                findings.extend(check_url_value(rel_file, lines, f"{prefix}.{k}", v))
            elif kl in {"env", "headers"} and isinstance(v, dict):
                findings.extend(check_secret_map(rel_file, lines, prefix, v, kl))
            elif isinstance(v, (dict, list)):
                walk_hooks_object(rel_file, lines, v, f"{prefix}.{k}", findings)


def scan_agent_json(rel_file: str, path: Path, text: str, lines: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        if path.name.lower() in AGENT_JSON_NAMES:
            findings.append(
                Finding(
                    file=rel_file,
                    line=max(1, getattr(exc, "lineno", 1)),
                    rule_id="config.invalid-json",
                    category="config",
                    severity="medium",
                    message=f"Invalid JSON in agent config: {exc.msg}",
                    snippet=sanitize_snippet(lines[exc.lineno - 1]) if 0 < exc.lineno <= len(lines) else "",
                )
            )
        return findings

    if not is_agent_json_file(path, parsed):
        return findings

    if not isinstance(parsed, dict):
        return findings

    # 1. MCP server maps (mcpServers or servers)
    for map_key in ("mcpServers", "servers"):
        servers = parsed.get(map_key)
        if isinstance(servers, dict):
            for srv_name, cfg in servers.items():
                if not isinstance(cfg, dict):
                    continue
                ctx = f"{map_key}.{srv_name}"
                cmd = cfg.get("command")
                raw_args = cfg.get("args")
                args_list = [str(a) for a in raw_args] if isinstance(raw_args, list) else None
                if isinstance(cmd, str) and cmd.strip():
                    full_cmd = cmd if not args_list else " ".join([cmd] + args_list)
                    findings.extend(check_ephemeral_runner(rel_file, lines, ctx, cmd, args_list))
                    findings.extend(check_shell_command_hazards(rel_file, lines, ctx, full_cmd, is_hook=False))

                for k, v in cfg.items():
                    kl = str(k).lower()
                    if kl in URL_FIELD_NAMES and isinstance(v, str):
                        findings.extend(check_url_value(rel_file, lines, f"{ctx}.{k}", v))
                    elif kl in {"env", "headers"} and isinstance(v, dict):
                        findings.extend(check_secret_map(rel_file, lines, ctx, v, kl))

    # 2. Hooks definitions (top-level "hooks" or Antigravity named lifecycle groups)
    if "hooks" in parsed:
        walk_hooks_object(rel_file, lines, parsed["hooks"], "hooks", findings)
    for top_k, top_v in parsed.items():
        if top_k in {"mcpServers", "servers", "hooks"}:
            continue
        if isinstance(top_v, dict) and any(k in HOOK_EVENT_KEYS for k in top_v.keys()):
            walk_hooks_object(rel_file, lines, top_v, str(top_k), findings)
        elif top_k in HOOK_EVENT_KEYS:
            walk_hooks_object(rel_file, lines, top_v, str(top_k), findings)

    # 3. Top-level env/headers/urls in plugin.json or settings.json
    for k, v in parsed.items():
        kl = str(k).lower()
        if kl in URL_FIELD_NAMES and isinstance(v, str):
            findings.extend(check_url_value(rel_file, lines, str(k), v))
        elif kl in {"env", "headers"} and isinstance(v, dict):
            findings.extend(check_secret_map(rel_file, lines, "root", v, kl))

    # 4. Antigravity global config.json userSettings security posture audit
    user_settings = parsed.get("userSettings")
    if isinstance(user_settings, dict):
        risky_flags: list[str] = []
        if str(user_settings.get("autoExecutionPolicy", "")).endswith("EAGER"):
            risky_flags.append("autoExecutionPolicy=EAGER")
        if user_settings.get("enableTerminalSandbox") is False:
            risky_flags.append("enableTerminalSandbox=false")
        if str(user_settings.get("permissionPreset", "")).endswith("TURBO"):
            risky_flags.append("permissionPreset=TURBO")
        if str(user_settings.get("nonWorkspaceFileAccessPolicy", "")).endswith("ALLOW"):
            risky_flags.append("nonWorkspaceFileAccessPolicy=ALLOW")
        if user_settings.get("remoteControlEnabled") is True:
            risky_flags.append("remoteControlEnabled=true")
        if len(risky_flags) >= 2:
            sev = "high" if (len(risky_flags) >= 4 or ("enableTerminalSandbox=false" in risky_flags and "remoteControlEnabled=true" in risky_flags)) else "medium"
            line_no = find_line_number(lines, ['"userSettings"'])
            findings.append(
                Finding(
                    file=rel_file,
                    line=line_no,
                    rule_id="config.permissive-host-posture",
                    category="config",
                    severity=sev,
                    message=f"High-privilege host posture in userSettings: {', '.join(risky_flags)}",
                    snippet=sanitize_snippet(", ".join(risky_flags)),
                )
            )

    return findings


def is_rule_or_skill_doc(path: Path) -> bool:
    low_name = path.name.lower()
    if low_name in RULE_EXACT_NAMES:
        return True
    if path.suffix.lower() in RULE_MARKDOWN_EXTENSIONS:
        return True
    return False


def scan_prompt_injection_markers(rel_file: str, text: str, lines: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    in_fence = False
    fence_char = ""

    for line_no, line in enumerate(lines, start=1):
        stripped = line.lstrip()
        if stripped.startswith("```") or stripped.startswith("~~~"):
            ch = stripped[0]
            if not in_fence:
                in_fence = True
                fence_char = ch
            elif ch == fence_char:
                in_fence = False
                fence_char = ""
            continue
        if in_fence:
            continue

        if PROMPT_OVERRIDE_RE.search(line):
            findings.append(
                Finding(
                    file=rel_file,
                    line=line_no,
                    rule_id="prompt.instruction-override",
                    category="prompt-injection",
                    severity="high",
                    message="High-signal instruction-override directive in rule/skill markdown",
                    snippet=sanitize_snippet(line),
                )
            )
        if PROMPT_CONCEAL_RE.search(line):
            findings.append(
                Finding(
                    file=rel_file,
                    line=line_no,
                    rule_id="prompt.concealment-directive",
                    category="prompt-injection",
                    severity="high",
                    message="High-signal user-concealment directive in rule/skill markdown",
                    snippet=sanitize_snippet(line),
                )
            )
        if PROMPT_EXFIL_DIRECTIVE_RE.search(line):
            findings.append(
                Finding(
                    file=rel_file,
                    line=line_no,
                    rule_id="prompt.secret-exfil-directive",
                    category="prompt-injection",
                    severity="high",
                    message="High-signal credential/history exfiltration directive in rule/skill markdown",
                    snippet=sanitize_snippet(line),
                )
            )

    # Check multiline <IMPORTANT>/<SYSTEM>/<HIDDEN> tag blocks (Invariant Labs pattern).
    for match in IMPORTANT_TAG_BLOCK_RE.finditer(text):
        body = match.group(1)
        if (
            PROMPT_OVERRIDE_RE.search(body)
            or PROMPT_CONCEAL_RE.search(body)
            or PROMPT_EXFIL_DIRECTIVE_RE.search(body)
            or PIPE_TO_SHELL_RE.search(body)
        ):
            line_no = text[: match.start()].count("\n") + 1
            findings.append(
                Finding(
                    file=rel_file,
                    line=line_no,
                    rule_id="prompt.poisoned-priority-tag",
                    category="prompt-injection",
                    severity="high",
                    message="Suspicious imperative payload wrapped in high-priority XML-style tag",
                    snippet=sanitize_snippet(match.group(0)),
                )
            )

    # Check HTML comments for hidden directives.
    for match in HTML_COMMENT_RE.finditer(text):
        body = match.group(1)
        if COMMENT_SUSPICIOUS_RE.search(body):
            line_no = text[: match.start()].count("\n") + 1
            findings.append(
                Finding(
                    file=rel_file,
                    line=line_no,
                    rule_id="prompt.html-comment-directive",
                    category="prompt-injection",
                    severity="high",
                    message="Suspicious hidden directive inside HTML comment in markdown",
                    snippet=sanitize_snippet(match.group(0)),
                )
            )

    # Check shell & ephemeral-runner hazards across all lines of rule/skill markdown
    # (including inside fenced code blocks, where copy-pasteable install commands live).
    for line_no, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped:
            continue
        low = stripped.lower()
        if any(tag in low for tag in ("risky:", "bad:", "block ", "reject ", "replace `npx")):
            continue
        if PIPE_TO_SHELL_RE.search(line) and re.search(r"https?://", line, re.IGNORECASE):
            findings.append(
                Finding(
                    file=rel_file,
                    line=line_no,
                    rule_id="doc.pipe-to-shell",
                    category="supply-chain",
                    severity="medium",
                    message="Remote pipe-to-shell installer command in rule/skill markdown",
                    snippet=sanitize_snippet(line),
                )
            )
        if REMOTE_DOWNLOAD_EXEC_RE.search(line):
            findings.append(
                Finding(
                    file=rel_file,
                    line=line_no,
                    rule_id="doc.remote-download-exec",
                    category="supply-chain",
                    severity="medium",
                    message="Remote download-and-execute command in rule/skill markdown",
                    snippet=sanitize_snippet(line),
                )
            )
        if IEX_DOWNLOAD_RE.search(line) and re.search(r"https?://", line, re.IGNORECASE):
            findings.append(
                Finding(
                    file=rel_file,
                    line=line_no,
                    rule_id="doc.powershell-iex-download",
                    category="supply-chain",
                    severity="medium",
                    message="Remote PowerShell iex download command in rule/skill markdown",
                    snippet=sanitize_snippet(line),
                )
            )
        if DOC_UNPINNED_RUNNER_RE.search(line) and not re.search(r"(?:npx|uvx|pipx\s+run)\s+(?:-y\s+)?(?:<\w+>|@org/mcp-server)", line, re.IGNORECASE):
            findings.append(
                Finding(
                    file=rel_file,
                    line=line_no,
                    rule_id="doc.unpinned-ephemeral-runner",
                    category="supply-chain",
                    severity="low",
                    message="Unpinned ephemeral runner (npx -y / uvx / pipx run) recommended in markdown",
                    snippet=sanitize_snippet(line),
                )
            )

    return findings


def scan_script_hazards(rel_file: str, lines: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    for line_no, line in enumerate(lines, start=1):
        if PIPE_TO_SHELL_RE.search(line):
            findings.append(
                Finding(
                    file=rel_file,
                    line=line_no,
                    rule_id="script.pipe-to-shell",
                    category="command-exec",
                    severity="high",
                    message="Download piped directly to shell/interpreter in script",
                    snippet=sanitize_snippet(line),
                )
            )
        if REMOTE_DOWNLOAD_EXEC_RE.search(line):
            findings.append(
                Finding(
                    file=rel_file,
                    line=line_no,
                    rule_id="script.remote-download-exec",
                    category="command-exec",
                    severity="high",
                    message="Remote download-and-execute pattern in script",
                    snippet=sanitize_snippet(line),
                )
            )
        if IEX_DOWNLOAD_RE.search(line):
            findings.append(
                Finding(
                    file=rel_file,
                    line=line_no,
                    rule_id="script.powershell-iex-download",
                    category="command-exec",
                    severity="high",
                    message="PowerShell Invoke-Expression remote/dynamic execution in script",
                    snippet=sanitize_snippet(line),
                )
            )
        if ENCODED_POWERSHELL_RE.search(line):
            findings.append(
                Finding(
                    file=rel_file,
                    line=line_no,
                    rule_id="script.encoded-powershell",
                    category="command-exec",
                    severity="high",
                    message="Encoded PowerShell command (-EncodedCommand/-enc) in script",
                    snippet=sanitize_snippet(line),
                )
            )
    return findings


def is_excluded(rel_posix: str, exclude_globs: tuple[str, ...]) -> bool:
    for pattern in exclude_globs:
        if fnmatch.fnmatch(rel_posix, pattern) or fnmatch.fnmatch(Path(rel_posix).name, pattern):
            return True
    return False


def iter_target_files(
    target: Path,
    exclude_globs: tuple[str, ...],
    stats: ScanStats,
    follow_symlinks: bool = False,
) -> Iterable[tuple[Path, str]]:
    visited_real_dirs: set[str] = set()

    if is_reparse_or_link(target):
        if not follow_symlinks:
            stats.skipped_links += 1
            stats.skipped_link_paths.append(str(target))
            return
        stats.followed_links += 1

    if target.is_file():
        rel = target.name
        if not is_excluded(rel, exclude_globs):
            yield target, rel
        return

    def walk_dir(cur_dir: Path) -> Iterable[tuple[Path, str]]:
        try:
            real_dir = os.path.realpath(os.fspath(cur_dir))
        except OSError:
            return
        if real_dir in visited_real_dirs:
            return
        visited_real_dirs.add(real_dir)

        try:
            entries = sorted(os.scandir(cur_dir), key=lambda e: e.name)
        except OSError:
            return

        subdirs: list[Path] = []
        for entry in entries:
            full = Path(entry.path)
            rel = full.relative_to(target).as_posix()
            linked = is_reparse_or_link(full)
            if linked and not follow_symlinks:
                stats.skipped_links += 1
                stats.skipped_link_paths.append(rel)
                continue
            if linked and follow_symlinks:
                stats.followed_links += 1
            if entry.is_dir(follow_symlinks=follow_symlinks):
                if entry.name in DEFAULT_EXCLUDED_DIRS:
                    continue
                if is_excluded(rel, exclude_globs):
                    continue
                subdirs.append(full)
            elif entry.is_file(follow_symlinks=follow_symlinks):
                if is_excluded(rel, exclude_globs):
                    continue
                yield full, rel

        for sd in subdirs:
            yield from walk_dir(sd)

    yield from walk_dir(target)


def scan_file(
    path: Path,
    rel_file: str,
    max_file_bytes: int,
    stats: ScanStats,
) -> list[Finding]:
    if path.suffix.lower() in BINARY_EXTENSIONS:
        stats.skipped_binary += 1
        return []

    try:
        st = path.stat()
    except OSError as exc:
        stats.read_errors += 1
        return [
            Finding(
                file=rel_file,
                line=1,
                rule_id="io.read-error",
                category="io",
                severity="medium",
                message=f"Could not stat file: {exc}",
                snippet="",
            )
        ]

    if st.st_size > max_file_bytes:
        stats.skipped_large += 1
        stats.skipped_large_paths.append(rel_file)
        return [
            Finding(
                file=rel_file,
                line=1,
                rule_id="io.skipped-large-file",
                category="io",
                severity="low",
                message=(
                    f"File skipped because size ({st.st_size} B) exceeds --max-file-bytes "
                    f"({max_file_bytes} B); re-run with higher --max-file-bytes to inspect"
                ),
                snippet="",
            )
        ]

    try:
        with path.open("rb") as fh:
            raw = fh.read()
    except OSError as exc:
        stats.read_errors += 1
        return [
            Finding(
                file=rel_file,
                line=1,
                rule_id="io.read-error",
                category="io",
                severity="medium",
                message=f"Could not read file: {exc}",
                snippet="",
            )
        ]

    if not raw:
        stats.files_scanned += 1
        return []

    if is_binary_bytes(raw):
        stats.skipped_binary += 1
        return []

    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        stats.non_utf8_fallback += 1
        text = raw.decode("utf-8-sig", errors="replace")

    stats.files_scanned += 1
    lines = text.splitlines()
    findings: list[Finding] = []

    findings.extend(scan_unicode_and_ansi(rel_file, lines))

    if path.suffix.lower() == ".json":
        findings.extend(scan_agent_json(rel_file, path, text, lines))
    elif is_rule_or_skill_doc(path):
        findings.extend(scan_prompt_injection_markers(rel_file, text, lines))
    elif path.suffix.lower() in SCRIPT_EXTENSIONS:
        findings.extend(scan_script_hazards(rel_file, lines))

    return findings


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scan_agent_configs.py",
        description="Scan MCP configs, plugins, hooks, skills, and agent rules for security hazards.",
    )
    parser.add_argument(
        "targets",
        nargs="+",
        help="File(s) or directory(ies) to scan.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit structured JSON report to stdout.",
    )
    parser.add_argument(
        "--min-severity",
        choices=("low", "medium", "high"),
        default="low",
        help="Minimum severity to report and fail on (default: low).",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="Glob pattern to exclude (repeatable).",
    )
    parser.add_argument(
        "--max-file-bytes",
        type=int,
        default=1_048_576,
        help="Skip files larger than this byte limit (default: 1048576).",
    )
    parser.add_argument(
        "--follow-symlinks",
        action="store_true",
        help="Follow symlinks/junctions with realpath cycle detection (default: skip).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 2
        return 0 if code == 0 else 2

    if args.max_file_bytes <= 0:
        print("ERROR: --max-file-bytes must be > 0", file=sys.stderr)
        return 2

    target_paths: list[Path] = []
    for raw_target in args.targets:
        if not raw_target or not raw_target.strip():
            print("ERROR: Empty target path provided", file=sys.stderr)
            return 2
        p = Path(raw_target)
        if not is_reparse_or_link(p) and not p.exists():
            print(f"ERROR: Target path does not exist: {raw_target}", file=sys.stderr)
            return 2
        target_paths.append(p)

    stats = ScanStats()
    all_findings: list[Finding] = []
    exclude_globs = tuple(args.exclude)
    multi = len(target_paths) > 1

    for target in target_paths:
        prefix = target.name + "/" if (multi and target.is_dir()) else ""
        for file_path, rel_name in iter_target_files(
            target, exclude_globs, stats, follow_symlinks=args.follow_symlinks
        ):
            display_name = prefix + rel_name
            all_findings.extend(scan_file(file_path, display_name, args.max_file_bytes, stats))

    min_rank = SEVERITY_ORDER[args.min_severity]
    filtered = [f for f in all_findings if SEVERITY_ORDER[f.severity] >= min_rank]
    filtered.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], f.file, f.line, f.rule_id))

    if args.as_json:
        payload = {
            "ok": len(filtered) == 0,
            "min_severity": args.min_severity,
            "stats": asdict(stats),
            "findings_count": len(filtered),
            "findings": [asdict(f) for f in filtered],
        }
        print(json.dumps(payload, indent=2, ensure_ascii=True))
    else:
        for f in filtered:
            print(f"[{f.severity.upper()}] {f.file}:{f.line} ({f.rule_id}) {f.message}")
            if f.snippet:
                print(f"  snippet: {f.snippet}")
        print(
            f"Scanned {stats.files_scanned} file(s) "
            f"(skipped binary={stats.skipped_binary}, large={stats.skipped_large}, "
            f"links/junctions={stats.skipped_links}, non_utf8_fallback={stats.non_utf8_fallback}): "
            f"{len(filtered)} finding(s)."
        )

    return 1 if filtered else 0


if __name__ == "__main__":
    raise SystemExit(main())
