#!/usr/bin/env python3
"""Fast zero-dependency pre-audit security hygiene scanner (Python 3.12+ stdlib).

Detects common secret patterns, private keys, risky execution/deserialization/TLS
sinks, and CI/CD hygiene pitfalls. Emits structured findings with file:line and
exits non-zero on findings or invalid input.

Exit codes:
  0 - Clean (no findings at or above --min-severity)
  1 - One or more findings detected
  2 - Invalid arguments, missing/inaccessible target path, or runtime error
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, Iterator, Sequence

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
        ".tox",
        "dist",
        "build",
        "target",
        ".next",
        ".nuxt",
        "vendor",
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

PLACEHOLDER_SUBSTRINGS: tuple[str, ...] = (
    "example",
    "changeme",
    "change_me",
    "replace_me",
    "placeholder",
    "your_api_key",
    "your-api-key",
    "your_secret",
    "your_token",
    "insert_here",
    "<your",
    "xxxxxxxx",
    "00000000",
    "11111111",
    "abcdef12",
)


@dataclass(frozen=True)
class Rule:
    rule_id: str
    category: str  # "secret" | "sink" | "config"
    severity: str  # "high" | "medium" | "low"
    message: str
    pattern: re.Pattern[str]
    redact_match: bool = False
    path_globs: tuple[str, ...] = ()
    extensions: frozenset[str] = frozenset()
    skip_if_line_matches: re.Pattern[str] | None = None


@dataclass(frozen=True)
class Finding:
    file: str
    line: int
    rule_id: str
    category: str
    severity: str
    message: str
    snippet: str


CODE_EXTS = frozenset(
    {
        ".py",
        ".pyw",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".mts",
        ".cts",
        ".jsx",
        ".tsx",
        ".ps1",
        ".psm1",
        ".psd1",
        ".sh",
        ".bash",
        ".zsh",
        ".go",
        ".java",
        ".kt",
        ".rb",
        ".php",
        ".cs",
        ".c",
        ".cpp",
        ".h",
        ".hpp",
        ".rs",
    }
)

PY_EXTS = frozenset({".py", ".pyw"})
JS_EXTS = frozenset({".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx"})
PS_EXTS = frozenset({".ps1", ".psm1", ".psd1"})
YAML_EXTS = frozenset({".yml", ".yaml"})

# Regexes intentionally avoid literal self-matches when scanning this script.
RULES: tuple[Rule, ...] = (
    # --- Secrets & Private Keys ---
    Rule(
        rule_id="secret.private-key-header",
        category="secret",
        severity="high",
        message="Private key PEM header detected",
        pattern=re.compile(
            r"-----" + r"BEGIN(?: [A-Z0-9_-]{1,32})? PRIVATE KEY(?: BLOCK)?-----"
        ),
        redact_match=True,
    ),
    Rule(
        rule_id="secret.aws-access-key",
        category="secret",
        severity="high",
        message="Possible AWS Access Key ID detected",
        pattern=re.compile(r"\b(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16}\b"),
        redact_match=True,
    ),
    Rule(
        rule_id="secret.github-token",
        category="secret",
        severity="high",
        message="Possible GitHub token detected",
        pattern=re.compile(
            r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,255})\b"
        ),
        redact_match=True,
    ),
    Rule(
        rule_id="secret.google-api-key",
        category="secret",
        severity="high",
        message="Possible Google API key detected",
        pattern=re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
        redact_match=True,
    ),
    Rule(
        rule_id="secret.slack-token",
        category="secret",
        severity="high",
        message="Possible Slack token detected",
        pattern=re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,64}\b"),
        redact_match=True,
    ),
    Rule(
        rule_id="secret.stripe-live-key",
        category="secret",
        severity="high",
        message="Possible Stripe live key detected",
        pattern=re.compile(r"\b[sr]k_live_[0-9A-Za-z]{20,}\b"),
        redact_match=True,
    ),
    Rule(
        rule_id="secret.anthropic-key",
        category="secret",
        severity="high",
        message="Possible Anthropic API key detected",
        pattern=re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"),
        redact_match=True,
    ),
    Rule(
        rule_id="secret.openai-key",
        category="secret",
        severity="high",
        message="Possible OpenAI API key detected",
        pattern=re.compile(r"\bsk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}\b"),
        redact_match=True,
    ),
    Rule(
        rule_id="secret.jwt-token",
        category="secret",
        severity="medium",
        message="Hardcoded JWT-like token detected",
        pattern=re.compile(
            r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"
        ),
        redact_match=True,
    ),
    Rule(
        rule_id="secret.url-credentials",
        category="secret",
        severity="high",
        message="Credentials embedded directly in URL",
        pattern=re.compile(
            r"\b(?:https?|ftp|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://"
            r"[^/\s:@\"']{1,64}:[^/\s@\"']{4,128}@[A-Za-z0-9._-]+"
        ),
        redact_match=True,
    ),
    Rule(
        rule_id="secret.hardcoded-assignment",
        category="secret",
        severity="medium",
        message="Possible hardcoded secret/password/token assignment",
        pattern=re.compile(
            r"""(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|"""
            r"""client[_-]?secret|private[_-]?key|db[_-]?password|passwd|password)\b"""
            r"""\s*[:=]\s*["']([^"'\s${}]{12,})["']"""
        ),
        redact_match=True,
    ),
    # --- Risky Sinks & Insecure Flags ---
    Rule(
        rule_id="sink.tls-verify-disabled",
        category="sink",
        severity="high",
        message="TLS certificate verification disabled",
        pattern=re.compile(
            r"(?:\bverify\s*=\s*False\b|"
            r"\brejectUnauthorized\s*:\s*false\b|"
            r"\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0['\"]?|"
            r"\bInsecureSkipVerify\s*:\s*true\b|"
            r"[-]SkipCertificateCheck\b)"
        ),
        extensions=CODE_EXTS | YAML_EXTS | frozenset({".env", ".cfg", ".ini", ".toml", ".json"}),
    ),
    Rule(
        rule_id="sink.python-shell-true",
        category="sink",
        severity="high",
        message="Python subprocess invoked with shell=True (command injection risk)",
        pattern=re.compile(r"\bsubprocess\.[A-Za-z_]+\([^)]*\bshell\s*=\s*True\b"),
        extensions=PY_EXTS,
    ),
    Rule(
        rule_id="sink.python-os-system",
        category="sink",
        severity="medium",
        message="os.system/os.popen invokes a shell (prefer subprocess with argv list)",
        pattern=re.compile(r"\bos\.(?:system|popen)\s*\("),
        extensions=PY_EXTS,
    ),
    Rule(
        rule_id="sink.python-unsafe-deserialization",
        category="sink",
        severity="high",
        message="Unsafe Python deserialization (pickle/marshal/shelve/yaml.load without SafeLoader)",
        pattern=re.compile(
            r"(?:\b(?:c?[Pp]ickle|marshal)\.(?:loads?|Unpickler)\s*\(|"
            r"\bshelve\.open\s*\(|"
            r"\byaml\.load\s*\()"
        ),
        extensions=PY_EXTS,
        skip_if_line_matches=re.compile(r"\b(?:SafeLoader|CSafeLoader|BaseLoader)\b"),
    ),
    Rule(
        rule_id="sink.dynamic-eval-exec",
        category="sink",
        severity="medium",
        message="Dynamic code execution sink (eval/exec/new Function)",
        pattern=re.compile(r"(?:\b(?:eval|exec)\s*\(|\bnew\s+Function\s*\()"),
        extensions=PY_EXTS | JS_EXTS,
        skip_if_line_matches=re.compile(r"\.(?:exec|eval)\s*\("),
    ),
    Rule(
        rule_id="sink.js-child-process-exec",
        category="sink",
        severity="high",
        message="Node child_process exec/execSync or shell:true (command injection risk)",
        pattern=re.compile(
            r"(?:\bchild_process\b[^\n]*\bexec(?:Sync)?\s*\(|"
            r"\bexecSync\s*\(|"
            r"\bspawn(?:Sync)?\s*\([^)]*\bshell\s*:\s*true\b)"
        ),
        extensions=JS_EXTS,
    ),
    Rule(
        rule_id="sink.dom-xss",
        category="sink",
        severity="medium",
        message="Potential DOM XSS sink (innerHTML/outerHTML/document.write/dangerouslySetInnerHTML)",
        pattern=re.compile(
            r"(?:\.(?:innerHTML|outerHTML)\s*=|\bdocument\.write\s*\(|\bdangerouslySetInnerHTML\b)"
        ),
        extensions=JS_EXTS | frozenset({".html", ".htm", ".vue", ".svelte"}),
    ),
    Rule(
        rule_id="sink.powershell-iex",
        category="sink",
        severity="high",
        message="PowerShell Invoke-Expression (command injection risk)",
        pattern=re.compile(r"(?i)(?:\bInvoke-Expression\b|(?:^|[|;&\s])iex\s+)"),
        extensions=PS_EXTS,
    ),
    Rule(
        rule_id="sink.weak-crypto-ecb",
        category="sink",
        severity="high",
        message="Insecure ECB block cipher mode detected",
        pattern=re.compile(r"(?:\bMODE[_]ECB\b|['\"][^'\"]*/E" + r"CB/[^'\"]*['\"]|\baes-\d+-ecb\b)"),
        extensions=CODE_EXTS,
    ),
    Rule(
        rule_id="sink.java-object-deserialization",
        category="sink",
        severity="high",
        message="Java ObjectInputStream deserialization sink detected",
        pattern=re.compile(r"\bObjectInputStream\s*\("),
        extensions=frozenset({".java", ".kt"}),
    ),
    # --- CI / Config Hygiene ---
    Rule(
        rule_id="config.gha-pull-request-target",
        category="config",
        severity="high",
        message="GitHub Actions pull_request_target trigger (verify PR head is never executed)",
        pattern=re.compile(
            r"^\s*(?:-\s*|on:\s*(?:\[[^\]]*,\s*|\[\s*)?)?pull_request_target\b"
        ),
        path_globs=("*.github/workflows/*.yml", "*.github/workflows/*.yaml"),
    ),
    Rule(
        rule_id="config.gha-unpinned-action",
        category="config",
        severity="medium",
        message="GitHub Action not pinned to a full 40-char commit SHA",
        pattern=re.compile(
            r"^\s*-?\s*uses:\s*(?!\./|docker://)[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@(?!([0-9a-fA-F]{40})\b)\S+"
        ),
        path_globs=("*.github/workflows/*.yml", "*.github/workflows/*.yaml"),
    ),
    Rule(
        rule_id="config.bind-all-interfaces",
        category="config",
        severity="low",
        message="Service bound to 0.0.0.0 (verify intentional exposure and auth/TLS)",
        pattern=re.compile(r"""['"]0\.0\.0\.0['"]"""),
        extensions=CODE_EXTS | YAML_EXTS | frozenset({".json", ".toml", ".cfg", ".ini", ".env"}),
    ),
)


def is_reparse_or_link(path: Path) -> bool:
    """Return True if path is a symlink or Windows NTFS directory junction."""
    if os.path.islink(path):
        return True
    is_junc = getattr(os.path, "isjunction", None)
    if is_junc is not None and is_junc(path):
        return True
    return False


def is_binary_file(path: Path) -> bool:
    if path.suffix.lower() in BINARY_EXTENSIONS:
        return True
    try:
        with path.open("rb") as fh:
            chunk = fh.read(8192)
    except OSError:
        return True
    return b"\x00" in chunk


def redact_value(value: str) -> str:
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}...{value[-4:]}"


def looks_like_placeholder(text: str) -> bool:
    lower = text.lower()
    if any(p in lower for p in PLACEHOLDER_SUBSTRINGS):
        return True
    # Reject repetitive single-char strings like "aaaaaaaaaaaa"
    if len(set(lower)) <= 2 and len(lower) >= 8:
        return True
    return False


def make_snippet(line: str, match: re.Match[str], redact: bool) -> str:
    text = line.strip()
    if redact:
        secret = match.group(1) if match.lastindex else match.group(0)
        text = text.replace(secret, redact_value(secret))
    if len(text) > 160:
        return text[:157] + "..."
    return text


def path_matches_rule(path: Path, rel_posix: str, rule: Rule) -> bool:
    if rule.path_globs:
        resolved_posix = path.resolve().as_posix()
        if not any(
            fnmatch.fnmatch(rel_posix, g) or fnmatch.fnmatch(resolved_posix, g)
            for g in rule.path_globs
        ):
            return False
    if rule.extensions:
        ext = path.suffix.lower()
        name_lower = path.name.lower()
        if ext not in rule.extensions and not (name_lower.startswith(".env") and ".env" in rule.extensions):
            return False
    return True


def iter_files(
    root: Path,
    excluded_dirs: frozenset[str],
    exclude_globs: Sequence[str],
    follow_symlinks: bool,
    stats: dict[str, int],
) -> Iterator[tuple[Path, str]]:
    if root.is_file():
        if not follow_symlinks and is_reparse_or_link(root):
            stats["skipped_links"] += 1
            return
        yield root, root.name
        return

    for dirpath, dirnames, filenames in os.walk(root, followlinks=follow_symlinks):
        current = Path(dirpath)
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            if d in excluded_dirs:
                continue
            dpath = current / d
            if not follow_symlinks and is_reparse_or_link(dpath):
                stats["skipped_links"] += 1
                continue
            rel_d = dpath.relative_to(root).as_posix()
            if any(fnmatch.fnmatch(rel_d, g) or fnmatch.fnmatch(d, g) for g in exclude_globs):
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            fpath = current / fname
            if not follow_symlinks and is_reparse_or_link(fpath):
                stats["skipped_links"] += 1
                continue
            rel = fpath.relative_to(root).as_posix()
            if any(fnmatch.fnmatch(rel, g) or fnmatch.fnmatch(fname, g) for g in exclude_globs):
                continue
            yield fpath, rel


def scan_file(
    path: Path,
    display_path: str,
    rel_posix: str,
    min_sev: int,
    max_file_bytes: int,
    stats: dict[str, int],
) -> list[Finding]:
    try:
        size = path.stat().st_size
    except OSError as exc:
        stats["errors"] += 1
        print(f"WARN: unable to stat {display_path}: {exc}", file=sys.stderr)
        return []

    if size == 0:
        stats["files_scanned"] += 1
        return []
    if size > max_file_bytes:
        stats["skipped_large"] += 1
        return []
    if is_binary_file(path):
        stats["skipped_binary"] += 1
        return []

    active_rules = [
        r
        for r in RULES
        if SEVERITY_ORDER[r.severity] >= min_sev and path_matches_rule(path, rel_posix, r)
    ]
    if not active_rules:
        stats["files_scanned"] += 1
        return []

    try:
        raw = path.read_bytes()
    except OSError as exc:
        stats["errors"] += 1
        print(f"WARN: unable to read {display_path}: {exc}", file=sys.stderr)
        return []

    text = raw.decode("utf-8-sig", errors="replace")
    stats["files_scanned"] += 1
    findings: list[Finding] = []

    seen_keys: set[tuple[str, int, str]] = set()
    lines = text.splitlines()

    def add_finding(
        lineno: int,
        rule_id: str,
        category: str,
        severity: str,
        message: str,
        snippet: str,
    ) -> None:
        key = (display_path, lineno, rule_id)
        if key in seen_keys:
            return
        seen_keys.add(key)
        findings.append(
            Finding(
                file=display_path,
                line=lineno,
                rule_id=rule_id,
                category=category,
                severity=severity,
                message=message,
                snippet=snippet,
            )
        )

    is_py = path.suffix.lower() in PY_EXTS
    py_tree = None
    if is_py:
        import ast

        try:
            py_tree = ast.parse(text, filename=str(path))
        except SyntaxError:
            py_tree = None

    py_ast_owned_rules = frozenset(
        {
            "sink.python-shell-true",
            "sink.python-os-system",
            "sink.python-unsafe-deserialization",
            "sink.dynamic-eval-exec",
            "sink.tls-verify-disabled",
        }
    )

    for lineno, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        for rule in active_rules:
            if py_tree is not None and rule.rule_id in py_ast_owned_rules:
                continue
            if rule.skip_if_line_matches and rule.skip_if_line_matches.search(line):
                continue
            if rule.rule_id == "config.gha-pull-request-target":
                code_part = line.split("#", 1)[0]
                match = rule.pattern.search(code_part)
            else:
                match = rule.pattern.search(line)
            if not match:
                continue
            if rule.rule_id == "secret.hardcoded-assignment":
                val = match.group(1)
                if looks_like_placeholder(val):
                    continue
            add_finding(
                lineno=lineno,
                rule_id=rule.rule_id,
                category=rule.category,
                severity=rule.severity,
                message=rule.message,
                snippet=make_snippet(line, match, rule.redact_match),
            )

    # AST-based Python sink pass owns Python sink rules when parsing succeeds.
    if py_tree is not None and min_sev <= SEVERITY_ORDER["high"]:
        tree = py_tree
        if tree is not None:
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                lineno = getattr(node, "lineno", 1)
                src_line = lines[lineno - 1].strip() if 1 <= lineno <= len(lines) else ""
                if len(src_line) > 160:
                    src_line = src_line[:157] + "..."
                func = node.func
                attr_name = func.attr if isinstance(func, ast.Attribute) else None
                base_name = (
                    func.value.id
                    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name)
                    else None
                )
                bare_name = func.id if isinstance(func, ast.Name) else None

                # subprocess.*(..., shell=True)
                if base_name == "subprocess":
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            add_finding(
                                lineno,
                                "sink.python-shell-true",
                                "sink",
                                "high",
                                "Python subprocess invoked with shell=True (command injection risk)",
                                src_line,
                            )
                # verify=False keyword arg
                for kw in node.keywords:
                    if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                        add_finding(
                            lineno,
                            "sink.tls-verify-disabled",
                            "sink",
                            "high",
                            "TLS certificate verification disabled",
                            src_line,
                        )
                # yaml.load(...) without SafeLoader/CSafeLoader/BaseLoader
                if base_name == "yaml" and attr_name == "load":
                    safe_loader = False
                    for kw in node.keywords:
                        if kw.arg == "Loader":
                            lv = kw.value
                            lname = lv.id if isinstance(lv, ast.Name) else (lv.attr if isinstance(lv, ast.Attribute) else "")
                            if lname in {"SafeLoader", "CSafeLoader", "BaseLoader"}:
                                safe_loader = True
                    if not safe_loader:
                        add_finding(
                            lineno,
                            "sink.python-unsafe-deserialization",
                            "sink",
                            "high",
                            "Unsafe Python deserialization (pickle/marshal/shelve/yaml.load without SafeLoader)",
                            src_line,
                        )
                # pickle/marshal/shelve
                if (base_name in {"pickle", "cPickle", "_pickle", "marshal"} and attr_name in {"load", "loads", "Unpickler"}) or (
                    base_name == "shelve" and attr_name == "open"
                ):
                    add_finding(
                        lineno,
                        "sink.python-unsafe-deserialization",
                        "sink",
                        "high",
                        "Unsafe Python deserialization (pickle/marshal/shelve/yaml.load without SafeLoader)",
                        src_line,
                    )
                # os.system / os.popen
                if base_name == "os" and attr_name in {"system", "popen"} and min_sev <= SEVERITY_ORDER["medium"]:
                    add_finding(
                        lineno,
                        "sink.python-os-system",
                        "sink",
                        "medium",
                        "os.system/os.popen invokes a shell (prefer subprocess with argv list)",
                        src_line,
                    )
                # bare eval() / exec()
                if bare_name in {"eval", "exec"} and min_sev <= SEVERITY_ORDER["medium"]:
                    add_finding(
                        lineno,
                        "sink.dynamic-eval-exec",
                        "sink",
                        "medium",
                        "Dynamic code execution sink (eval/exec/new Function)",
                        src_line,
                    )
    return findings


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Fast stdlib security hygiene pre-audit scanner (secrets, risky sinks, CI pitfalls)."
    )
    parser.add_argument(
        "paths",
        nargs="+",
        help="File(s) or directory(ies) to scan.",
    )
    parser.add_argument(
        "--min-severity",
        choices=("low", "medium", "high"),
        default="low",
        help="Minimum severity to report and trigger non-zero exit (default: low).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output to stdout.",
    )
    parser.add_argument(
        "--max-file-bytes",
        type=int,
        default=2 * 1024 * 1024,
        help="Skip files larger than this byte limit (default: 2097152).",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="Additional glob pattern(s) to exclude (repeatable).",
    )
    parser.add_argument(
        "--no-default-excludes",
        action="store_true",
        help="Do not skip default build/VCS directories (.git, node_modules, .venv, etc.).",
    )
    parser.add_argument(
        "--follow-symlinks",
        action="store_true",
        help="Follow symlinks and Windows junctions (disabled by default for safety).",
    )
    args = parser.parse_args(argv)
    if args.max_file_bytes <= 0:
        parser.error("--max-file-bytes must be a positive integer")
    return args


def validate_targets(raw_paths: Iterable[str]) -> list[Path]:
    targets: list[Path] = []
    for raw in raw_paths:
        p = Path(raw)
        if not p.exists():
            raise FileNotFoundError(f"Target path does not exist: {raw}")
        if not (p.is_file() or p.is_dir()):
            raise ValueError(f"Target path is neither a regular file nor directory: {raw}")
        targets.append(p)
    return targets


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)

    try:
        targets = validate_targets(args.paths)
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    excluded_dirs = frozenset() if args.no_default_excludes else DEFAULT_EXCLUDED_DIRS
    min_sev = SEVERITY_ORDER[args.min_severity]
    stats = {
        "files_scanned": 0,
        "skipped_binary": 0,
        "skipped_large": 0,
        "skipped_links": 0,
        "errors": 0,
    }
    findings: list[Finding] = []

    for target in targets:
        for fpath, rel_posix in iter_files(
            target, excluded_dirs, args.exclude, args.follow_symlinks, stats
        ):
            display = fpath.as_posix() if target.is_file() else f"{target.as_posix().rstrip('/')}/{rel_posix}"
            findings.extend(
                scan_file(fpath, display, rel_posix, min_sev, args.max_file_bytes, stats)
            )

    findings.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], f.file, f.line, f.rule_id))

    if args.json:
        payload = {
            "summary": {
                "findings_count": len(findings),
                **stats,
            },
            "findings": [asdict(f) for f in findings],
        }
        print(json.dumps(payload, indent=2))
    else:
        for f in findings:
            print(f"[{f.severity.upper()}] {f.file}:{f.line} ({f.rule_id}) {f.message}")
            print(f"    {f.snippet}")
        print(
            f"Scanned {stats['files_scanned']} file(s) "
            f"(skipped: {stats['skipped_binary']} binary, {stats['skipped_large']} large, "
            f"{stats['skipped_links']} link/junction): {len(findings)} finding(s)."
        )

    if stats["errors"] > 0 and not findings:
        return 2
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
