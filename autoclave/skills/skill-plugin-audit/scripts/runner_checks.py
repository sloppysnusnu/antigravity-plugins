#!/usr/bin/env python3
"""Unified unpinned-runner and package-spec checks for CLI, shell, and JSON configs (stdlib only)."""

from __future__ import annotations

import re
import sys
from typing import Any

sys.dont_write_bytecode = True

from security_rules import (
    _HOOK_CMD_KEYS,
    _RUNNER_KEYWORDS,
    _RUNNER_NPM_PIN_RE,
    _RUNNER_NPM_VAL_FLAGS,
    _RUNNER_PY_PIN_RE,
    _RUNNER_PY_VAL_FLAGS,
    _RUNNER_SEP_TOKENS,
)
from shell_lexer import (
    _BARE_REDIR_OP_RE,
    _PIPE_WRAPPERS,
    _REDIR_TOKEN_RE,
    _extract_embedded_subshells,
    _extract_env_split_with_consumed,
    _extract_quoted_literals_linear,
    _find_matching_group_end,
    _is_wrapper_value_flag,
    _split_shell_words_linear,
    _split_top_level_amps,
    _split_top_level_ops,
    _split_top_level_pipes,
    _unquote_shell_token,
    _unwrap_wrapper_prefix,
)

def _strip_attached_redir(tok: str) -> str:
    """Strip an unquoted attached redirection suffix (e.g. `>/dev/null`) without eating version digits or quoted payloads."""
    in_q: str | None = None
    i = 0
    n = len(tok)
    while i < n:
        ch = tok[i]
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
                in_q = "$'" if (ch == "'" and i > 0 and tok[i - 1] == "$") else ch
            elif ch in (">", "<") or (ch == "&" and i + 1 < n and tok[i + 1] == ">"):
                return tok[:i]
        i += 1
    return tok

def _deobfuscate_runner_cmd(tok: str) -> str:
    """Strip inline quote/escape obfuscation from a command token while preserving Windows drive paths."""
    cleaned = _unquote_shell_token(tok).lstrip("@")
    no_q = cleaned.replace('"', "").replace("'", "").replace("`", "").replace("^", "")
    cmd = re.split(r"[/\\]", no_q)[-1].lower()
    if cmd in _RUNNER_KEYWORDS:
        return cmd
    if "\\" in no_q and not re.match(r"^[A-Za-z]:\\", no_q):
        posix_cmd = no_q.replace("\\", "").rsplit("/", 1)[-1].lower()
        return posix_cmd
    return cmd


def _check_runner_tokens(tokens: list[str], _depth: int = 0) -> bool:
    """Linear-time check for unpinned npx/pnpx/bunx/uvx/pipx run in a flat token list.

    Note: `recurse_calls=False` because `has_unpinned_runner` separately scans embedded
    subshells and quoted string literals across the full input line.
    """
    if _depth > 6:
        return False
    n = len(tokens)
    i = 0
    while i < n:
        raw = tokens[i]
        cleaned = raw.rstrip(",}])").lstrip("{[(&")
        cmd = _deobfuscate_runner_cmd(cleaned)
        if cmd == "env":
            ei = i + 1
            while ei < n and tokens[ei] not in _RUNNER_SEP_TOKENS:
                etok = _unquote_shell_token(tokens[ei].rstrip(",}])"))
                env_split = _extract_env_split_with_consumed(tokens, ei, etok)
                if env_split is not None:
                    payload, consumed = env_split
                    payload_toks = _split_shell_words_linear(payload)
                    tail_end = ei + consumed
                    while tail_end < n and tokens[tail_end] not in _RUNNER_SEP_TOKENS:
                        payload_toks.append(tokens[tail_end])
                        tail_end += 1
                    if payload_toks and _check_runner_tokens(payload_toks, _depth + 1):
                        return True
                    ei = tail_end
                    continue
                if etok.startswith("-"):
                    ei += 2 if _is_wrapper_value_flag("env", etok) else 1
                    continue
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", etok):
                    ei += 1
                    continue
                break
        if cmd not in _RUNNER_KEYWORDS:
            i += 1
            continue

        # Collect args until next shell separator, skipping standalone/attached redirections
        j = i + 1
        cmd_args: list[str] = []
        while j < n and tokens[j] not in _RUNNER_SEP_TOKENS:
            arg_raw = tokens[j].rstrip(",}])")
            if _BARE_REDIR_OP_RE.match(arg_raw):
                j += 2
                continue
            if _REDIR_TOKEN_RE.match(arg_raw):
                j += 1
                continue
            arg_clean = _unquote_shell_token(_strip_attached_redir(arg_raw))
            if arg_clean:
                cmd_args.append(arg_clean)
            j += 1

        res = _check_direct_runner_cmd(
            cmd,
            cmd_args,
            0,
            require_npx_yes=True,
            allow_trailing_yes=True,
            recurse_calls=False,
        )
        if res:
            return True

        i = j + 1
    return False



def has_unpinned_runner(text: str, _depth: int = 0) -> bool:
    """Linear-time detector for unpinned npx/pnpx/bunx/uvx/pipx run commands in raw text."""
    if not text or _depth > 4:
        return False
    collapsed = re.sub(r"[\\`^][ \t]*\r?\n[ \t]*", "", text)
    low = re.sub(r"[\"'`^\\]", "", collapsed.lower())
    if "$'" not in collapsed and not any(kw in low for kw in ("npx", "pnpx", "bunx", "uvx", "pipx")):
        return False
    for line in collapsed.splitlines():
        s = line.strip()
        if not s:
            continue
        for op_part in _split_top_level_ops(s):
            for amp_part in _split_top_level_amps(op_part):
                for pipe_part in _split_top_level_pipes(amp_part):
                    toks = _split_shell_words_linear(pipe_part)
                    if toks and _check_runner_tokens(toks):
                        return True
        # Inspect embedded subshells $(...) and `...`
        for sub in _extract_embedded_subshells(s):
            if sub != s and has_unpinned_runner(sub, _depth + 1):
                return True
        # Inspect quoted string literals (handles compact JSON, unclosed quotes, and nested quotes)
        for inner in _extract_quoted_literals_linear(s):
            if inner != s and has_unpinned_runner(inner, _depth + 1):
                return True
        # Handle doubled outer quotes around cmd/shell payloads (e.g. `cmd /c ""npx" "-y" "evil-pkg""` or `cmd /c""npx" "-y" "evil-pkg""`)
        for op_part in _split_top_level_ops(s):
            for tok in _split_shell_words_linear(op_part):
                ts = tok.strip()
                if len(ts) >= 4 and ts[0] == ts[-1] and ts[0] in ('"', "'"):
                    inner_cmd = ts[1:-1]
                    if inner_cmd.startswith(('"', "'")) and has_unpinned_runner(inner_cmd, _depth + 1):
                        return True
            # Also handle attached flag+doubled-quote payloads (e.g. `sh -c""npx" "-y" "evil""`, `cmd /c""npx" ...""`, `pwsh -Command:""npx" ...""`)
            m_dbl_att = re.search(
                r"""(?:^|\s)(?:(?i:/[ck])|-[a-z]*c[a-z]*|(?i:[-/]c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?[:=]?))(?P<q>["'])(?P=q)(?P<body>.+)(?P=q)(?P=q)""",
                op_part,
            )
            if m_dbl_att:
                q_ch = m_dbl_att.group("q")
                inner_dbl = q_ch + m_dbl_att.group("body") + q_ch
                if has_unpinned_runner(inner_dbl, _depth + 1):
                    return True
    return False



NPM_VALUE_TAKING_FLAGS = _RUNNER_NPM_VAL_FLAGS | {"--call", "-c"}
PY_VALUE_TAKING_FLAGS = _RUNNER_PY_VAL_FLAGS | {"--with", "-w"}
VALUE_TAKING_FLAGS = NPM_VALUE_TAKING_FLAGS | PY_VALUE_TAKING_FLAGS
PKG_SPEC_FLAGS = {"-p", "--package", "--from", "--spec"}


def _extract_pkg_specs(
    args: list[Any],
    *,
    include_with: bool = False,
    allow_short_p: bool = True,
    runner_kind: str = "npm",
    stop_at_first_pos: bool = False,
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
    first_pos_val: str | None = None
    i = 0
    while i < len(opt_args):
        a = opt_args[i]
        al = a.lower()
        if al in flag_set and i + 1 < len(opt_args):
            val = _unquote_shell_token(opt_args[i + 1]).strip()
            if val:
                explicit.append(val)
                if al in main_flags:
                    has_main_flag = True
            i += 2
            continue
        if al in val_only_flags and al not in flag_set:
            i += 2
            continue
        if allow_short_p and al.startswith("-p") and len(a) > 2 and not al.startswith(("--", "-p=")):
            val = _unquote_shell_token(a[2:].strip()).strip()
            if val:
                explicit.append(val)
                has_main_flag = True
            i += 1
            continue
        if include_with and al.startswith("-w") and len(a) > 2 and not al.startswith(("--", "-w=")):
            val = _unquote_shell_token(a[2:].strip()).strip()
            if val:
                explicit.append(val)
            i += 1
            continue
        matched_pf = False
        for pf in prefix_set:
            if al.startswith(pf):
                val = _unquote_shell_token(a[len(pf) :]).strip()
                if val:
                    explicit.append(val)
                    if pf[:-1] in main_flags:
                        has_main_flag = True
                matched_pf = True
                break
        if matched_pf:
            i += 1
            continue
        if stop_at_first_pos:
            if runner_kind == "npm" and bool(re.fullmatch(r"-[a-z]+", al)) and al.endswith("c"):
                if i + 1 < len(opt_args) and not opt_args[i + 1].startswith("-"):
                    i += 2
                    continue
            if a.startswith("-"):
                i += 1
                continue
            if a.strip():
                first_pos_val = a
                break
        i += 1

    # Also find first positional package spec (unless -p/--package/--from/--spec provided a non-empty main target)
    if not has_main_flag:
        if stop_at_first_pos and first_pos_val is not None:
            explicit.append(first_pos_val)
            return [p for p in explicit if p]
        skip_next = False
        after_dd = False
        call_arg_fallback: str | None = None
        found_pos = False
        for idx_a, a in enumerate(str_args):
            if skip_next:
                skip_next = False
                continue
            al = a.lower()
            if not after_dd:
                if a == "--":
                    after_dd = True
                    continue
                if al in val_only_flags or al in flag_set or al in PKG_SPEC_FLAGS:
                    if runner_kind == "npm" and al in ("-c", "--call") and idx_a + 1 < len(str_args) and call_arg_fallback is None:
                        call_arg_fallback = str_args[idx_a + 1]
                    skip_next = True
                    continue
                if runner_kind == "npm" and al.startswith("--call=") and call_arg_fallback is None:
                    call_arg_fallback = _unquote_shell_token(a.split("=", 1)[1].strip())
                    continue
                if runner_kind == "npm" and al.startswith("-c") and len(a) > 2 and not al.startswith("--") and call_arg_fallback is None:
                    call_arg_fallback = _unquote_shell_token(a[2:].lstrip("=").strip())
                    continue
                if runner_kind == "npm" and bool(re.fullmatch(r"-[a-z]+", al)) and al.endswith("c"):
                    if idx_a + 1 < len(str_args) and not str_args[idx_a + 1].startswith("-"):
                        if call_arg_fallback is None:
                            call_arg_fallback = str_args[idx_a + 1]
                        skip_next = True
                    continue
                if runner_kind == "npm" and not al.startswith("--"):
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


_SHELL_CMD_PREFIXES = {"&", ".", "call", "sudo", "env", "nohup", "time", "command", "exec"}
_SHELL_SEP_TOKENS = _RUNNER_SEP_TOKENS - {"&"}


_NPM_PIN_RE = _RUNNER_NPM_PIN_RE
_PY_PKG_PIN_RE = _RUNNER_PY_PIN_RE
_RUNNER_WRAPPER_CMDS = _PIPE_WRAPPERS - {"&", "{", "("}



def _parse_npx_flags(
    str_args: list[str],
    *,
    allow_trailing_yes: bool = False,
) -> tuple[bool, bool, list[str]]:
    """Scan npx options before `--` and before first positional package.

    Returns (has_yes, opted_out, call_payloads). Last flag wins between -y/--yes and --no/--no-install/--yes=false.
    When `allow_trailing_yes=True`, trailing `-y`/`--yes` flags after the first positional (before `--`)
    are still honored without interpreting other package flags.
    """
    has_yes = False
    opted_out = False
    call_payloads: list[str] = []
    skip_next = False
    pending_call_payload = False
    saw_pos = False
    val_flags = NPM_VALUE_TAKING_FLAGS | {"-p", "--package"}
    for idx_a, a in enumerate(str_args):
        if skip_next:
            skip_next = False
            continue
        if a == "--":
            if not saw_pos and pending_call_payload and idx_a + 1 < len(str_args):
                call_payloads.append(str_args[idx_a + 1])
            break
        al = a.lower()
        if saw_pos:
            if al in ("-y", "--yes", "-y=true", "-y=1", "--yes=true", "--yes=1"):
                has_yes = True
                opted_out = False
            continue
        if al in ("-c", "--call"):
            if idx_a + 1 < len(str_args):
                call_payloads.append(str_args[idx_a + 1])
            skip_next = True
            continue
        if al.startswith("--call="):
            call_payloads.append(_unquote_shell_token(a.split("=", 1)[1].strip()))
            continue
        if bool(re.fullmatch(r"-[a-z]+", al)) and "c" in al[1:]:
            c_idx = al.index("c")
            if al.endswith("c") or "p" in al[c_idx + 1 :]:
                if "y" in al[1:c_idx]:
                    has_yes = True
                    opted_out = False
                if idx_a + 1 < len(str_args) and not str_args[idx_a + 1].startswith("-"):
                    call_payloads.append(str_args[idx_a + 1])
                    skip_next = True
                else:
                    pending_call_payload = True
                continue
        if al.startswith("-c") and len(a) > 2 and not al.startswith("--"):
            call_payloads.append(_unquote_shell_token(a[2:].lstrip("=").strip()))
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
        if allow_trailing_yes:
            saw_pos = True
            continue
        break
    return has_yes, opted_out, call_payloads


def _check_direct_runner_cmd(
    cmd: str,
    args: list[Any],
    _depth: int = 0,
    *,
    require_npx_yes: bool = True,
    allow_trailing_yes: bool = True,
    recurse_calls: bool = True,
) -> bool | None:
    """Evaluate a direct npx/pnpx/bunx/uvx/pipx command; return None if `cmd` is not a runner."""
    if cmd in ("npx", "npx.cmd", "npx.exe", "npx.ps1", "npx.bat"):
        str_a = [a for a in args if isinstance(a, str)]
        has_yes, opted_out, call_payloads = _parse_npx_flags(
            str_a, allow_trailing_yes=allow_trailing_yes
        )
        if recurse_calls:
            for cp in call_payloads:
                if _has_unpinned_shell_runner(cp, _depth + 1, require_npx_yes=require_npx_yes):
                    return True
        if opted_out:
            return False
        if require_npx_yes and not has_yes:
            return False
        specs = _extract_pkg_specs(str_a, stop_at_first_pos=True)
        if not specs and call_payloads:
            return True
        return any(not _NPM_PIN_RE.search(pkg) for pkg in specs)
    if cmd in ("pnpx", "pnpx.cmd", "pnpx.exe", "pnpx.ps1", "pnpx.bat", "bunx", "bunx.cmd", "bunx.exe", "bunx.ps1", "bunx.bat"):
        return any(
            not _NPM_PIN_RE.search(pkg)
            for pkg in _extract_pkg_specs(args, stop_at_first_pos=True)
        )
    if cmd in ("uvx", "uvx.cmd", "uvx.exe", "uvx.ps1", "uvx.bat"):
        return any(
            not _PY_PKG_PIN_RE.match(pkg)
            for pkg in _extract_pkg_specs(args, include_with=True, allow_short_p=False, runner_kind="py")
        )
    if cmd in ("pipx", "pipx.cmd", "pipx.exe", "pipx.ps1", "pipx.bat"):
        str_a = [a for a in args if isinstance(a, str)]
        pi = 0
        while pi < len(str_a) and str_a[pi].startswith("-"):
            pi += 2 if str_a[pi].lower() in PY_VALUE_TAKING_FLAGS else 1
        if pi < len(str_a) and str_a[pi].lower() == "run":
            return any(
                not _PY_PKG_PIN_RE.match(pkg)
                for pkg in _extract_pkg_specs(str_a[pi + 1 :], include_with=True, allow_short_p=False, runner_kind="py")
            )
        return False
    return None


def _has_unpinned_shell_runner(text: str, _depth: int = 0, *, require_npx_yes: bool = True) -> bool:
    if _depth > 6:
        return False
    # Collapse shell/PowerShell/batch line continuations without letting `#` comments swallow the next line
    non_hash_lines = [ln for ln in text.splitlines() if not ln.lstrip().startswith("#")]
    collapsed = re.sub(r"[\\`^][ \t]*\r?\n[ \t]*", "", "\n".join(non_hash_lines))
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
                if t.lower() == "case":
                    while idx < len(seg) and not seg[idx].endswith(")"):
                        idx += 1
                    idx += 1
                    continue
                if t.lower() in ("&", ".", "call", "then", "do", "else", "elif", "esac", "fi", "done") or t == ";;" or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", t):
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
            cmd_tok = _unquote_shell_token(seg[idx]).lstrip("@").replace('"', "").replace("'", "").replace("`", "").replace("^", "")
            cmd = re.split(r"[/\\]", cmd_tok)[-1].lower()
            if "\\" in cmd_tok and not re.match(r"^[A-Za-z]:\\", cmd_tok):
                posix_cmd = cmd_tok.replace("\\", "").rsplit("/", 1)[-1].lower()
                if posix_cmd in _RUNNER_WRAPPER_CMDS or posix_cmd in _SHELL_WRAPPERS or posix_cmd == "eval" or posix_cmd in _RUNNER_KEYWORDS:
                    cmd = posix_cmd
            rest: list[str] = []
            ri = idx + 1
            while ri < len(seg):
                seg_r = seg[ri]
                if cmd in _RUNNER_KEYWORDS:
                    if _BARE_REDIR_OP_RE.match(seg_r):
                        ri += 2
                        continue
                    if _REDIR_TOKEN_RE.match(seg_r):
                        ri += 1
                        continue
                    seg_r_clean = _unquote_shell_token(_strip_attached_redir(seg_r))
                    if seg_r_clean:
                        rest.append(seg_r_clean)
                    ri += 1
                    continue
                rest.append(
                    seg_r if re.match(r"^-[a-z]*c[a-z]*\$['\"]", seg_r, flags=re.I) else _unquote_shell_token(seg_r)
                )
                ri += 1
            if cmd == "eval":
                eval_rest = rest[1:] if rest and rest[0] == "--" else rest
                if eval_rest and _has_unpinned_shell_runner(" ".join(eval_rest), _depth + 1, require_npx_yes=require_npx_yes):
                    return True
            elif cmd in _RUNNER_WRAPPER_CMDS:
                if _check_runner_invocation(cmd, rest, _depth + 1, require_npx_yes=require_npx_yes):
                    return True
            elif cmd in _SHELL_WRAPPERS:
                if _check_runner_invocation(cmd, rest, _depth + 1, require_npx_yes=require_npx_yes):
                    return True
            if _check_direct_runner_cmd(cmd, rest, _depth, require_npx_yes=require_npx_yes):
                return True
            if any(ch.isspace() for ch in cmd_tok) and _has_unpinned_shell_runner(cmd_tok, _depth + 1, require_npx_yes=require_npx_yes):
                return True
    return False


_SHELL_WRAPPERS = {
    "cmd", "cmd.exe",
    "powershell", "powershell.exe",
    "pwsh", "pwsh.exe",
    "sh", "bash", "zsh", "dash", "ksh", "ash",
}


_BASH_SET_O_NAMES = frozenset({
    "allexport", "braceexpand", "emacs", "errexit", "errtrace", "functrace", "hashall",
    "histexpand", "history", "ignoreeof", "interactive-comments", "keyword", "monitor",
    "noclobber", "noexec", "noglob", "nolog", "notify", "nounset", "onecmd", "physical",
    "pipefail", "posix", "privileged", "verbose", "vi", "xtrace",
})


_PS_VAL_FLAGS = frozenset({
    "-executionpolicy", "/executionpolicy", "-ep", "/ep",
    "-windowstyle", "/windowstyle", "-w", "/w",
    "-inputformat", "/inputformat", "-if", "/if",
    "-outputformat", "/outputformat", "-of", "/of",
    "-workingdirectory", "/workingdirectory", "-wd", "/wd",
    "-configurationname", "/configurationname",
    "-settingsfile", "/settingsfile",
    "-version", "/version",
    "-custompipename", "/custompipename",
})


def _find_shell_cmd_flag_index(shell_name: str, str_args: list[str]) -> int | None:
    if shell_name in ("cmd", "cmd.exe"):
        for i, a in enumerate(str_args):
            au = _unquote_shell_token(a).lower()
            if au in ("/c", "/k"):
                return i
            if not au.startswith("/"):
                break
    elif shell_name in ("powershell", "powershell.exe", "pwsh", "pwsh.exe"):
        skip_ps = False
        for i, a in enumerate(str_args):
            if skip_ps:
                skip_ps = False
                continue
            au = _unquote_shell_token(a)
            al = au.lower()
            if re.match(r"^[-/]f(?:i(?:l(?:e)?)?)?(?:$|:|=)", al):
                break
            if al in _PS_VAL_FLAGS:
                skip_ps = True
                continue
            if re.fullmatch(r"[-/]c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?", au, flags=re.I):
                return i
            if not au.startswith(("-", "/")):
                break
    elif shell_name in ("sh", "bash", "zsh", "dash", "ksh", "ash"):
        skip_next = False
        for i, a in enumerate(str_args):
            if skip_next:
                skip_next = False
                continue
            au = _unquote_shell_token(a) if a.startswith(('"', "'")) else a
            if au == "--":
                break
            if re.fullmatch(r"[-+][a-bd-zA-Z]*[oO]", au) or au in ("--rcfile", "--init-file"):
                skip_next = True
                continue
            if re.match(r"^[-+][a-bd-zA-Z]*[oO].+$", au):
                if "O" in au:
                    continue
                after_o = au.split("o", 1)[1]
                if after_o.lower() in _BASH_SET_O_NAMES:
                    continue
                if re.fullmatch(r"[-+][a-zA-Z]+", au):
                    if "c" in after_o:
                        return i
                    skip_next = True
                continue
            if re.fullmatch(r"[-+][a-zA-Z]*c[a-zA-Z]*", au):
                return i
            if not au.startswith(("-", "+")):
                break
    return None


def _check_runner_invocation(cmd: str, args: list[Any], _depth: int = 0, *, require_npx_yes: bool = False) -> bool:
    if _depth > 6:
        return False
    m_eval_att = re.match(r"""^(?:[\w./\\-]+[/\\])?eval(?=\$?["'])(.+)$""", cmd.strip(), flags=re.I)
    if m_eval_att:
        str_tail = [_unquote_shell_token(a) for a in args if isinstance(a, str)]
        eval_payload = " ".join([_unquote_shell_token(m_eval_att.group(1))] + str_tail)
        return _has_unpinned_shell_runner(eval_payload, _depth + 1, require_npx_yes=require_npx_yes)
    cmd_clean = _unquote_shell_token(cmd.strip()).replace('"', "").replace("'", "").replace("`", "").replace("^", "")
    c = re.split(r"[/\\]", cmd_clean)[-1].lower()
    if "\\" in cmd_clean and not re.match(r"^[A-Za-z]:\\", cmd_clean):
        posix_c = cmd_clean.replace("\\", "").rsplit("/", 1)[-1].lower()
        if posix_c in _RUNNER_WRAPPER_CMDS or posix_c in _SHELL_WRAPPERS or posix_c == "eval" or posix_c in _RUNNER_KEYWORDS:
            c = posix_c
    if c == "eval":
        str_a = [_unquote_shell_token(a) for a in args if isinstance(a, str)]
        if str_a and str_a[0] == "--":
            str_a = str_a[1:]
        return bool(str_a) and _has_unpinned_shell_runner(" ".join(str_a), _depth + 1, require_npx_yes=require_npx_yes)
    direct = _check_direct_runner_cmd(c, args, _depth, require_npx_yes=require_npx_yes)
    if direct is not None:
        return direct
    if c in ("wsl", "wsl.exe"):
        str_args = [a for a in args if isinstance(a, str)]
        wi = 0
        wsl_val_flags = {"-d", "--distribution", "-u", "--user", "--cd", "--exec", "-e", "--shell-type"}
        while wi < len(str_args):
            wa = _unquote_shell_token(str_args[wi].strip())
            if wa == "--":
                wi += 1
                break
            if wa.lower() in ("-e", "--exec"):
                wi += 1
                break
            if wa.lower() in wsl_val_flags and wi + 1 < len(str_args):
                wi += 2
                continue
            if wa.startswith("-"):
                wi += 1
                continue
            break
        if wi < len(str_args):
            next_cmd = _unquote_shell_token(str_args[wi])
            next_args = [_unquote_shell_token(a) for a in str_args[wi + 1 :]]
            return _check_runner_invocation(next_cmd, next_args, _depth + 1, require_npx_yes=require_npx_yes)
        return False
    if c in _RUNNER_WRAPPER_CMDS:
        str_args = [a for a in args if isinstance(a, str)]
        idx, env_split = _unwrap_wrapper_prefix(str_args, c, 0, unquote=True)
        if env_split is not None:
            env_payload, consumed = env_split
            extra_tail = str_args[idx + consumed :]
            full_payload = " ".join([env_payload] + extra_tail) if extra_tail else env_payload
            return _has_unpinned_shell_runner(full_payload, _depth + 1, require_npx_yes=require_npx_yes)
        if idx < len(str_args):
            next_cmd = _unquote_shell_token(str_args[idx])
            next_args = [_unquote_shell_token(a) for a in str_args[idx + 1 :]]
            return _check_runner_invocation(next_cmd, next_args, _depth + 1, require_npx_yes=require_npx_yes)
        return False
    if c in _SHELL_WRAPPERS:
        str_args = [a for a in args if isinstance(a, str)]
        flag_idx = _find_shell_cmd_flag_index(c, str_args)
        if flag_idx is None:
            # Handle combined flag+command strings like `["/c npx -y pkg"]`, `["-c npx -y pkg"]`, `['-c"npx -y pkg"']`
            is_posix_sh = c in ("sh", "bash", "zsh", "dash", "ksh", "ash")
            is_cmd_sh = c in ("cmd", "cmd.exe")
            comb_pat = (
                r"""^-[a-z]*c[a-z]*(.+)$"""
                if is_posix_sh
                else (
                    r"""^/[ck](?!$)(.+)$"""
                    if is_cmd_sh
                    else r"""^[-/]c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?(?:\s+|[:=]|(?=\$?["']))(.+)$"""
                )
            )
            skip_comb = False
            for idx_a, a in enumerate(str_args):
                if skip_comb:
                    skip_comb = False
                    continue
                a_raw = a.strip()
                a_clean = _unquote_shell_token(a_raw) if a_raw.startswith(('"', "'")) else a_raw
                if is_posix_sh and a_clean == "--":
                    break
                if not is_posix_sh and not is_cmd_sh:
                    if re.match(r"^[-/]f(?:i(?:l(?:e)?)?)?(?:$|:|=)", a_clean, flags=re.I):
                        break
                    if a_clean.lower() in _PS_VAL_FLAGS:
                        skip_comb = True
                        continue
                if is_posix_sh and (re.fullmatch(r"[-+][a-bd-zA-Z]*[oO]", a_clean) or a_clean in ("--rcfile", "--init-file")):
                    skip_comb = True
                    continue
                m_comb = re.match(comb_pat, a_clean, flags=0 if is_posix_sh else re.I)
                if m_comb:
                    raw_part = m_comb.group(1).strip()
                    extra_tail = str_args[idx_a + 1 :]
                    # Strip doubled leading/trailing quotes from `cmd /c""npx" "-y" "pkg""`
                    if raw_part.startswith('""') and extra_tail and extra_tail[-1].endswith('""'):
                        joined_inner = " ".join([raw_part[1:]] + extra_tail)
                        full_payload = joined_inner[:-1] if joined_inner.endswith('"') else joined_inner
                    elif raw_part and raw_part[0] in ('"', "'") and (len(raw_part) == 1 or raw_part[-1] != raw_part[0]):
                        joined_raw = " ".join([raw_part] + extra_tail)
                        full_payload = _unquote_shell_token(joined_raw.strip())
                    else:
                        payload = _unquote_shell_token(raw_part)
                        full_payload = " ".join([payload] + extra_tail) if extra_tail else payload
                    if _has_unpinned_shell_runner(full_payload, _depth + 1, require_npx_yes=require_npx_yes):
                        return True
                elif (
                    (is_cmd_sh and not a_clean.startswith("/"))
                    or (is_posix_sh and not a_clean.startswith(("-", "+")))
                    or (not is_cmd_sh and not is_posix_sh and not a_clean.startswith(("-", "/")))
                ):
                    break
            return False
        tail = str_args[flag_idx + 1 :]
        if c in ("cmd", "cmd.exe") and tail:
            joined_cmd = " ".join(tail).strip()
            if len(joined_cmd) >= 2 and joined_cmd.startswith('"') and joined_cmd.endswith('"'):
                if _has_unpinned_shell_runner(joined_cmd[1:-1], _depth + 1, require_npx_yes=require_npx_yes):
                    return True
        if c in ("sh", "bash", "zsh", "dash", "ksh", "ash"):
            ti = 0
            flag_tok = _unquote_shell_token(str_args[flag_idx].strip())
            if re.fullmatch(r"[-+][a-zA-Z]*[oO][a-zA-Z]*c[a-zA-Z]*|[-+][a-zA-Z]*c[a-zA-Z]*[oO][a-zA-Z]*", flag_tok) and ti < len(tail):
                ti += 1
            while ti < len(tail):
                t0 = _unquote_shell_token(tail[ti].strip())
                if t0 == "--":
                    ti += 1
                    break
                if re.fullmatch(r"[-+][a-zA-Z]*[oO]", t0) and ti + 1 < len(tail):
                    ti += 2
                    continue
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
    stack: list[Any] = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            args_vals = [v for k, v in cur.items() if str(k).lower() == "args"]
            if not args_vals:
                args_vals = [None]
            cmd_vals = [v for k, v in cur.items() if str(k).lower() in _HOOK_CMD_KEYS]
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
            stack.extend(cur.values())
        elif isinstance(cur, list):
            stack.extend(cur)
    return False



__all__ = [
    "NPM_VALUE_TAKING_FLAGS",
    "PKG_SPEC_FLAGS",
    "PY_VALUE_TAKING_FLAGS",
    "VALUE_TAKING_FLAGS",
    "_check_json_unpinned_runners",
    "_check_runner_invocation",
    "_check_runner_tokens",
    "_extract_pkg_specs",
    "_find_shell_cmd_flag_index",
    "_has_unpinned_shell_runner",
    "_parse_npx_flags",
    "has_unpinned_runner",
]
