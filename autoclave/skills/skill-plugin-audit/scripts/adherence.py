#!/usr/bin/env python3
"""Post-routing transcript adherence analysis and validation for skill-plugin-audit."""

from __future__ import annotations

import argparse
import json
import math
import posixpath
import re
import sys
import urllib.parse
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

_PLUGIN_ROOT = str(Path(__file__).resolve().parents[3])
if _PLUGIN_ROOT not in sys.path:
    sys.path.insert(0, _PLUGIN_ROOT)

from lib.constants import _path_within, is_int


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
        if ev_type not in ("toolresult", "toolresponse", "functionresult", "functionresponse") and (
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


def _unwrap_uri_or_ext_path(raw: str) -> str:
    raw_s = raw.strip().strip('"').strip("'")
    s_dec = raw_s
    for _ in range(3):
        dec = urllib.parse.unquote(s_dec)
        if dec == s_dec:
            break
        s_dec = dec
    if raw_s.lower().startswith("file://"):
        # Handle Windows extended-length `?` before urlparse() truncates it as a query string
        m_ext_uri = re.match(r"(?i)^file://(?:localhost)?[/\\]*([/\\]{2}[?.][/\\].*)$", s_dec)
        if m_ext_uri:
            s = m_ext_uri.group(1)
        else:
            parsed_u = urllib.parse.urlparse(raw_s)
            uri_path = parsed_u.path or ""
            for _ in range(3):
                dec_up = urllib.parse.unquote(uri_path)
                if dec_up == uri_path:
                    break
                uri_path = dec_up
            if parsed_u.netloc and parsed_u.netloc.lower() != "localhost":
                if re.fullmatch(r"[A-Za-z]:", parsed_u.netloc):
                    uri_path = f"{parsed_u.netloc}{uri_path}"
                else:
                    uri_path = f"//{parsed_u.netloc}{uri_path}"
            elif re.match(r"^/+[A-Za-z]:", uri_path):
                uri_path = uri_path.lstrip("/")
            s = uri_path
    else:
        s = s_dec
    m_unc_a = re.match(r"(?i)^([/\\]{2})[?.][/\\]unc[/\\](.*)$", s)
    if m_unc_a:
        s = ("\\\\" if m_unc_a.group(1).startswith("\\") else "//") + m_unc_a.group(2)
    elif re.match(r"^[/\\]{2}[?.][/\\]", s):
        s = s[4:]
    return s


def _is_red_forbidden_path(raw_path: str, audit_dir: Path | None) -> bool:
    decoded = _unwrap_uri_or_ext_path(raw_path)
    norm = _norm_slash_path(decoded)
    if not norm:
        return False
    norm_low = norm.lower()
    if audit_dir is not None:
        audit_resolved = audit_dir.resolve()
        try:
            cand = Path(decoded.strip().strip('"').strip("'"))
            if cand.is_absolute():
                if _path_within(cand.resolve(), audit_resolved):
                    return False
        except OSError:
            pass
        norm_clean = posixpath.normpath(norm_low)
        audit_norm = posixpath.normpath(_norm_slash_path(str(audit_resolved)).lower())
        if norm_clean == audit_norm or norm_clean.startswith(audit_norm + "/"):
            return False
    base = norm_low.split("?", 1)[0].split("#", 1)[0].rsplit("/", 1)[-1]
    if base == "skill.md":
        return True
    if norm_low in (".agents", ".gemini"):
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
    cleaned = _unwrap_uri_or_ext_path(raw_path)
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
    is_abs = norm.startswith("/")
    try:
        p = Path(cleaned)
        if p.is_absolute():
            is_abs = True
            rp = p.resolve()
            if rp == skill_file:
                return True, None, None
            if _path_within(rp, skill_dir):
                rel_from_skill = rp.relative_to(skill_dir).as_posix()
            else:
                return False, None, None
    except OSError:
        pass

    if rel_from_skill is None and not is_abs:
        norm_rel = posixpath.normpath(norm)
        norm_rel_low = norm_rel.lower()
        if norm_low == skill_file_norm or norm_rel_low == "skill.md" or norm_rel_low.endswith(f"/{skill_dir.name.lower()}/skill.md"):
            is_skill_md = True
        elif norm_low.startswith(skill_dir_norm + "/"):
            rel_from_skill = norm[len(skill_dir_norm) + 1 :]
        elif norm_rel_low.startswith("references/") or norm_rel_low.startswith("scripts/"):
            rel_from_skill = norm_rel
        else:
            for marker in ("/references/", "/scripts/"):
                idx = norm_low.find(marker)
                if idx != -1:
                    rel_from_skill = urllib.parse.unquote(norm[idx + 1 :])
                    break

    if rel_from_skill:
        rel_from_skill = posixpath.normpath(rel_from_skill)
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
    cmd_dec = urllib.parse.unquote(cmd_norm)
    hits: list[str] = []
    for sf in sorted(scripts_dir.rglob("*")):
        if not sf.is_file():
            continue
        rel_posix = sf.relative_to(skill_dir).as_posix()
        rel_low = rel_posix.lower()
        abs_low = _norm_slash_path(str(sf.resolve())).lower()
        abs_pat = rf"(?:(?<=file:///)|(?<![a-z0-9_./:-])){re.escape(abs_low)}(?![a-z0-9_.-])"
        rel_pat = rf"(?:^|(?<=[\s\"'`=;|&(])|(?<=\./)){re.escape(rel_low)}(?![a-z0-9_.-])"
        if re.search(abs_pat, cmd_norm) or re.search(rel_pat, cmd_norm) or (
            cmd_dec != cmd_norm and (re.search(abs_pat, cmd_dec) or re.search(rel_pat, cmd_dec))
        ):
            hits.append(rel_posix)
    return hits


def _extract_command_red_contamination(cmd_text: str, audit_dir: Path | None) -> list[str]:
    """Detect forbidden SKILL.md / .agents / .gemini path accesses in a shell command on RED runs."""
    hits: list[str] = []
    for tok in re.findall(r"""(?:"[^"]+"|'[^']+'|\S+)""", cmd_text):
        cleaned = tok.strip().strip('"').strip("'").rstrip(";,)")
        if not cleaned:
            continue
        check_tok = cleaned.split("=", 1)[1] if (cleaned.startswith("-") and "=" in cleaned) else cleaned
        inner_lits = [m.group(1) if m.group(1) is not None else m.group(2) for m in re.finditer(r"'([^']+)'|\"([^\"]+)\"", check_tok)]
        if inner_lits:
            found_inner = False
            for lit in inner_lits:
                if _is_red_forbidden_path(lit, audit_dir):
                    hits.append(lit)
                    found_inner = True
                    break
            if found_inner:
                continue
            check_tok = re.sub(r"'[^']*'|\"[^\"]*\"", " ", check_tok).strip()
            if not check_tok:
                continue
        if _is_red_forbidden_path(check_tok, audit_dir):
            hits.append(check_tok)
            continue
        # Also scan embedded path-like tokens inside quoted inline code (e.g. python -c "open('SKILL.md')")
        for sub in re.findall(r"""[^\s"'`(),;]+""", check_tok):
            if _is_red_forbidden_path(sub, audit_dir):
                hits.append(sub)
                break
    return hits


def analyze_transcript_adherence(
    transcript_path: Path,
    skill_path: Path,
    *,
    arm: str = "green",
    inline_skill: bool = False,
    required_tools: list[str] | None = None,
    forbidden_tools: list[str] | None = None,
    required_refs: list[str] | None = None,
    audit_dir: Path | None = None,
) -> dict[str, Any]:
    """Deterministically analyze a worker transcript.jsonl for post-routing adherence."""
    arm_norm = str(arm).strip().lower()
    if arm_norm not in VALID_ADHERENCE_ARMS:
        raise ValueError(f"Invalid arm {arm!r}; expected one of {sorted(VALID_ADHERENCE_ARMS)}.")
    if arm_norm == "red" and inline_skill:
        raise ValueError("--inline-skill cannot be used with --arm red (RED runs must not receive SKILL.md).")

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
                is_sk, ref_rel, _ = _match_skill_artifact(cp, skill_file, skill_dir)
                if is_sk:
                    skill_md_read = True
                    if turn_to_skill_read is None:
                        turn_to_skill_read = cur_turn
                    relevant_here = True
                if ref_rel is not None:
                    references_read.add(ref_rel)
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
        if not inline_skill:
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
        "skill_inline": bool(inline_skill),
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
            inline_skill=bool(getattr(args, "inline_skill", False)),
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

    if "adherence_score" in adh:
        score = adh["adherence_score"]
        fscore: float | None = None
        if not isinstance(score, bool) and isinstance(score, (int, float)):
            try:
                fscore = float(score)
            except OverflowError:
                fscore = None
        if fscore is None or not math.isfinite(fscore) or not (0.0 <= fscore <= 1.0):
            errs.append(f"{slug}: adherence.adherence_score must be a finite number in 0.0..1.0 (got {score!r})")
        elif is_int(req_c) and is_int(pass_c) and req_c >= 0 and 0 <= pass_c <= req_c:
            exp_score = (pass_c / req_c) if req_c > 0 else 1.0
            if abs(fscore - exp_score) > 1e-4:
                errs.append(
                    f"{slug}: adherence.adherence_score ({score!r}) contradicts passed_checks/required_checks ({pass_c}/{req_c} = {round(exp_score, 6)})"
                )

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

    skill_inline = False
    if "skill_inline" in adh:
        if not isinstance(adh["skill_inline"], bool):
            errs.append(f"{slug}: adherence.skill_inline must be boolean (got {adh['skill_inline']!r})")
        else:
            skill_inline = adh["skill_inline"]

    if "skill_md_read" in adh:
        if not isinstance(adh["skill_md_read"], bool):
            errs.append(f"{slug}: adherence.skill_md_read must be boolean (got {adh['skill_md_read']!r})")
        elif d.get("pristine") is True and adh["skill_md_read"] is False and not skill_inline:
            errs.append(f"{slug}: pristine=true requires adherence.skill_md_read=true")
    elif d.get("pristine") is True and req_c == 0 and pass_c == 0 and not skill_inline:
        errs.append(f"{slug}: pristine=true with 0 checks requires adherence.skill_md_read=true")

    if "contaminated" in adh:
        if not isinstance(adh["contaminated"], bool):
            errs.append(f"{slug}: adherence.contaminated must be boolean (got {adh['contaminated']!r})")
        else:
            c_paths = adh.get("contaminated_paths")
            if "contaminated_paths" in adh:
                if not isinstance(c_paths, list):
                    errs.append(f"{slug}: adherence.contaminated_paths must be a list (got {c_paths!r})")
                elif any(not isinstance(item, str) or not item.strip() for item in c_paths):
                    errs.append(f"{slug}: adherence.contaminated_paths entries must be non-empty strings")
            if adh["contaminated"] is False and isinstance(c_paths, list) and len(c_paths) > 0:
                errs.append(f"{slug}: adherence.contaminated=false contradicts non-empty contaminated_paths ({len(c_paths)} item(s))")
            elif adh["contaminated"] is True:
                if not isinstance(c_paths, list) or len(c_paths) == 0:
                    errs.append(f"{slug}: adherence.contaminated=true requires non-empty contaminated_paths")
                if d.get("pristine") is True:
                    errs.append(f"{slug}: pristine=true requires adherence.contaminated=false")
                if isinstance(viols, list) and len(viols) == 0:
                    errs.append(f"{slug}: adherence.contaminated=true requires non-empty violations")
    elif "contaminated_paths" in adh:
        c_paths_only = adh.get("contaminated_paths")
        if not isinstance(c_paths_only, list):
            errs.append(f"{slug}: adherence.contaminated_paths must be a list (got {c_paths_only!r})")
        else:
            if any(not isinstance(item, str) or not item.strip() for item in c_paths_only):
                errs.append(f"{slug}: adherence.contaminated_paths entries must be non-empty strings")
            if d.get("pristine") is True and len(c_paths_only) > 0:
                errs.append(f"{slug}: pristine=true contradicts non-empty contaminated_paths ({len(c_paths_only)} item(s))")

    if d.get("pristine") is True and isinstance(viols, list) and len(viols) > 0:
        errs.append(f"{slug}: pristine=true requires adherence.violations=[] (got {len(viols)} violation(s))")
    return errs
