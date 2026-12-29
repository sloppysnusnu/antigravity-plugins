#!/usr/bin/env python3
"""Deterministic helper CLI for the skill-trigger-optimizer companion skill."""

from __future__ import annotations

import argparse
import difflib
import hashlib
import importlib.util
import json
import math
import os
import random
import re
import subprocess
import sys
import textwrap
from collections import Counter
from pathlib import Path
from types import ModuleType
from typing import Any

sys.dont_write_bytecode = True

_THIS_DIR = str(Path(__file__).resolve().parent)
if _THIS_DIR not in sys.path:
    sys.path.insert(0, _THIS_DIR)

import desc_hygiene  # noqa: E402

DEFAULT_AUDIT_TOOLS = Path(__file__).resolve().parents[2] / "skill-plugin-audit" / "scripts" / "audit_tools.py"

_NEG_PHRASE_RE = re.compile(
    r"\b(?:not\s+for|do\s+not\s+use|don['\u2019]t\s+use|never\s+use)\b",
    re.IGNORECASE,
)
_NEG_TAIL_RE = re.compile(
    r"(?:^|,|;|—|--|\.(?=\s|$))\s*(?:not\s+for|do\s+not\s+use|don['\u2019]t\s+use|never\s+use)\b.*?(?=;|—|--|\.\s|\.$|$)",
    re.IGNORECASE,
)
_LINE_BREAK_CHARS = ("\n", "\r", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029")
_TOKEN_RE = re.compile(r"[a-z0-9]{2,}")
_USE_WHEN_RE = re.compile(r"\buse\s+when\b", re.IGNORECASE)
_WORKFLOW_LEAK_RE = re.compile(
    r"\bfirst\b[^.]{1,80}\bthen\b|\bstep\s+1\b|\bphase\s+0\b|\bphase\s+1\b|\bfinally\s+(?:runs|writes|deploys|outputs)\b",
    re.IGNORECASE,
)


def load_audit_tools(audit_tools_path: Path | None = None) -> ModuleType:
    """Dynamically import skill-plugin-audit's audit_tools.py without writing bytecode."""
    sys.dont_write_bytecode = True
    target = Path(audit_tools_path) if audit_tools_path is not None else DEFAULT_AUDIT_TOOLS
    if not target.is_file():
        raise FileNotFoundError(
            f"Required dependency audit_tools.py not found at {target}. "
            "Install skill-plugin-audit or pass --audit-tools <path>."
        )
    spec = importlib.util.spec_from_file_location("_audit_tools_runtime", str(target))
    if spec is None or spec.loader is None:
        raise ImportError(f"Failed to load module spec for {target}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def load_catalog(
    home: Path,
    owners: list[str],
    include_disabled: bool = False,
    inventory_path: Path | None = None,
    audit_tools_path: Path | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Load host inventory and extract frontmatter descriptions, sorted alphabetically."""
    audit_mod = load_audit_tools(audit_tools_path)
    if inventory_path is not None:
        inv = json.loads(Path(inventory_path).read_text(encoding="utf-8-sig"))
    else:
        inv, _ = audit_mod.scan_inventory(home, owners)

    catalog: list[dict[str, Any]] = []
    for sk in inv.get("skills", []):
        enabled = bool(sk.get("enabled", True))
        if not include_disabled and not enabled:
            continue
        sk_path = Path(sk["path"])
        raw = ""
        fm_name = sk.get("name", "")
        fm_desc = ""
        if sk_path.is_file():
            raw = sk_path.read_text(encoding="utf-8-sig", errors="replace")
            parsed_name, parsed_desc, _ = audit_mod.parse_frontmatter(raw)
            if parsed_name:
                fm_name = parsed_name
            fm_desc = parsed_desc
        catalog.append(
            {
                "slug": sk.get("slug", ""),
                "name": fm_name or sk.get("slug", ""),
                "description": fm_desc,
                "path": str(sk_path),
                "ownership": sk.get("ownership", "UNKNOWN"),
                "enabled": enabled,
                "plugin": sk.get("plugin"),
            }
        )
    catalog.sort(key=lambda item: (item["name"].lower(), item["slug"].lower()))
    return inv, catalog


def _find_skill_entry(spec: str, catalog: list[dict[str, Any]]) -> dict[str, Any] | None:
    key = spec.strip()
    for item in catalog:
        if item["slug"] == key or item["name"] == key:
            return item
    lowered = key.lower()
    for item in catalog:
        if item["slug"].lower() == lowered or item["name"].lower() == lowered:
            return item
    return None


def resolve_owned_targets(
    target_spec: str,
    inv: dict[str, Any],
    catalog: list[dict[str, Any]],
) -> tuple[str, list[dict[str, Any]]]:
    """Resolve skill:<slug> or pair:<slugA>,<slugB> and enforce ownership == OWNED."""
    raw = target_spec.strip()
    if raw.startswith("skill:"):
        mode = "single"
        specs = [raw[len("skill:") :].strip()]
    elif raw.startswith("pair:"):
        mode = "pair"
        specs = [s.strip() for s in raw[len("pair:") :].split(",") if s.strip()]
        if len(specs) != 2 or specs[0].lower() == specs[1].lower():
            raise ValueError(f"Invalid pair target '{target_spec}': expected pair:<slugA>,<slugB> with two distinct skills.")
    else:
        raise ValueError(f"Invalid target '{target_spec}': expected skill:<slug> or pair:<slugA>,<slugB>.")

    all_inv_by_key = {}
    for sk in inv.get("skills", []):
        slug_v = sk.get("slug", "")
        name_v = sk.get("name", "")
        if slug_v:
            all_inv_by_key[slug_v] = sk
            all_inv_by_key.setdefault(slug_v.lower(), sk)
        if name_v:
            all_inv_by_key[name_v] = sk
            all_inv_by_key.setdefault(name_v.lower(), sk)

    resolved: list[dict[str, Any]] = []
    for sp in specs:
        entry = _find_skill_entry(sp, catalog)
        if entry is None:
            inv_match = all_inv_by_key.get(sp) or all_inv_by_key.get(sp.lower())
            if inv_match and not inv_match.get("enabled", True):
                raise ValueError(
                    f"Target skill '{sp}' is disabled and excluded by default. Pass --include-disabled to optimize it."
                )
            raise ValueError(f"Target skill '{sp}' not found in host catalog.")
        ownership = entry.get("ownership", "UNKNOWN")
        if ownership != "OWNED":
            hint = ""
            if ownership == "THIRD_PARTY_LOCAL":
                hint = " If this is your own local plugin with an 'author' field in plugin.json, pass --owner <your-name>."
            raise ValueError(
                f"Refusing to optimize non-OWNED skill '{entry['slug']}' (ownership={ownership}).{hint}"
            )
        resolved.append(entry)
    if mode == "pair" and (
        resolved[0]["slug"].lower() == resolved[1]["slug"].lower()
        or Path(resolved[0]["path"]).resolve() == Path(resolved[1]["path"]).resolve()
    ):
        raise ValueError(
            f"Invalid pair target '{target_spec}': both entries resolve to the same skill '{resolved[0]['slug']}'."
        )
    return mode, resolved


_INSTEAD_TAIL_RE = re.compile(
    r"(?:^|,|;|—|--|\.(?=\s|$))\s*use\s+\S+(?:\s+\S+){0,4}\s+instead\b.*?(?=;|—|--|\.\s|\.$|$)",
    re.IGNORECASE,
)


def strip_negative_clauses(text: str) -> str:
    """Remove negative exclusion clauses ('not for...', 'do not use...') before BM25 indexing."""
    # Remove negative clauses inside balanced (...) groups while preserving any positive clauses
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        if text[i] == "(":
            depth = 1
            j = i + 1
            while j < n and depth > 0:
                if text[j] == "(":
                    depth += 1
                elif text[j] == ")":
                    depth -= 1
                j += 1
            if depth == 0 and _NEG_PHRASE_RE.search(text[i:j]):
                inner = text[i + 1 : j - 1]
                kept = _NEG_TAIL_RE.sub(" ", inner)
                kept = _INSTEAD_TAIL_RE.sub(" ", kept).strip(" ;,.-—")
                out.append(f" ({kept}) " if kept else " ")
                i = j
                continue
            if depth != 0 and _NEG_PHRASE_RE.search(text[i:j]):
                inner = text[i + 1 : j]
                kept = re.sub(r"(?i)(?:^|\s+)(?:not\s+for|do\s+not\s+use|don['’]t\s+use|never\s+use|avoid\s+using|skip\s+for)\b[^;.]*", " ", inner)
                kept = _INSTEAD_TAIL_RE.sub(" ", kept).strip(" ;,.-—")
                out.append(f" ({kept}" if kept else " ")
                i = j
                continue
        out.append(text[i])
        i += 1
    cleaned = "".join(out)
    cleaned = _NEG_TAIL_RE.sub(" ", cleaned)
    cleaned = _INSTEAD_TAIL_RE.sub(" ", cleaned)
    return re.sub(r"\s+", " ", cleaned).strip()


def _tokenize(text: str) -> list[str]:
    return _TOKEN_RE.findall(strip_negative_clauses(text).lower())


def rank_competitors_bm25(
    target_slugs: set[str],
    catalog: list[dict[str, Any]],
    top_k: int = 3,
    k1: float = 1.2,
    b: float = 0.75,
) -> list[dict[str, Any]]:
    """Rank top-K catalog competitors using BM25 with Lucene IDF on negative-stripped descriptions."""
    if top_k < 0:
        raise ValueError(f"top_k must be non-negative (got {top_k}).")
    if top_k == 0:
        return []
    docs: list[tuple[dict[str, Any], list[str]]] = []
    query_tokens: list[str] = []
    for item in catalog:
        toks = _tokenize(f"{item.get('name', '')} {item.get('description', '')}")
        if item["slug"] in target_slugs:
            query_tokens.extend(toks)
        else:
            docs.append((item, toks))

    if not docs or not query_tokens:
        return []

    n_docs = len(docs)
    avgdl = sum(len(t) for _, t in docs) / n_docs if n_docs else 1.0
    if avgdl <= 0:
        avgdl = 1.0

    df: Counter[str] = Counter()
    for _, toks in docs:
        for tok in set(toks):
            df[tok] += 1

    unique_q = list(dict.fromkeys(query_tokens))
    scored: list[dict[str, Any]] = []
    for item, toks in docs:
        tf = Counter(toks)
        dl = len(toks)
        score = 0.0
        for q in unique_q:
            f = tf.get(q, 0)
            if f == 0:
                continue
            n_q = df.get(q, 0)
            idf = math.log(1.0 + (n_docs - n_q + 0.5) / (n_q + 0.5))
            denom = f + k1 * (1.0 - b + b * (dl / avgdl))
            score += idf * (f * (k1 + 1.0)) / denom
        scored.append(
            {
                "slug": item["slug"],
                "name": item["name"],
                "description": item.get("description", ""),
                "score": round(score, 6),
            }
        )

    scored.sort(key=lambda r: (-r["score"], r["name"].lower()))
    return scored[:top_k]


def extract_tdd_misrouted(tdd_path: Path) -> list[str]:
    """Defensively extract misrouted prompts from skill-plugin-audit tdd/<slug>.json."""
    data = json.loads(Path(tdd_path).read_text(encoding="utf-8-sig"))
    te = data.get("trigger_eval")
    raw_list = te.get("misrouted", []) if isinstance(te, dict) else []
    if not isinstance(raw_list, list):
        return []
    out: list[str] = []
    for item in raw_list:
        if isinstance(item, str) and item.strip():
            out.append(item.strip())
        elif isinstance(item, dict):
            for key in ("prompt", "query", "text", "input"):
                val = item.get(key)
                if isinstance(val, str) and val.strip():
                    out.append(val.strip())
                    break
    return out


def cmd_prepare(args: argparse.Namespace) -> int:
    home = Path(args.home) if args.home else Path.home()
    inv, catalog = load_catalog(
        home=home,
        owners=args.owner or [],
        include_disabled=args.include_disabled,
        inventory_path=Path(args.inventory) if args.inventory else None,
        audit_tools_path=Path(args.audit_tools) if args.audit_tools else None,
    )
    mode, targets = resolve_owned_targets(args.target, inv, catalog)
    target_slugs = {t["slug"] for t in targets}
    competitors = rank_competitors_bm25(target_slugs, catalog, top_k=args.top_k)

    misrouted: list[str] = []
    for tdd_p in args.tdd_json or []:
        misrouted.extend(extract_tdd_misrouted(Path(tdd_p)))

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "catalog.json").write_text(json.dumps(catalog, indent=2), encoding="utf-8")
    (out_dir / "competitors.json").write_text(json.dumps(competitors, indent=2), encoding="utf-8")

    scaffold = {
        "mode": mode,
        "targets": [
            {"slug": t["slug"], "name": t["name"], "path": t["path"], "baseline_description": t["description"]}
            for t in targets
        ],
        "top_competitors": competitors,
        "seeded_misrouted": misrouted,
        "expected_split": {"train": 12, "test": 8} if mode == "single" else {"train": 15, "test": 9},
        "queries": [],
    }
    (out_dir / "eval_set_scaffold.json").write_text(json.dumps(scaffold, indent=2), encoding="utf-8")
    print(
        json.dumps(
            {
                "status": "OK",
                "mode": mode,
                "targets": [t["slug"] for t in targets],
                "catalog_count": len(catalog),
                "top_competitors": [c["slug"] for c in competitors],
                "seeded_misrouted_count": len(misrouted),
                "out_dir": str(out_dir),
            },
            indent=2,
        )
    )
    return 0


def check_candidate_hard(
    name: str,
    desc: str,
    audit_tools_path: Path | None = None,
) -> list[dict[str, str]]:
    """Run hard structural gates before spending subagent calls."""
    errors: list[dict[str, str]] = []
    if not isinstance(name, str) or not name.strip():
        errors.append({"code": "NAME_EMPTY", "message": "Skill name is empty."})
    cleaned = desc.strip()
    if not cleaned:
        errors.append({"code": "DESC_EMPTY", "message": "Description is empty."})
        return errors
    if len(cleaned) > 500:
        errors.append(
            {
                "code": "DESC_TOO_LONG",
                "message": f"Description is {len(cleaned)} chars (max 500).",
            }
        )
    combined = len(name) + 2 + len(cleaned)
    if combined > 1024:
        errors.append(
            {
                "code": "COMBINED_TOO_LONG",
                "message": f"len(name) + 2 + len(desc) is {combined} chars (max 1024).",
            }
        )
    if not _USE_WHEN_RE.search(cleaned):
        errors.append(
            {
                "code": "MISSING_USE_WHEN",
                "message": "Description must include third-person 'Use when...' framing.",
            }
        )
    if _WORKFLOW_LEAK_RE.search(cleaned):
        errors.append(
            {
                "code": "WORKFLOW_LEAKAGE",
                "message": "Description leaks internal step-by-step workflow ('first...then', 'step 1', 'phase 0/1').",
            }
        )
    if any(ch in desc for ch in _LINE_BREAK_CHARS) or any(ch in name for ch in _LINE_BREAK_CHARS):
        errors.append(
            {
                "code": "INVALID_YAML_SCALAR",
                "message": "Candidate name and description must be single logical strings without embedded line breaks.",
            }
        )
    elif "\x00" in name or "\ufeff" in name or name != name.strip() or "\x00" in desc:
        errors.append(
            {
                "code": "INVALID_YAML_SCALAR",
                "message": "Candidate name must not have leading/trailing whitespace, BOM, or NUL bytes.",
            }
        )
    else:
        audit_mod = load_audit_tools(audit_tools_path)
        desc_lines = "".join(_format_yaml_description_lines(cleaned, "\n"))
        sample_fm = f"---\nname: {name}\n{desc_lines}---\n"
        parsed_map, _, fm_errs = audit_mod.parse_frontmatter_mapping(sample_fm)
        if fm_errs or parsed_map.get("name") != name.strip() or parsed_map.get("description") != " ".join(cleaned.split()):
            errors.append(
                {
                    "code": "INVALID_YAML_SCALAR",
                    "message": "Description or name failed YAML frontmatter round-trip parse.",
                }
            )
    return errors


def run_unslop_advisory(
    baseline_desc: str,
    candidate_desc: str,
    unslop_path: Path | None = None,
    disabled: bool = False,
) -> dict[str, Any]:
    """Built-in portable Python slop & fact-drift advisory (--no-unslop off-switch)."""
    _ = unslop_path  # retained for backwards-compatible signature
    if disabled:
        return {"skipped": True, "reason": "disabled via --no-unslop"}
    return desc_hygiene.check_description_hygiene(baseline_desc, candidate_desc)


def cmd_check_candidate(args: argparse.Namespace) -> int:
    hard_errors = check_candidate_hard(
        args.name,
        args.desc,
        audit_tools_path=Path(args.audit_tools) if args.audit_tools else None,
    )
    advisory = run_unslop_advisory(
        baseline_desc=args.baseline_desc or "",
        candidate_desc=args.desc,
        disabled=args.no_unslop,
    )
    ok = len(hard_errors) == 0
    print(
        json.dumps(
            {
                "ok": ok,
                "name": args.name,
                "desc_chars": len(args.desc.strip()),
                "combined_chars": len(args.name) + 2 + len(args.desc.strip()),
                "hard_errors": hard_errors,
                "advisory": advisory,
            },
            indent=2,
        )
    )
    return 0 if ok else 1


def render_catalog_for_rep(
    catalog: list[dict[str, Any]],
    overrides: dict[str, str],
    query_id: str,
    rep_index: int,
) -> list[dict[str, Any]]:
    """Render catalog for a given rep: rep 1 alphabetical; rep >= 2 paired deterministic shuffle."""
    if overrides is not None:
        if not isinstance(overrides, dict):
            raise ValueError("overrides must be a JSON object mapping slug/name to description string.")
        for ok, ov in overrides.items():
            if not isinstance(ov, str):
                raise ValueError(f"Override value for {ok!r} must be a string (got {type(ov).__name__}).")
        if overrides:
            known_keys = {entry["slug"] for entry in catalog} | {entry["name"] for entry in catalog}
            unknown = sorted(k for k in overrides if k not in known_keys)
            if unknown:
                raise ValueError(f"Unknown override key(s) not found in catalog: {unknown}")
    else:
        overrides = {}
    items: list[dict[str, Any]] = []
    for entry in catalog:
        slug = entry["slug"]
        name = entry["name"]
        desc = overrides.get(slug, overrides.get(name, entry.get("description", "")))
        items.append({"slug": slug, "name": name, "description": desc})
    items.sort(key=lambda c: (c["name"].lower(), c["slug"].lower()))
    if rep_index >= 2 and len(items) > 1:
        digest = hashlib.sha256(f"{query_id}:{rep_index}".encode("utf-8")).digest()
        seed = int.from_bytes(digest[:8], "big")
        rng = random.Random(seed)
        rng.shuffle(items)
    return items


def _is_tool_event_label(val: str) -> bool:
    v_flat = val.strip().lower().replace("_", "").replace("-", "")
    if not v_flat:
        return False
    if v_flat in ("tool", "function"):
        return True
    return any(
        tok in v_flat
        for tok in (
            "tooluse", "toolcall", "toolresult", "tooloutput", "toolinvocation",
            "toolrequest", "toolresponse", "functioncall", "functionresponse",
            "functionresult", "mcpcall", "mcpresult",
        )
    )


def _count_transcript_tool_events(node: Any) -> int:
    """Recursively count any tool call/use/result events in a parsed transcript JSON object."""
    count = 0
    if isinstance(node, dict):
        for lbl_k in ("type", "event", "kind"):
            if _is_tool_event_label(str(node.get(lbl_k, ""))):
                count += 1
                break
        if str(node.get("role", "")).lower() in ("tool", "function"):
            count += 1
        for k, v in node.items():
            kl = str(k).lower()
            if kl == "tool":
                if isinstance(v, list) and v:
                    count += len(v)
                elif v is True or (isinstance(v, str) and v.strip()) or (isinstance(v, dict) and bool(v)):
                    count += 1
            elif kl in (
                "tool_name", "toolname", "tool_use_id", "tooluseid",
                "tool_output", "tooloutput", "tool_response", "toolresponse",
                "call_id", "callid", "tool_call_id", "toolcallid",
                "function_name", "functionname",
            ):
                if (isinstance(v, str) and v.strip()) or (isinstance(v, (dict, list)) and bool(v)):
                    count += 1
            elif kl in (
                "tool_calls", "toolcalls", "function_calls", "functioncalls",
                "tool_results", "toolresults", "tool_outputs", "tooloutputs",
                "function_responses", "functionresponses", "tool_uses", "tooluses",
                "tool_invocations", "toolinvocations", "mcp_calls", "mcpcalls",
                "mcp_results", "mcpresults",
            ) and v:
                count += len(v) if isinstance(v, list) else 1
            elif kl in (
                "tool_call", "toolcall", "tool_use", "tooluse", "tool_result", "toolresult",
                "tool_request", "toolrequest", "tool_invocation", "toolinvocation",
                "functioncall", "function_call",
                "functionresponse", "function_response", "function_result", "functionresult",
                "mcp_call", "mcpcall", "mcp_result", "mcpresult",
            ) and v:
                count += 1
            elif isinstance(v, (dict, list)):
                count += _count_transcript_tool_events(v)
    elif isinstance(node, list):
        for item in node:
            if isinstance(item, (dict, list)):
                count += _count_transcript_tool_events(item)
    return count


def verify_worker_transcript(transcript_path: Path) -> tuple[bool, int]:
    """Verify worker transcript exists, is valid non-empty UTF-8 JSONL, and has zero tool calls."""
    p = Path(transcript_path)
    if not p.is_file():
        return False, 0
    try:
        raw = p.read_bytes().decode("utf-8-sig")
    except (OSError, UnicodeDecodeError):
        return False, 0
    if not raw.strip():
        return False, 0
    read_file_count = 0
    for line in re.split(r"\r\n|\n|\r", raw):
        s = line.strip()
        if not s:
            continue
        try:
            obj = json.loads(s)
        except json.JSONDecodeError:
            return False, read_file_count
        if not isinstance(obj, dict):
            return False, read_file_count
        read_file_count += _count_transcript_tool_events(obj)
    return (read_file_count == 0), read_file_count


def _norm_route(val: Any) -> str:
    if val is None:
        return "NONE"
    s = str(val).strip()
    return s if s else "NONE"


def _parse_csv_skills(raw: str | None) -> list[str]:
    if not raw:
        return []
    return [s.strip() for s in raw.split(",") if s.strip()]


def _validate_skill_str_list(val: Any, label: str) -> list[str]:
    if val is None:
        return []
    if not isinstance(val, list):
        raise ValueError(f"{label} must be a list of strings (got {type(val).__name__}).")
    out: list[str] = []
    for item in val:
        if not isinstance(item, str) or not item.strip():
            raise ValueError(f"{label} must contain only non-empty strings (got {item!r}).")
        out.append(item.strip())
    return out


def _as_finite_float(val: Any, label: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(float(val)):
        raise ValueError(f"Invalid numeric {label}: {val!r}.")
    return float(val)


def score_batch(
    mode: str,
    target_names: list[str],
    queries: list[dict[str, Any]],
    results: list[dict[str, Any]],
    *,
    max_turns: int = 3,
    acceptable_skills: list[str] | None = None,
    trajectory_enabled: bool | None = None,
) -> dict[str, Any]:
    """Score a batch of routing results without ever coercing ERROR into a passing negative."""
    if mode not in ("single", "pair"):
        raise ValueError(f"Invalid mode {mode!r}; expected 'single' or 'pair'.")
    if not target_names:
        raise ValueError("target_names must be non-empty.")
    if not queries:
        raise ValueError("queries must be non-empty.")
    if isinstance(max_turns, bool) or not isinstance(max_turns, int) or max_turns < 1:
        raise ValueError(f"max_turns must be a positive integer (got {max_turns!r}).")
    base_acceptable = _validate_skill_str_list(acceptable_skills, "acceptable_skills")

    has_any_trajectory = any(isinstance(r, dict) and r.get("trajectory") is not None for r in results)
    use_traj = has_any_trajectory if trajectory_enabled is None else bool(trajectory_enabled)

    target_set = {t.lower() for t in target_names}
    by_qid: dict[str, list[dict[str, Any]]] = {}
    for q in queries:
        qid = q.get("id")
        if not qid or qid in by_qid:
            raise ValueError(f"Duplicate or missing query id in eval_set: {qid!r}")
        if "acceptable_skills" in q and q["acceptable_skills"] is not None:
            _validate_skill_str_list(q["acceptable_skills"], f"query {qid!r} acceptable_skills")
        by_qid[qid] = []
    if not isinstance(results, list) or any(not isinstance(r, dict) for r in results):
        raise ValueError("results must be a list of JSON objects.")
    for r in results:
        qid = r.get("query_id")
        if qid not in by_qid:
            raise ValueError(f"Result references unknown query_id {qid!r} not in active split.")
        by_qid[qid].append(r)

    query_passed = 0
    fp_count = 0
    fn_count = 0
    error_count = 0
    run_correct = 0
    run_total = 0
    run_fp_count = 0
    per_query: list[dict[str, Any]] = []

    ep_sum = 0.0
    reach_sum = 0.0
    mrr_sum = 0.0
    pos_run_total = 0
    redundancy_sum = 0.0

    for q in queries:
        qid = q["id"]
        q_runs = by_qid.get(qid, [])
        if "expected" in q and q["expected"] is not None:
            expected = _norm_route(q["expected"])
        else:
            st = q.get("should_trigger")
            if not isinstance(st, bool):
                raise ValueError(
                    f"Query {qid!r} must have boolean 'should_trigger' when 'expected' is omitted (got {st!r})."
                )
            if mode == "pair" and st:
                raise ValueError(
                    f"Query {qid!r} in pair mode with should_trigger=True must specify explicit 'expected' target."
                )
            expected = target_names[0] if st else "NONE"
        exp_lower = expected.lower()
        if exp_lower != "none" and exp_lower not in target_set:
            raise ValueError(
                f"Query {qid!r} has invalid expected={expected!r}; must be 'NONE' or one of {target_names}."
            )
        is_positive = exp_lower in target_set
        q_acc_list = base_acceptable + _validate_skill_str_list(q.get("acceptable_skills"), f"query {qid!r} acceptable_skills")
        q_acc_set = {s.lower() for s in q_acc_list}
        overlap_acc = sorted(q_acc_set & target_set)
        if overlap_acc:
            raise ValueError(f"Query {qid!r} acceptable_skills must not contain target skill(s): {overlap_acc}")

        q_errors = 0
        q_valid = 0
        q_correct_runs = 0
        q_fp_runs = 0
        q_ep_sum = 0.0
        q_reach_sum = 0.0
        q_mrr_sum = 0.0
        q_red_sum = 0.0
        seen_reps: set[Any] = set()
        if not q_runs:
            q_errors += 1
            error_count += 1
        for r in q_runs:
            rep_id = r.get("rep")
            if (rep_id is not None and not isinstance(rep_id, (int, str))) or isinstance(rep_id, bool):
                q_errors += 1
                error_count += 1
                continue
            if rep_id is None:
                rep_key = None
            else:
                rep_s = str(rep_id).strip()
                if not rep_s:
                    rep_key = None
                elif rep_s.isascii() and rep_s.isdigit():
                    rep_key = str(int(rep_s))
                else:
                    rep_key = rep_s
            if rep_key in seen_reps:
                q_errors += 1
                error_count += 1
                continue
            seen_reps.add(rep_key)
            raw_status = r.get("status")
            if not isinstance(raw_status, str) or raw_status.strip().upper() != "OK":
                q_errors += 1
                error_count += 1
                continue

            has_traj_field = "trajectory" in r and r["trajectory"] is not None
            raw_traj: list[str] | None = None
            if has_traj_field:
                rt = r["trajectory"]
                if not isinstance(rt, list) or any(not isinstance(x, str) or not x.strip() for x in rt):
                    q_errors += 1
                    error_count += 1
                    continue
                raw_traj = [x.strip() for x in rt]

            raw_route = r.get("routed_to")
            if raw_route is None and (trajectory_enabled is not False) and raw_traj is not None:
                bounded_tmp = raw_traj[:max_turns]
                filt_tmp = [s for s in bounded_tmp if s.lower() not in q_acc_set and s.lower() != "none"]
                routed = filt_tmp[0] if filt_tmp else "NONE"
            elif isinstance(raw_route, str) and raw_route.strip():
                routed = _norm_route(raw_route)
                if trajectory_enabled is not False and raw_traj is not None:
                    bounded_chk = raw_traj[:max_turns]
                    filt_chk = [s.lower() for s in bounded_chk if s.lower() not in q_acc_set and s.lower() != "none"]
                    traj_hit_target = any(s in target_set for s in filt_chk)
                    if (routed.lower() == "none" and traj_hit_target) or (routed.lower() in target_set and not traj_hit_target):
                        q_errors += 1
                        error_count += 1
                        continue
            else:
                q_errors += 1
                error_count += 1
                continue

            q_valid += 1
            run_total += 1
            r_lower = routed.lower()

            if is_positive:
                if r_lower == exp_lower:
                    q_correct_runs += 1
                    run_correct += 1
                elif mode == "pair" and r_lower in target_set and r_lower != exp_lower:
                    # Pairwise cross-steal (A-expected routed to B or vice versa) counts as FP + miss
                    q_fp_runs += 1
                    run_fp_count += 1
            else:
                if r_lower in target_set:
                    q_fp_runs += 1
                    run_fp_count += 1
                else:
                    q_correct_runs += 1
                    run_correct += 1

            if use_traj:
                seq_src = raw_traj if raw_traj is not None else ([] if r_lower == "none" else [routed])
                bounded = seq_src[:max_turns]
                filtered_seq = [s for s in bounded if s.lower() not in q_acc_set and s.lower() != "none"]
                if is_positive:
                    ep_val = 1.0 if (filtered_seq and filtered_seq[0].lower() == exp_lower) else 0.0
                    hit_idx = next((idx for idx, s in enumerate(filtered_seq, start=1) if s.lower() == exp_lower), None)
                    reach_val = 1.0 if hit_idx is not None else 0.0
                    mrr_val = (1.0 / hit_idx) if hit_idx is not None else 0.0
                    red_val = float(max(0, len(filtered_seq) - 1))
                    pos_run_total += 1
                    mrr_sum += mrr_val
                    q_mrr_sum += mrr_val
                else:
                    ep_val = 1.0 if (not filtered_seq or filtered_seq[0].lower() not in target_set) else 0.0
                    reach_val = 1.0 if all(s.lower() not in target_set for s in filtered_seq) else 0.0
                    red_val = float(len(filtered_seq))
                ep_sum += ep_val
                reach_sum += reach_val
                redundancy_sum += red_val
                q_ep_sum += ep_val
                q_reach_sum += reach_val
                q_red_sum += red_val

        if q_valid == 0:
            passed = False
        else:
            if is_positive:
                rate = q_correct_runs / q_valid
                passed = rate >= 0.5 and q_errors == 0
                if not passed:
                    if mode == "pair" and q_fp_runs > 0:
                        fp_count += 1
                    elif q_errors == 0:
                        fn_count += 1
            else:
                fp_rate = q_fp_runs / q_valid
                passed = fp_rate < 0.5 and q_errors == 0
                if fp_rate >= 0.5:
                    fp_count += 1

        if passed:
            query_passed += 1
        pq_entry: dict[str, Any] = {
            "query_id": qid,
            "expected": expected,
            "valid_runs": q_valid,
            "correct_runs": q_correct_runs,
            "fp_runs": q_fp_runs,
            "errors": q_errors,
            "passed": passed,
        }
        if use_traj:
            pq_entry["entrypoint_accuracy"] = round(q_ep_sum / q_valid, 6) if q_valid > 0 else 0.0
            pq_entry["trajectory_reachability"] = round(q_reach_sum / q_valid, 6) if q_valid > 0 else 0.0
            pq_entry["step_mrr"] = (round(q_mrr_sum / q_valid, 6) if q_valid > 0 else 0.0) if is_positive else None
            pq_entry["skill_redundancy"] = round(q_red_sum / q_valid, 6) if q_valid > 0 else 0.0
        per_query.append(pq_entry)

    out: dict[str, Any] = {
        "mode": mode,
        "query_passed": query_passed,
        "query_total": len(queries),
        "fp_count": fp_count,
        "fn_count": fn_count,
        "error_count": error_count,
        "run_correct": run_correct,
        "run_total": run_total,
        "run_fp_count": run_fp_count,
        "fail_fast": error_count > 1,
        "per_query": per_query,
    }
    if use_traj:
        out["max_turns"] = max_turns
        out["entrypoint_accuracy"] = round(ep_sum / run_total, 6) if run_total > 0 else 0.0
        out["trajectory_reachability"] = round(reach_sum / run_total, 6) if run_total > 0 else 0.0
        out["step_mrr"] = round(mrr_sum / pos_run_total, 6) if pos_run_total > 0 else 0.0
        out["skill_redundancy"] = round(redundancy_sum / run_total, 6) if run_total > 0 else 0.0
    return out


def _strict_nonneg_int(val: Any, field: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        raise ValueError(f"Invalid {field}: expected non-negative integer (got {val!r})")
    return val


def select_train_finalist(
    candidates: list[dict[str, Any]],
    *,
    use_trajectory: bool = False,
) -> dict[str, Any]:
    """Select 1 train finalist by (error_count > 0 ASC, fp_count ASC, run_fp_count ASC, passed DESC, [trajectory_reachability DESC, step_mrr DESC], total_desc_len ASC)."""
    if not candidates:
        raise ValueError("Cannot select finalist from empty candidate list.")
    seen_modes: set[str] = set()
    missing_mode = 0
    seen_denoms: dict[str, set[int]] = {"query_total": set(), "run_total": set()}
    missing_denoms: dict[str, int] = {"query_total": 0, "run_total": 0}
    for c in candidates:
        _strict_nonneg_int(c.get("error_count", 0), "error_count")
        if "train_fp_count" not in c and "fp_count" not in c:
            raise ValueError("Candidate missing required 'fp_count' (or 'train_fp_count').")
        if "train_passed" not in c and "query_passed" not in c:
            raise ValueError("Candidate missing required 'query_passed' (or 'train_passed').")
        fp_val = c["train_fp_count"] if "train_fp_count" in c else c["fp_count"]
        _strict_nonneg_int(fp_val, "fp_count")
        _strict_nonneg_int(c.get("run_fp_count", 0), "run_fp_count")
        passed_val = c["train_passed"] if "train_passed" in c else c["query_passed"]
        _strict_nonneg_int(passed_val, "passed")
        _strict_nonneg_int(c["total_desc_len"], "total_desc_len")
        for dkey in ("query_total", "run_total"):
            if dkey in c and c[dkey] is not None:
                dval = _strict_nonneg_int(c[dkey], dkey)
                if dval <= 0:
                    raise ValueError(f"Invalid non-positive {dkey} in candidate: {dval}")
                seen_denoms[dkey].add(dval)
            else:
                missing_denoms[dkey] += 1
        if "mode" in c and c["mode"] is not None:
            if c["mode"] not in ("single", "pair"):
                raise ValueError(f"Invalid mode in candidate: {c['mode']!r}")
            seen_modes.add(c["mode"])
        else:
            missing_mode += 1
        if use_trajectory:
            if c.get("trajectory_reachability") is None:
                raise ValueError("Candidate missing required 'trajectory_reachability' with use_trajectory=True.")
            if c.get("step_mrr") is None:
                raise ValueError("Candidate missing required 'step_mrr' with use_trajectory=True.")
            _as_finite_float(c["trajectory_reachability"], "trajectory_reachability")
            _as_finite_float(c["step_mrr"], "step_mrr")
    if len(seen_modes) > 1 or (seen_modes and missing_mode > 0):
        raise ValueError(f"Mismatched or partially missing candidate modes in train selection: {sorted(seen_modes)}")
    for dkey in ("query_total", "run_total"):
        if len(seen_denoms[dkey]) > 1 or (seen_denoms[dkey] and missing_denoms[dkey] > 0):
            raise ValueError(f"Mismatched or partially missing {dkey} in train selection: {sorted(seen_denoms[dkey])}")
    if all(_strict_nonneg_int(c.get("error_count", 0), "error_count") > 0 for c in candidates):
        raise ValueError("All training candidates have unresolved evaluation errors; cannot select a finalist.")

    def _key(c: dict[str, Any]) -> tuple[Any, ...]:
        has_err = _strict_nonneg_int(c.get("error_count", 0), "error_count") > 0
        fp = c["train_fp_count"] if "train_fp_count" in c else c["fp_count"]
        run_fp = int(c.get("run_fp_count", 0))
        passed = c["train_passed"] if "train_passed" in c else c["query_passed"]
        if use_trajectory:
            reach = float(c.get("trajectory_reachability", 0.0) or 0.0)
            mrr = float(c.get("step_mrr", 0.0) or 0.0)
            return (has_err, int(fp), run_fp, -int(passed), -reach, -mrr, int(c["total_desc_len"]))
        return (has_err, int(fp), run_fp, -int(passed), int(c["total_desc_len"]))

    return min(candidates, key=_key)


def evaluate_holdout_gate(
    baseline: dict[str, Any],
    finalist: dict[str, Any],
    *,
    use_trajectory: bool = False,
) -> dict[str, Any]:
    """Confirmatory held-out test gate: 0 FP regression + strictly better binary or continuous accuracy (optional trajectory tie-breakers, then shorter)."""
    try:
        b_ec = _strict_nonneg_int(baseline.get("error_count", 0), "baseline error_count")
        f_ec = _strict_nonneg_int(finalist.get("error_count", 0), "finalist error_count")
        b_fp = _strict_nonneg_int(baseline["fp_count"], "baseline fp_count")
        f_fp = _strict_nonneg_int(finalist["fp_count"], "finalist fp_count")
        b_rfp = _strict_nonneg_int(baseline["run_fp_count"], "baseline run_fp_count")
        f_rfp = _strict_nonneg_int(finalist["run_fp_count"], "finalist run_fp_count")
    except (KeyError, ValueError) as exc:
        return {"accepted": False, "reason": str(exc)}
    if b_ec > 0:
        return {"accepted": False, "reason": "Baseline has unresolved worker errors on held-out test."}
    if f_ec > 0:
        return {"accepted": False, "reason": "Finalist has unresolved worker errors on held-out test."}
    if "mode" in baseline or "mode" in finalist:
        b_mode, f_mode = baseline.get("mode"), finalist.get("mode")
        if b_mode not in ("single", "pair") or f_mode not in ("single", "pair") or b_mode != f_mode:
            return {
                "accepted": False,
                "reason": f"Mode mismatch or invalid mode: baseline={b_mode!r} vs finalist={f_mode!r}.",
            }
    for denom in ("query_total", "run_total"):
        in_b, in_f = denom in baseline, denom in finalist
        if not in_b and not in_f:
            continue
        if in_b != in_f:
            return {
                "accepted": False,
                "reason": f"Denominator key {denom} missing on one side: baseline={baseline.get(denom)} vs finalist={finalist.get(denom)}.",
            }
        try:
            b_denom = _strict_nonneg_int(baseline[denom], f"baseline {denom}")
            f_denom = _strict_nonneg_int(finalist[denom], f"finalist {denom}")
        except ValueError as exc:
            return {"accepted": False, "reason": str(exc)}
        if b_denom <= 0 or f_denom <= 0:
            return {
                "accepted": False,
                "reason": f"Invalid non-positive denominator on {denom}: baseline={b_denom} vs finalist={f_denom}.",
            }
        if b_denom != f_denom:
            return {
                "accepted": False,
                "reason": f"Denominator mismatch on {denom}: baseline={b_denom} vs finalist={f_denom}.",
            }
    if f_fp > b_fp or f_rfp > b_rfp:
        return {
            "accepted": False,
            "reason": (
                f"FP regression blocked: query FP {b_fp}->{f_fp}, "
                f"run FP {b_rfp}->{f_rfp}."
            ),
        }

    try:
        f_qp = _strict_nonneg_int(finalist["query_passed"], "finalist query_passed")
        b_qp = _strict_nonneg_int(baseline["query_passed"], "baseline query_passed")
        f_rc = _strict_nonneg_int(finalist["run_correct"], "finalist run_correct")
        b_rc = _strict_nonneg_int(baseline["run_correct"], "baseline run_correct")
        f_len = _strict_nonneg_int(finalist["total_desc_len"], "finalist total_desc_len")
        b_len = _strict_nonneg_int(baseline["total_desc_len"], "baseline total_desc_len")
    except (KeyError, ValueError) as exc:
        return {"accepted": False, "reason": str(exc)}

    if f_qp > b_qp:
        return {"accepted": True, "reason": f"Higher held-out query pass ({b_qp}->{f_qp}) with 0 FP regression."}
    if f_qp < b_qp:
        return {"accepted": False, "reason": f"Lower held-out query pass ({b_qp}->{f_qp})."}
    if f_rc > b_rc:
        return {"accepted": True, "reason": f"Tied query pass ({f_qp}), higher continuous run accuracy ({b_rc}->{f_rc})."}
    if f_rc < b_rc:
        return {"accepted": False, "reason": f"Tied query pass ({f_qp}), lower continuous run accuracy ({b_rc}->{f_rc})."}
    if f_fp < b_fp:
        return {"accepted": True, "reason": f"Tied accuracy, lower query FP ({b_fp}->{f_fp})."}
    if f_rfp < b_rfp:
        return {"accepted": True, "reason": f"Tied accuracy, lower run FP ({b_rfp}->{f_rfp})."}
    if use_trajectory:
        for tkey in ("trajectory_reachability", "step_mrr"):
            if baseline.get(tkey) is None or finalist.get(tkey) is None:
                return {
                    "accepted": False,
                    "reason": f"Missing {tkey} on baseline or finalist with use_trajectory=True.",
                }
        try:
            f_tr = _as_finite_float(finalist["trajectory_reachability"], "finalist trajectory_reachability")
            b_tr = _as_finite_float(baseline["trajectory_reachability"], "baseline trajectory_reachability")
            f_mrr = _as_finite_float(finalist["step_mrr"], "finalist step_mrr")
            b_mrr = _as_finite_float(baseline["step_mrr"], "baseline step_mrr")
        except ValueError as exc:
            return {"accepted": False, "reason": str(exc)}
        if f_tr > b_tr:
            return {
                "accepted": True,
                "reason": f"Tied accuracy, higher trajectory_reachability ({b_tr}->{f_tr}).",
            }
        if f_tr < b_tr:
            return {
                "accepted": False,
                "reason": f"Tied accuracy, lower trajectory_reachability ({b_tr}->{f_tr}).",
            }
        if f_mrr > b_mrr:
            return {
                "accepted": True,
                "reason": f"Tied accuracy and reachability, higher step_mrr ({b_mrr}->{f_mrr}).",
            }
        if f_mrr < b_mrr:
            return {
                "accepted": False,
                "reason": f"Tied accuracy and reachability, lower step_mrr ({b_mrr}->{f_mrr}).",
            }
    if f_len < b_len:
        return {"accepted": True, "reason": f"Tied scores, shorter description wins ({b_len}->{f_len} chars)."}
    return {"accepted": False, "reason": "No improvement over baseline on held-out test."}


def cmd_render_catalog(args: argparse.Namespace) -> int:
    catalog = json.loads(Path(args.catalog).read_text(encoding="utf-8-sig"))
    overrides = json.loads(Path(args.overrides).read_text(encoding="utf-8-sig")) if args.overrides else {}
    rendered = render_catalog_for_rep(catalog, overrides, args.query_id, args.rep)
    if args.format == "markdown":
        lines = [f"- {c['name']}: {c['description']}" for c in rendered]
        print("\n".join(lines))
    else:
        print(json.dumps(rendered, indent=2))
    return 0


def cmd_score(args: argparse.Namespace) -> int:
    eval_data = json.loads(Path(args.eval_set).read_text(encoding="utf-8-sig"))
    results = json.loads(Path(args.results).read_text(encoding="utf-8-sig"))
    overrides = json.loads(Path(args.overrides).read_text(encoding="utf-8-sig")) if args.overrides else {}
    queries = [q for q in eval_data.get("queries", []) if not args.split or q.get("split") == args.split]
    target_entries = eval_data.get("targets", [])
    targets = [t["name"] for t in target_entries]
    max_turns = args.max_turns if args.max_turns is not None else eval_data.get("max_turns", 3)
    eval_acc = eval_data.get("acceptable_skills")
    if eval_acc is not None:
        eval_acc = _validate_skill_str_list(eval_acc, "eval_set.acceptable_skills")
    else:
        eval_acc = []
    acc_skills = eval_acc + _parse_csv_skills(args.acceptable_skills)
    summary = score_batch(
        eval_data.get("mode", "single"),
        targets,
        queries,
        results,
        max_turns=max_turns,
        acceptable_skills=acc_skills,
        trajectory_enabled=args.trajectory,
    )
    if args.desc_len is not None:
        total_desc_len = _strict_nonneg_int(args.desc_len, "--desc-len")
    else:
        if overrides is not None:
            if not isinstance(overrides, dict):
                raise ValueError("overrides must be a JSON object mapping slug/name to description string.")
            for ok, ov in overrides.items():
                if not isinstance(ov, str):
                    raise ValueError(f"Override value for {ok!r} must be a string (got {type(ov).__name__}).")
            if overrides:
                known_targets = {t.get("slug", "") for t in target_entries} | {t.get("name", "") for t in target_entries}
                known_targets.discard("")
                unknown_ov = sorted(k for k in overrides if k not in known_targets)
                if unknown_ov:
                    raise ValueError(f"Unknown override key(s) not matching any target: {unknown_ov}")
        else:
            overrides = {}
        total_desc_len = 0
        for t in target_entries:
            desc = overrides.get(t.get("slug", ""), overrides.get(t.get("name", ""), t.get("baseline_description", "")))
            total_desc_len += len(str(desc).strip())
    summary["total_desc_len"] = total_desc_len
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return 2 if summary["fail_fast"] else 0


def cmd_select(args: argparse.Namespace) -> int:
    use_traj = bool(getattr(args, "trajectory", False))
    if args.mode == "train":
        if not args.candidates:
            raise ValueError("--candidates is required for --mode train.")
        cands = json.loads(Path(args.candidates).read_text(encoding="utf-8-sig"))
        print(json.dumps(select_train_finalist(cands, use_trajectory=use_traj), indent=2))
        return 0
    if not args.baseline or not args.finalist:
        raise ValueError("--baseline and --finalist are required for --mode holdout.")
    base = json.loads(Path(args.baseline).read_text(encoding="utf-8-sig"))
    fin = json.loads(Path(args.finalist).read_text(encoding="utf-8-sig"))
    decision = evaluate_holdout_gate(base, fin, use_trajectory=use_traj)
    print(json.dumps(decision, indent=2))
    return 0 if decision["accepted"] else 1


def cmd_verify_transcript(args: argparse.Namespace) -> int:
    ok, count = verify_worker_transcript(Path(args.path))
    print(json.dumps({"ok": ok, "read_file_count": count, "path": args.path}, indent=2))
    return 0 if ok else 1


def _format_yaml_description_lines(new_desc: str, eol: str) -> list[str]:
    """Emit safe YAML frontmatter description lines (folded >- block when long or special chars)."""
    cleaned = " ".join(new_desc.strip().split())
    needs_block = (
        len(cleaned) > 80
        or cleaned.lower() in ("null", "true", "false", "yes", "no", "on", "off", "~")
        or ": " in cleaned
        or ":\t" in cleaned
        or cleaned.endswith(":")
        or "#" in cleaned
        or '"' in cleaned
        or "'" in cleaned
        or cleaned.startswith(("-", "?", ":", "[", "]", "{", "}", ",", ">", "|", "*", "&", "!", "%", "@", "`"))
    )
    if not needs_block:
        return [f"description: {cleaned}{eol}"]
    wrapped = textwrap.wrap(
        cleaned,
        width=86,
        break_long_words=False,
        break_on_hyphens=False,
    )
    lines = [f"description: >-{eol}"]
    for w in wrapped:
        lines.append(f"  {w}{eol}")
    return lines


def replace_frontmatter_description(
    raw_text: str,
    new_desc: str,
    audit_mod: ModuleType | None = None,
) -> str:
    """Line-by-line indentation state machine to replace YAML frontmatter description safely."""
    if not isinstance(new_desc, str) or not new_desc.strip():
        raise ValueError("Replacement description cannot be empty.")
    if any(ch in new_desc for ch in _LINE_BREAK_CHARS):
        raise ValueError("Replacement description must be a single logical string without embedded line breaks.")
    if "\x00" in new_desc:
        raise ValueError("Replacement description must not contain NUL bytes.")
    if audit_mod is None:
        audit_mod = load_audit_tools()

    bom = "\ufeff" if raw_text.startswith("\ufeff") else ""
    body_text = raw_text[1:] if bom else raw_text
    eol = "\r\n" if "\r\n" in body_text else "\n"
    if hasattr(audit_mod, "_split_frontmatter_block"):
        fm_body, fm_len, unclosed = audit_mod._split_frontmatter_block(body_text)
        if fm_body is None:
            if unclosed:
                raise ValueError("Missing closing YAML frontmatter delimiter '---' or '...'.")
            raise ValueError("Missing opening YAML frontmatter delimiter '---'.")
        fm_block_lines = re.findall(r"[^\r\n]*(?:\r\n|\n|\r)|[^\r\n]+", body_text[:fm_len])
        opening_line = fm_block_lines[0]
        closing_line = fm_block_lines[-1]
        fm_lines = fm_block_lines[1:-1]
        tail_text = body_text[fm_len:]
    else:
        lines = body_text.splitlines(keepends=True)
        if not lines or not re.fullmatch(r"---[ \t]*", lines[0].rstrip("\r\n")):
            raise ValueError("Missing opening YAML frontmatter delimiter '---'.")
        closing_idx = -1
        for i in range(1, len(lines)):
            if re.fullmatch(r"(?:---|\.\.\.)[ \t]*", lines[i].rstrip("\r\n")):
                closing_idx = i
                break
        if closing_idx == -1:
            raise ValueError("Missing closing YAML frontmatter delimiter '---' or '...'.")
        opening_line = lines[0]
        closing_line = lines[closing_idx]
        fm_lines = lines[1:closing_idx]
        tail_text = "".join(lines[closing_idx + 1 :])
    eol = "\r\n" if opening_line.endswith("\r\n") else ("\r" if opening_line.endswith("\r") else "\n")
    new_fm: list[str] = []
    i = 0
    replaced = False
    in_quote: str | None = None
    flow_depth = 0
    flow_can_quote = True
    while i < len(fm_lines):
        line = fm_lines[i]
        line_noeol = line.rstrip("\r\n")
        if in_quote is not None or flow_depth > 0:
            if hasattr(audit_mod, "_advance_yaml_flow_and_quote_state"):
                if flow_depth > 0:
                    in_quote, flow_depth, flow_can_quote = audit_mod._advance_yaml_flow_and_quote_state(
                        line_noeol, in_quote, flow_depth, 0, flow_can_quote
                    )
                else:
                    in_quote = audit_mod._advance_yaml_quote_state(line_noeol, in_quote, 0)
            new_fm.append(line)
            i += 1
            continue
        stripped = line.lstrip(" \t")
        indent = len(line) - len(stripped)
        m_desc = re.match(r"""^(?:description|"description"|'description')[ \t]*:[ \t]*(.*)$""", line_noeol) if indent == 0 else None
        if m_desc:
            if replaced:
                raise ValueError("Duplicate top-level 'description:' key in YAML frontmatter.")
            replaced = True
            val_rest = m_desc.group(1).strip()
            new_fm.extend(_format_yaml_description_lines(new_desc, eol))
            i += 1
            # If the old value is a multiline quoted scalar, consume until its closing quote (even at column 0)
            if val_rest.startswith(('"', "'")) and hasattr(audit_mod, "_advance_yaml_quote_state"):
                q_open = audit_mod._advance_yaml_quote_state(val_rest, val_rest[0], 1)
                while q_open is not None and i < len(fm_lines):
                    q_open = audit_mod._advance_yaml_quote_state(fm_lines[i].rstrip("\r\n"), q_open, 0)
                    i += 1
            else:
                # Consume continuation lines (indented or blank lines belonging to block scalar)
                while i < len(fm_lines):
                    nxt = fm_lines[i]
                    if nxt.strip() == "":
                        j = i + 1
                        while j < len(fm_lines) and fm_lines[j].strip() == "":
                            j += 1
                        if j < len(fm_lines) and (fm_lines[j].startswith(" ") or fm_lines[j].startswith("\t")):
                            i += 1
                            continue
                        break
                    if nxt.startswith(" ") or nxt.startswith("\t"):
                        i += 1
                        continue
                    break
            continue
        if indent == 0 and hasattr(audit_mod, "_YAML_KEY_LINE_RE") and hasattr(audit_mod, "_advance_yaml_flow_and_quote_state"):
            km_other = audit_mod._YAML_KEY_LINE_RE.match(line_noeol)
            if km_other:
                _, vr_other, _ = audit_mod._extract_yaml_key_and_val(km_other)
                if vr_other.startswith(('"', "'")):
                    in_quote = audit_mod._advance_yaml_quote_state(vr_other, vr_other[0], 1)
                elif vr_other.startswith(("{", "[")):
                    in_quote, flow_depth, flow_can_quote = audit_mod._advance_yaml_flow_and_quote_state(vr_other, None, 0, 0, True)
        new_fm.append(line)
        i += 1

    if not replaced:
        raise ValueError("No top-level 'description:' key found in YAML frontmatter.")

    updated = "".join([opening_line, *new_fm, closing_line, tail_text])
    parsed_map, _, fm_errs = audit_mod.parse_frontmatter_mapping(updated)
    expected = " ".join(new_desc.strip().split())
    if fm_errs or parsed_map.get("description", "") != expected:
        raise ValueError(
            f"YAML round-trip verification failed: expected {expected!r}, parsed {parsed_map.get('description', '')!r}, errors={fm_errs!r}."
        )
    return bom + updated


def unified_diff_text(before: str, after: str, path_label: str) -> str:
    diff_lines = difflib.unified_diff(
        before.splitlines(keepends=True),
        after.splitlines(keepends=True),
        fromfile=f"a/{path_label}",
        tofile=f"b/{path_label}",
    )
    return "".join(diff_lines)


def _validate_safe_slug(slug: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", slug) or ".." in slug:
        raise ValueError(f"Unsafe or invalid skill slug for lint output filename: {slug!r}")
    return slug


def apply_description_and_lint(
    skill_path: Path,
    slug: str,
    new_desc: str,
    out_dir: Path,
    audit_tools_path: Path | None = None,
    home: Path | None = None,
    owners: list[str] | None = None,
) -> dict[str, Any]:
    """Atomically apply YAML description update, lint, and roll back if lint fails."""
    safe_slug = _validate_safe_slug(slug)
    p = Path(skill_path)
    audit_path = Path(audit_tools_path) if audit_tools_path is not None else DEFAULT_AUDIT_TOOLS
    audit_mod = load_audit_tools(audit_path)

    # Verify slug resolves to skill_path and skill is OWNED so lint cannot certify a different or non-owned skill
    inv_check, _ = audit_mod.scan_inventory(
        Path(home).expanduser() if home is not None else Path.home(),
        list(owners or []),
    )
    resolved_check = audit_mod.resolve_target(inv_check, f"skill:{safe_slug}")
    resolved_skill = resolved_check["skills"][0]
    resolved_skill_path = Path(resolved_skill["path"]).resolve()
    if resolved_skill_path != p.resolve():
        raise ValueError(
            f"Slug 'skill:{safe_slug}' resolves to {resolved_skill_path}, which does not match --skill-path {p.resolve()}."
        )
    ownership = resolved_skill.get("ownership", "UNKNOWN")
    if ownership != "OWNED":
        raise ValueError(
            f"Refusing to apply description to non-OWNED skill '{safe_slug}' (ownership={ownership})."
        )

    before_bytes = p.read_bytes()
    before = before_bytes.decode("utf-8")
    after = replace_frontmatter_description(before, new_desc, audit_mod)

    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    lint_out = out_dir / f"post_lint_{safe_slug}.json"
    if lint_out.exists():
        lint_out.unlink()

    tmp_path = p.with_name(f".{p.name}.{os.getpid()}.opt_tmp")
    try:
        tmp_path.write_text(after, encoding="utf-8", newline="")
        os.replace(tmp_path, p)
    finally:
        if tmp_path.exists():
            tmp_path.unlink()

    def _rollback() -> None:
        rb_tmp = p.with_name(f".{p.name}.{os.getpid()}.rb_tmp")
        try:
            rb_tmp.write_bytes(before_bytes)
            os.replace(rb_tmp, p)
        finally:
            if rb_tmp.exists():
                rb_tmp.unlink()

    cmd = [
        sys.executable,
        "-B",
        str(audit_path),
        "lint",
        "--target",
        f"skill:{safe_slug}",
        "--skip-external-syntax",
        "--skip-security-deep",
        "--out",
        str(lint_out),
    ]
    if home is not None:
        cmd.extend(["--home", str(home)])

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
    except (subprocess.TimeoutExpired, OSError) as exc:
        _rollback()
        raise RuntimeError(f"audit_tools.py lint failed ({exc}); rolled back {p}.") from exc

    if proc.returncode not in (0, 1) or not lint_out.is_file():
        _rollback()
        raise RuntimeError(
            f"audit_tools.py lint exited {proc.returncode} without writing {lint_out}; rolled back {p}: {proc.stderr.strip()}"
        )

    try:
        lint_data = json.loads(lint_out.read_text(encoding="utf-8-sig"))
        if not isinstance(lint_data, dict):
            raise ValueError(f"Expected JSON object, got {type(lint_data).__name__}")
        raw_err_cnt = lint_data.get("error_count")
        raw_warn_cnt = lint_data.get("warning_count")
        if not isinstance(raw_err_cnt, int) or isinstance(raw_err_cnt, bool):
            raise ValueError(f"Missing or non-int 'error_count' in {lint_out}")
        if not isinstance(raw_warn_cnt, int) or isinstance(raw_warn_cnt, bool):
            raise ValueError(f"Missing or non-int 'warning_count' in {lint_out}")
        error_count = raw_err_cnt
        warning_count = raw_warn_cnt
        findings = lint_data.get("findings", [])
        if not isinstance(findings, list):
            raise ValueError(f"Expected 'findings' list, got {type(findings).__name__}")
        fm_warnings = [
            f
            for f in findings
            if str(f.get("code", "")).startswith("FM_")
            or str(f.get("code", "")) in ("MISSING_FM_NAME", "MISSING_FM_DESC")
        ]
    except (OSError, UnicodeDecodeError, ValueError, TypeError, AttributeError) as exc:
        _rollback()
        raise RuntimeError(f"audit_tools.py lint produced invalid JSON at {lint_out} ({exc}); rolled back {p}.") from exc

    ok = error_count == 0 and len(fm_warnings) == 0
    rolled_back = False
    if not ok:
        _rollback()
        rolled_back = True
    return {
        "ok": ok,
        "rolled_back": rolled_back,
        "skill_path": str(p),
        "lint_out": str(lint_out),
        "lint_error_count": error_count,
        "lint_warning_count": warning_count,
        "fm_warnings": fm_warnings,
    }


def cmd_diff(args: argparse.Namespace) -> int:
    p = Path(args.skill_path)
    audit_mod = load_audit_tools(Path(args.audit_tools) if args.audit_tools else None)
    before = p.read_bytes().decode("utf-8")
    after = replace_frontmatter_description(before, args.desc, audit_mod)
    print(unified_diff_text(before, after, p.name))
    return 0


def cmd_apply(args: argparse.Namespace) -> int:
    res = apply_description_and_lint(
        skill_path=Path(args.skill_path),
        slug=args.slug,
        new_desc=args.desc,
        out_dir=Path(args.out_dir),
        audit_tools_path=Path(args.audit_tools) if args.audit_tools else None,
        home=Path(args.home) if args.home else None,
        owners=args.owner,
    )
    print(json.dumps(res, indent=2))
    return 0 if res["ok"] else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="optimizer_tools.py",
        description="Deterministic helper CLI for skill-trigger-optimizer.",
    )
    parser.add_argument("--audit-tools", help="Explicit path to skill-plugin-audit/scripts/audit_tools.py")
    sub = parser.add_subparsers(dest="command", required=True)

    p_prep = sub.add_parser("prepare", help="Load host catalog, enforce OWNED gate, rank BM25 competitors.")
    p_prep.add_argument("--target", required=True, help="skill:<slug> or pair:<slugA>,<slugB>")
    p_prep.add_argument("--out-dir", required=True, help="Output directory for catalog.json and scaffold")
    p_prep.add_argument("--owner", action="append", default=[], help="Author name for owned local plugins (repeatable)")
    p_prep.add_argument("--inventory", help="Optional pre-generated inventory.json path")
    p_prep.add_argument("--include-disabled", action="store_true", help="Include disabled skills in routing catalog")
    p_prep.add_argument("--tdd-json", action="append", default=[], help="Optional tdd/<slug>.json to seed misrouted queries")
    p_prep.add_argument("--top-k", type=int, default=3, help="Number of BM25 competitors to return (default: 3)")
    p_prep.add_argument("--home", help="Override home directory for inventory scan")
    p_prep.set_defaults(func=cmd_prepare)

    p_chk = sub.add_parser("check-candidate", help="Run hard structural gates + optional unslop advisory.")
    p_chk.add_argument("--name", required=True, help="Skill name")
    p_chk.add_argument("--desc", required=True, help="Candidate description string")
    p_chk.add_argument("--baseline-desc", default="", help="Optional baseline description for unslop check")
    p_chk.add_argument("--no-unslop", action="store_true", help="Disable built-in desc_hygiene advisory check")
    p_chk.set_defaults(func=cmd_check_candidate)

    p_rc = sub.add_parser("render-catalog", help="Render catalog for a (query_id, rep) pair.")
    p_rc.add_argument("--catalog", required=True, help="Path to catalog.json")
    p_rc.add_argument("--overrides", help="Optional JSON mapping slug/name -> candidate description")
    p_rc.add_argument("--query-id", required=True, help="Query ID for deterministic paired shuffle")
    p_rc.add_argument("--rep", type=int, required=True, help="1-indexed rep number (1=alpha, >=2=shuffled)")
    p_rc.add_argument("--format", choices=["markdown", "json"], default="markdown")
    p_rc.set_defaults(func=cmd_render_catalog)

    p_sc = sub.add_parser("score", help="Score routing results JSON against eval_set.json.")
    p_sc.add_argument("--eval-set", required=True, help="Path to eval_set.json")
    p_sc.add_argument("--results", required=True, help="Path to worker results JSON")
    p_sc.add_argument("--split", choices=["train", "test"], help="Filter queries by split")
    p_sc.add_argument("--overrides", help="Optional JSON mapping slug/name -> candidate description (computes total_desc_len)")
    p_sc.add_argument("--desc-len", type=int, help="Optional explicit total_desc_len override")
    p_sc.add_argument("--trajectory", dest="trajectory", action="store_true", default=None, help="Enable multi-step trajectory metrics")
    p_sc.add_argument("--no-trajectory", dest="trajectory", action="store_false", help="Disable multi-step trajectory metrics even when trajectory fields exist")
    p_sc.add_argument("--max-turns", type=int, default=None, help="Maximum turns considered for trajectory metrics (default: eval_set.max_turns or 3)")
    p_sc.add_argument("--acceptable-skills", default=None, help="Optional comma-separated neutral helper/router skills stripped before trajectory scoring")
    p_sc.add_argument("--out", help="Optional path to write score JSON")
    p_sc.set_defaults(func=cmd_score)

    p_vt = sub.add_parser("verify-transcript", help="Verify worker transcript.jsonl has 0 read_file tool calls.")
    p_vt.add_argument("--path", required=True, help="Path to worker transcript.jsonl")
    p_vt.set_defaults(func=cmd_verify_transcript)

    p_sel = sub.add_parser("select", help="Select train finalist or evaluate held-out test gate.")
    p_sel.add_argument("--mode", choices=["train", "holdout"], required=True)
    p_sel.add_argument("--candidates", help="Train candidates JSON (for --mode train)")
    p_sel.add_argument("--baseline", help="Baseline holdout summary JSON (for --mode holdout)")
    p_sel.add_argument("--finalist", help="Finalist holdout summary JSON (for --mode holdout)")
    p_sel.add_argument("--trajectory", action="store_true", default=False, help="Use trajectory_reachability and step_mrr as tie-breakers after FP and accuracy gates")
    p_sel.set_defaults(func=cmd_select)

    p_diff = sub.add_parser("diff", help="Emit unified diff for a candidate description.")
    p_diff.add_argument("--skill-path", required=True, help="Absolute path to target SKILL.md")
    p_diff.add_argument("--desc", required=True, help="Winning candidate description")
    p_diff.set_defaults(func=cmd_diff)

    p_apply = sub.add_parser("apply", help="Atomically apply winning description and run audit_tools.py lint.")
    p_apply.add_argument("--skill-path", required=True, help="Absolute path to target SKILL.md")
    p_apply.add_argument("--slug", required=True, help="Target skill slug for post-edit lint")
    p_apply.add_argument("--desc", required=True, help="Winning candidate description")
    p_apply.add_argument("--out-dir", required=True, help="Directory to save post_lint_<slug>.json")
    p_apply.add_argument("--owner", action="append", default=[], help="Author name for owned local plugins (repeatable)")
    p_apply.add_argument("--home", help="Override home directory for post-edit lint")
    p_apply.set_defaults(func=cmd_apply)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except Exception as exc:
        print(json.dumps({"status": "ERROR", "error": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
