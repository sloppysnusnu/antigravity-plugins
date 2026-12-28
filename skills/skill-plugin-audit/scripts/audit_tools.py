#!/usr/bin/env python3
"""Deterministic, zero-dependency stdlib CLI for skill-plugin-audit.

Subcommands:
  snapshot   Hash all discovered audited roots (or diff against a prior snapshot).
  inventory  Discover skills, plugins, rules, configs, stray items, and token budget.
  verify     Run Phase 3 completeness gate and JSON schema validation on <AUDIT_DIR>.

Exit codes:
  0  Success / clean
  1  Integrity diff detected or completeness/schema verification failed
  2  Invalid arguments or missing required inputs
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import platform
import re
import sys
from pathlib import Path
from typing import Any

SKIP_DIRS = {"node_modules", ".git", "__pycache__"}

VALID_SKILL_TYPES = {"DISCIPLINE", "TECHNIQUE", "PATTERN", "REFERENCE"}
VALID_EXEC_MODES = {"pure_text", "sandboxed"}
VALID_ATTRIBUTIONS = {"none", "native_model", "user_rules_overlap", "leaked_description"}
VALID_VERDICTS = {"PASS_STRONG", "PASS_REDUNDANT", "PARTIAL_NOISY", "FAIL_INEFFECTIVE"}
VALID_DISPOSITIONS = {"KEEP", "TIGHTEN", "SPLIT", "MERGE", "DEMOTE_TO_RULE", "RETIRE"}


def get_candidate_roots(home: Path) -> dict[str, Path]:
    return {
        "agents_skills": home / ".agents" / "skills",
        "config_skills": home / ".gemini" / "config" / "skills",
        "config_plugins": home / ".gemini" / "config" / "plugins",
        "builtin_skills": home / ".gemini" / "antigravity" / "builtin" / "skills",
        "config_rules": home / ".gemini" / "config" / "rules",
        "gemini_md": home / ".gemini" / "GEMINI.md",
        "agents_md": home / ".gemini" / "AGENTS.md",
        "config_json": home / ".gemini" / "config" / "config.json",
        "mcp_config": home / ".gemini" / "config" / "mcp_config.json",
        "agy_mcp_config": home / ".gemini" / "antigravity" / "mcp_config.json",
    }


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


def collect_hashes(roots: list[Path]) -> dict[str, Any]:
    files: dict[str, str] = {}
    symlinks: dict[str, str] = {}
    skipped_dirs: list[str] = []

    for root in roots:
        if not root.exists():
            continue
        if is_link_or_junction(root):
            symlinks[str(root)] = os.readlink(root) if root.is_symlink() else "<junction>"
            continue
        if root.is_file():
            files[str(root)] = sha256_file(root)
            continue

        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dp = Path(dirpath)
            kept: list[str] = []
            for d in sorted(dirnames):
                full_d = dp / d
                if d in SKIP_DIRS:
                    skipped_dirs.append(str(full_d))
                elif is_link_or_junction(full_d):
                    symlinks[str(full_d)] = os.readlink(full_d) if full_d.is_symlink() else "<junction>"
                else:
                    kept.append(d)
            dirnames[:] = kept

            for fn in sorted(filenames):
                fp = dp / fn
                if is_link_or_junction(fp):
                    symlinks[str(fp)] = os.readlink(fp) if fp.is_symlink() else "<junction>"
                else:
                    files[str(fp)] = sha256_file(fp)

    return {
        "os": platform.system(),
        "file_count": len(files),
        "files": files,
        "symlinks": symlinks,
        "skipped_dirs": sorted(skipped_dirs),
    }


def cmd_snapshot(args: argparse.Namespace) -> int:
    home = Path(args.home).expanduser() if args.home else Path.home()
    roots = list(get_candidate_roots(home).values())
    snap = collect_hashes(roots)

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(snap, indent=2, sort_keys=True), encoding="utf-8")

    if args.diff:
        pre_path = Path(args.diff)
        if not pre_path.is_file():
            print(f"ERROR: --diff file not found: {pre_path}", file=sys.stderr)
            return 2
        pre = json.loads(pre_path.read_text(encoding="utf-8"))
        pre_files: dict[str, str] = pre.get("files", {})
        post_files: dict[str, str] = snap["files"]

        added = sorted(set(post_files) - set(pre_files))
        deleted = sorted(set(pre_files) - set(post_files))
        modified = sorted(k for k in set(pre_files) & set(post_files) if pre_files[k] != post_files[k])

        report = {
            "status": "PASS" if not (added or deleted or modified) else "INTEGRITY_FAILED",
            "added": added,
            "deleted": deleted,
            "modified": modified,
        }
        print(json.dumps(report, indent=2))
        return 0 if report["status"] == "PASS" else 1

    print(f"Snapshot written: {out_path} ({snap['file_count']} files, {len(snap['symlinks'])} symlinks, {len(snap['skipped_dirs'])} skipped dirs)")
    return 0


def parse_frontmatter(text: str) -> tuple[str, str, int]:
    m = re.match(r"\A---\r?\n(.*?)\r?\n---", text, flags=re.S)
    if not m:
        return "", "", 0
    fm = m.group(1)
    name_m = re.search(r"(?m)^name:[ \t]*(.+?)[ \t]*$", fm)
    name = name_m.group(1).strip().strip("'\"") if name_m else ""

    desc = ""
    lines = fm.splitlines()
    for i, line in enumerate(lines):
        dm = re.match(r"^description:[ \t]*(.*)$", line)
        if dm:
            val = dm.group(1).strip()
            if val in ("", ">", ">-", "|", "|-", ">+", "|+"):
                parts: list[str] = []
                for nxt in lines[i + 1 :]:
                    if re.match(r"^[ \t]+\S", nxt):
                        parts.append(nxt.strip())
                    elif re.match(r"^\S", nxt):
                        break
                desc = " ".join(parts)
            else:
                desc = val.strip("'\"")
            break
    return name, desc, len(m.group(0))


def text_metrics(text: str) -> dict[str, int]:
    chars = len(text)
    words = len(text.split())
    return {"chars": chars, "words": words, "est_tokens": math.ceil(chars / 4) if chars else 0}


def cmd_inventory(args: argparse.Namespace) -> int:
    home = Path(args.home).expanduser() if args.home else Path.home()
    roots = get_candidate_roots(home)

    cfg_plugins: dict[str, Any] = {}
    if roots["config_json"].is_file():
        try:
            cfg = json.loads(roots["config_json"].read_text(encoding="utf-8"))
            if isinstance(cfg, dict) and isinstance(cfg.get("plugins"), dict):
                cfg_plugins = cfg["plugins"]
        except Exception as exc:
            print(f"WARN: failed to parse {roots['config_json']}: {exc}", file=sys.stderr)

    skills: list[dict[str, Any]] = []
    plugins: list[dict[str, Any]] = []
    stray_items: list[str] = []
    budget_entries: list[dict[str, Any]] = []
    seen_slugs: set[str] = set()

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
        if not root.is_dir():
            return 0
        count = 0
        for item in sorted(root.iterdir(), key=lambda p: p.name.lower()):
            if item.is_file():
                stray_items.append(str(item))
                continue
            if not item.is_dir():
                continue
            skill_md = item / "SKILL.md"
            if not skill_md.is_file():
                stray_items.append(str(item))
                continue
            raw = skill_md.read_text(encoding="utf-8", errors="replace")
            fm_name, fm_desc, _ = parse_frontmatter(raw)
            slug = make_slug(item.name, plugin_name)
            skills.append(
                {
                    "slug": slug,
                    "name": fm_name or item.name,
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
                    "frontmatter": text_metrics(fm_text),
                    "body": text_metrics(raw),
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
            if not pdir.is_dir():
                stray_items.append(str(pdir))
                continue
            pname = pdir.name
            plugin_dirs_on_disk.add(pname)
            p_cfg = cfg_plugins.get(pname, {}) if isinstance(cfg_plugins.get(pname), dict) else {}
            enabled = p_cfg.get("enabled", True) is not False

            if "installedFrom" in p_cfg:
                ownership = "MARKETPLACE"
            else:
                ownership = "OWNED"
                pj = pdir / "plugin.json"
                if pj.is_file():
                    try:
                        pmeta = json.loads(pj.read_text(encoding="utf-8"))
                        author = pmeta.get("author")
                        if isinstance(author, dict) and author.get("url"):
                            ownership = "THIRD_PARTY_LOCAL"
                    except Exception:
                        pass

            scount = scan_skills_root(pdir / "skills", ownership, enabled, pname)
            plugins.append(
                {
                    "name": pname,
                    "path": str(pdir),
                    "ownership": ownership,
                    "enabled": enabled,
                    "skill_count": scount,
                }
            )

    orphaned_keys = sorted(k for k in cfg_plugins.keys() if k not in plugin_dirs_on_disk)

    # Always-on global rules budget
    for key in ("gemini_md", "agents_md"):
        if roots[key].is_file():
            raw = roots[key].read_text(encoding="utf-8", errors="replace")
            budget_entries.append(
                {"slug": key, "kind": "always_on_rule", "ownership": "OWNED", "enabled": True, "frontmatter": text_metrics(raw), "body": text_metrics(raw)}
            )
    if roots["config_rules"].is_dir():
        for rf in sorted(roots["config_rules"].glob("*.md")):
            raw = rf.read_text(encoding="utf-8", errors="replace")
            budget_entries.append(
                {"slug": f"rule--{rf.stem}", "kind": "rule", "ownership": "OWNED", "enabled": True, "frontmatter": text_metrics(raw), "body": text_metrics(raw)}
            )

    inv = {
        "os": platform.system(),
        "roots_scanned": [str(p) for p in roots.values() if p.exists()],
        "skills": skills,
        "plugins": plugins,
        "stray_items": sorted(stray_items),
        "orphaned_config_keys": orphaned_keys,
    }

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(inv, indent=2), encoding="utf-8")

    if args.budget_out:
        enabled_fm_tokens = sum(e["frontmatter"]["est_tokens"] for e in budget_entries if e["enabled"])
        disabled_fm_tokens = sum(e["frontmatter"]["est_tokens"] for e in budget_entries if not e["enabled"])
        budget = {
            "formula": "est_tokens = ceil(chars / 4)",
            "enabled_loaded_est_tokens": enabled_fm_tokens,
            "disabled_latent_est_tokens": disabled_fm_tokens,
            "entries": budget_entries,
        }
        bpath = Path(args.budget_out)
        bpath.parent.mkdir(parents=True, exist_ok=True)
        bpath.write_text(json.dumps(budget, indent=2), encoding="utf-8")

    non_builtin = sum(1 for s in skills if s["ownership"] != "BUILTIN")
    print(f"Inventory written: {out_path} ({non_builtin} non-builtin skills, {len(skills) - non_builtin} builtins, {len(plugins)} plugins, {len(stray_items)} stray, {len(orphaned_keys)} orphaned keys)")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    audit_dir = Path(args.audit_dir)
    inv_path = audit_dir / "raw" / "inventory.json"
    tdd_dir = audit_dir / "tdd"
    if not inv_path.is_file():
        print(f"ERROR: missing inventory.json at {inv_path}", file=sys.stderr)
        return 2

    inv = json.loads(inv_path.read_text(encoding="utf-8"))
    expected = [s["slug"] for s in inv.get("skills", []) if s.get("ownership") != "BUILTIN"]
    errors: list[str] = []

    for slug in expected:
        fp = tdd_dir / f"{slug}.json"
        if not fp.is_file():
            errors.append(f"MISSING TDD checkpoint: {fp}")
            continue
        try:
            d = json.loads(fp.read_text(encoding="utf-8"))
        except Exception as exc:
            errors.append(f"INVALID JSON in {fp}: {exc}")
            continue

        if d.get("skill_type") not in VALID_SKILL_TYPES:
            errors.append(f"{slug}: invalid skill_type={d.get('skill_type')!r}")
        if d.get("exec_mode") not in VALID_EXEC_MODES:
            errors.append(f"{slug}: invalid exec_mode={d.get('exec_mode')!r}")
        if not isinstance(d.get("assertions"), list) or len(d["assertions"]) < 3:
            errors.append(f"{slug}: assertions must be a list of >= 3 items")
        if d.get("verdict") not in VALID_VERDICTS:
            errors.append(f"{slug}: invalid verdict={d.get('verdict')!r}")
        if not isinstance(d.get("pristine"), bool):
            errors.append(f"{slug}: pristine must be boolean")
        if d.get("disposition") not in VALID_DISPOSITIONS:
            errors.append(f"{slug}: invalid disposition={d.get('disposition')!r}")

        red = d.get("red") or {}
        if red.get("contaminated_count") != 0:
            errors.append(f"{slug}: red.contaminated_count must be 0 (got {red.get('contaminated_count')!r})")
        if red.get("attribution") not in VALID_ATTRIBUTIONS:
            errors.append(f"{slug}: invalid red.attribution={red.get('attribution')!r}")

        all_ids: list[str] = []
        for section in ("trigger_eval", "red", "green"):
            ids = (d.get(section) or {}).get("conversation_ids")
            if not isinstance(ids, list) or not ids:
                errors.append(f"{slug}: {section}.conversation_ids must be a non-empty list")
            else:
                all_ids.extend(str(x) for x in ids)
        if len(all_ids) != len(set(all_ids)):
            errors.append(f"{slug}: duplicate conversation_ids detected (reps must be fresh contexts)")

    result = {
        "status": "PASS" if not errors else "FAIL",
        "expected_non_builtin_skills": len(expected),
        "error_count": len(errors),
        "errors": errors,
    }
    print(json.dumps(result, indent=2))
    return 0 if not errors else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Deterministic helper for skill-plugin-audit.")
    sub = p.add_subparsers(dest="command", required=True)

    ps = sub.add_parser("snapshot", help="Hash audited roots or diff against a prior snapshot.")
    ps.add_argument("--out", required=True, help="Output JSON path.")
    ps.add_argument("--diff", help="Prior snapshot JSON to diff against.")
    ps.add_argument("--home", help="Override home directory (for testing).")
    ps.set_defaults(func=cmd_snapshot)

    pi = sub.add_parser("inventory", help="Discover skills, plugins, rules, stray items, and token budget.")
    pi.add_argument("--out", required=True, help="Output inventory.json path.")
    pi.add_argument("--budget-out", help="Optional output catalog_budget.json path.")
    pi.add_argument("--home", help="Override home directory (for testing).")
    pi.set_defaults(func=cmd_inventory)

    pv = sub.add_parser("verify", help="Run Phase 3 completeness gate and TDD schema validation.")
    pv.add_argument("--audit-dir", required=True, help="Audit output directory containing raw/ and tdd/.")
    pv.set_defaults(func=cmd_verify)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
