#!/usr/bin/env python3
"""Deterministic, zero-dependency stdlib CLI for skill-plugin-audit.

Subcommands:
  snapshot   Hash audited roots (or a single target) and diff against a prior snapshot.
  inventory  Discover skills, plugins, rules, configs, stray items, and token budget.
  lint       Run fast stdlib static checks (frontmatter, links, AST, PS 5.1 BOM, Unicode).
  verify     Run Phase 3 completeness gate and JSON schema validation on <AUDIT_DIR>.

Exit codes:
  0  Success / clean
  1  Integrity diff, lint errors, or completeness/schema verification failed
  2  Invalid arguments, ambiguous/missing target, or missing required inputs
"""

from __future__ import annotations

import argparse
import ast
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
VALID_DEPTHS = {"standard", "lite"}

INVISIBLE_CHARS_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")
MD_LINK_RE = re.compile(r"(?<!!)\[[^\]]+\]\(([^)]+)\)")
FENCED_CODE_RE = re.compile(r"```.*?```", flags=re.S)
INLINE_CODE_RE = re.compile(r"`[^`]*`")
UNPINNED_RUNNER_RE = re.compile(r"""\b(?:npx\s+-y\s+["']?(?!@?[\w./-]+@\d)|uvx\s+["']?(?![\w.-]+==))""")
INLINE_SECRET_RE = re.compile(r"(?:sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{30,}|AIza[0-9A-Za-z\-_]{35})")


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
        "agy_mcp_dir": home / ".gemini" / "antigravity" / "mcp",
    }


def is_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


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


def parse_target_spec(target: str) -> tuple[str, str]:
    if not target or ":" not in target:
        raise ValueError(f"Invalid --target {target!r}: expected 'plugin:<name>' or 'skill:<slug-or-name>' (raw paths are not allowed)")
    kind, ident = target.split(":", 1)
    kind = kind.strip().lower()
    ident = ident.strip()
    if kind not in ("plugin", "skill") or not ident or "/" in ident or "\\" in ident:
        raise ValueError(f"Invalid --target {target!r}: expected 'plugin:<name>' or 'skill:<slug-or-name>'")
    return kind, ident


def parse_frontmatter(text: str) -> tuple[str, str, int]:
    m = re.match(r"\A---\r?\n(.*?)\r?\n---(?:\r?\n)?", text, flags=re.S)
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


def _author_text(author: Any) -> str:
    if isinstance(author, str):
        return author.strip()
    if isinstance(author, dict):
        return " ".join(str(v).strip() for v in author.values() if v is not None and str(v).strip())
    return ""


def scan_inventory(home: Path, owners: list[str]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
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
    plugin_errors: list[dict[str, str]] = []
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
                    "frontmatter": text_metrics(fm_text),
                    "body": text_metrics(body_text),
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

            parse_err: str | None = None
            if "installedFrom" in p_cfg:
                ownership = "MARKETPLACE"
            else:
                ownership = "OWNED"
                pj = pdir / "plugin.json"
                if pj.is_file():
                    try:
                        pmeta = json.loads(pj.read_text(encoding="utf-8"))
                        if not isinstance(pmeta, dict):
                            raise ValueError("plugin.json root must be a JSON object")
                        atext = _author_text(pmeta.get("author"))
                        if atext:
                            alower = atext.lower()
                            if not any(o in alower for o in owners):
                                ownership = "THIRD_PARTY_LOCAL"
                    except Exception as exc:
                        ownership = "UNKNOWN"
                        parse_err = str(exc)
                        print(f"ERROR: malformed plugin.json in {pj}: {exc}", file=sys.stderr)
                        plugin_errors.append({"plugin": pname, "path": str(pj), "error": parse_err})

            scount = scan_skills_root(pdir / "skills", ownership, enabled, pname)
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
            m = text_metrics(raw)
            budget_entries.append(
                {"slug": key, "kind": "always_on_rule", "ownership": "OWNED", "enabled": True, "frontmatter": m, "body": m}
            )
    if roots["config_rules"].is_dir():
        for rf in sorted(roots["config_rules"].glob("*.md")):
            raw = rf.read_text(encoding="utf-8", errors="replace")
            m = text_metrics(raw)
            budget_entries.append(
                {"slug": f"rule--{rf.stem}", "kind": "conditional_rule", "ownership": "OWNED", "enabled": True, "frontmatter": m, "body": m}
            )

    if roots["agy_mcp_dir"].is_dir():
        for sdir in sorted(roots["agy_mcp_dir"].iterdir(), key=lambda p: p.name.lower()):
            if not sdir.is_dir():
                continue
            parts: list[str] = []
            tool_count = 0
            for tf in sorted(sdir.glob("*.json"), key=lambda p: p.name.lower()):
                parts.append(tf.read_text(encoding="utf-8", errors="replace"))
                tool_count += 1
            inst = sdir / "instructions.md"
            if inst.is_file():
                parts.append(inst.read_text(encoding="utf-8", errors="replace"))
            combined = "\n".join(parts)
            metrics = text_metrics(combined)
            budget_entries.append(
                {
                    "slug": f"mcp--{sdir.name}",
                    "kind": "mcp_schema",
                    "ownership": "OWNED",
                    "enabled": True,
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
    if kind == "plugin":
        matches = [p for p in inv["plugins"] if p["name"] == ident]
        if not matches:
            avail = [p["name"] for p in inv["plugins"]]
            raise LookupError(f"Plugin {ident!r} not found. Available: {avail}")
        plugin = matches[0]
        pskills = [s for s in inv["skills"] if s.get("plugin") == plugin["name"]]
        return {
            "kind": "plugin",
            "spec": f"plugin:{plugin['name']}",
            "root_path": Path(plugin["path"]),
            "plugin": plugin,
            "skills": pskills,
        }

    # kind == "skill": match by slug first, then exact name
    slug_matches = [s for s in inv["skills"] if s["slug"] == ident]
    if len(slug_matches) == 1:
        s = slug_matches[0]
        return {
            "kind": "skill",
            "spec": f"skill:{s['slug']}",
            "root_path": Path(s["path"]).parent,
            "plugin": None,
            "skills": [s],
        }
    name_matches = [s for s in inv["skills"] if s["name"] == ident or s.get("folder") == ident]
    if len(name_matches) == 1:
        s = name_matches[0]
        return {
            "kind": "skill",
            "spec": f"skill:{s['slug']}",
            "root_path": Path(s["path"]).parent,
            "plugin": None,
            "skills": [s],
        }
    if len(name_matches) > 1:
        cands = [s["slug"] for s in name_matches]
        raise LookupError(f"Ambiguous skill {ident!r}; disambiguate with slug: {cands}")
    raise LookupError(f"Skill {ident!r} not found in inventory")


def collect_hashes(roots: list[Path], target_label: str = "machine") -> dict[str, Any]:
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
        "target": target_label,
        "file_count": len(files),
        "files": files,
        "symlinks": symlinks,
        "skipped_dirs": sorted(skipped_dirs),
    }


def cmd_snapshot(args: argparse.Namespace) -> int:
    home = Path(args.home).expanduser() if args.home else Path.home()
    target_label = "machine"
    if args.target:
        inv, _ = scan_inventory(home, [])
        try:
            resolved = resolve_target(inv, args.target)
        except (ValueError, LookupError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        root_path: Path = resolved["root_path"]
        if is_link_or_junction(root_path):
            print(f"ERROR: target root {root_path} is a symlink/junction; refusing to hash 0 files", file=sys.stderr)
            return 2
        roots = [root_path]
        target_label = resolved["spec"]
    else:
        roots = list(get_candidate_roots(home).values())

    snap = collect_hashes(roots, target_label=target_label)

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(snap, indent=2, sort_keys=True), encoding="utf-8")

    if args.diff:
        pre_path = Path(args.diff)
        if not pre_path.is_file():
            print(f"ERROR: --diff file not found: {pre_path}", file=sys.stderr)
            return 2
        pre = json.loads(pre_path.read_text(encoding="utf-8"))
        pre_target = pre.get("target", "machine")
        if pre_target != snap["target"]:
            print(f"ERROR: snapshot target mismatch: pre={pre_target!r} vs post={snap['target']!r}", file=sys.stderr)
            return 2

        pre_files: dict[str, str] = pre.get("files", {})
        post_files: dict[str, str] = snap["files"]
        added = sorted(set(post_files) - set(pre_files))
        deleted = sorted(set(pre_files) - set(post_files))
        modified = sorted(k for k in set(pre_files) & set(post_files) if pre_files[k] != post_files[k])

        pre_links: dict[str, str] = pre.get("symlinks", {})
        post_links: dict[str, str] = snap["symlinks"]
        links_added = sorted(set(post_links) - set(pre_links))
        links_deleted = sorted(set(pre_links) - set(post_links))
        links_changed = sorted(k for k in set(pre_links) & set(post_links) if pre_links[k] != post_links[k])

        pre_skipped = set(pre.get("skipped_dirs", []))
        post_skipped = set(snap["skipped_dirs"])
        skipped_added = sorted(post_skipped - pre_skipped)
        skipped_deleted = sorted(pre_skipped - post_skipped)

        has_diff = any(
            (added, deleted, modified, links_added, links_deleted, links_changed, skipped_added, skipped_deleted)
        )
        report = {
            "status": "PASS" if not has_diff else "INTEGRITY_FAILED",
            "target": snap["target"],
            "added": added,
            "deleted": deleted,
            "modified": modified,
            "symlinks_added": links_added,
            "symlinks_deleted": links_deleted,
            "symlinks_changed": links_changed,
            "skipped_dirs_added": skipped_added,
            "skipped_dirs_deleted": skipped_deleted,
        }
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
    inv, budget_entries = scan_inventory(home, owners)

    if args.target:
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
        always_on_tokens = sum(e["frontmatter"]["est_tokens"] for e in budget_entries if e["kind"] == "always_on_rule")
        cond_rule_tokens = sum(e["frontmatter"]["est_tokens"] for e in budget_entries if e["kind"] == "conditional_rule")
        enabled_skill_tokens = sum(
            e["frontmatter"]["est_tokens"] for e in budget_entries if e["kind"] == "skill" and e["enabled"]
        )
        disabled_skill_tokens = sum(
            e["frontmatter"]["est_tokens"] for e in budget_entries if e["kind"] == "skill" and not e["enabled"]
        )
        mcp_schema_tokens = sum(e["frontmatter"]["est_tokens"] for e in budget_entries if e["kind"] == "mcp_schema")
        budget = {
            "formula": "est_tokens = ceil(chars / 4)",
            "always_on_rules_est_tokens": always_on_tokens,
            "conditional_rules_est_tokens": cond_rule_tokens,
            "enabled_skill_frontmatter_est_tokens": enabled_skill_tokens,
            "disabled_skill_frontmatter_est_tokens": disabled_skill_tokens,
            "mcp_schema_est_tokens": mcp_schema_tokens,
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
    return INLINE_CODE_RE.sub("", FENCED_CODE_RE.sub("", md_text))


VALUE_TAKING_FLAGS = {"-p", "--package", "--python", "--from", "--with", "--index-url", "--extra-index-url", "--prefix", "-c", "--cache-dir"}


def _first_pkg_arg(args: list[Any]) -> str | None:
    skip_next = False
    for a in args:
        if not isinstance(a, str):
            continue
        if skip_next:
            skip_next = False
            continue
        if a in VALUE_TAKING_FLAGS:
            skip_next = True
            continue
        if a.startswith("-"):
            continue
        return a
    return None


def _check_json_unpinned_runners(obj: Any) -> bool:
    if isinstance(obj, dict):
        cmd = obj.get("command")
        args = obj.get("args")
        if isinstance(cmd, str) and isinstance(args, list):
            c = Path(cmd).name.lower()
            pkg = _first_pkg_arg(args)
            if c in ("npx", "npx.cmd") and pkg:
                if not re.search(r"@\d", pkg):
                    return True
            if c in ("uvx", "uvx.exe") and pkg:
                if "==" not in pkg:
                    return True
        return any(_check_json_unpinned_runners(v) for v in obj.values())
    if isinstance(obj, list):
        return any(_check_json_unpinned_runners(v) for v in obj)
    return False


def _lint_file(fp: Path, findings: list[dict[str, str]], seen_files: set[Path]) -> None:
    resolved = fp.resolve()
    if resolved in seen_files or not fp.is_file() or is_link_or_junction(fp):
        return
    seen_files.add(resolved)
    ext = fp.suffix.lower()
    try:
        raw_bytes = fp.read_bytes()
    except OSError as exc:
        findings.append({"severity": "ERROR", "code": "READ_ERROR", "path": str(fp), "message": str(exc)})
        return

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

    if ext in {".md", ".py", ".ps1", ".js", ".mjs", ".ts", ".json", ".sh", ".yaml", ".yml"}:
        text_bytes = raw_bytes[3:] if raw_bytes.startswith(b"\xef\xbb\xbf") else raw_bytes
        text = text_bytes.decode("utf-8", errors="replace")
        if INVISIBLE_CHARS_RE.search(text):
            findings.append(
                {
                    "severity": "ERROR",
                    "code": "INVISIBLE_UNICODE",
                    "path": str(fp),
                    "message": "Invisible or bidi-control Unicode characters detected",
                }
            )
        if INLINE_SECRET_RE.search(text):
            findings.append(
                {
                    "severity": "ERROR",
                    "code": "INLINE_SECRET",
                    "path": str(fp),
                    "message": "Possible hardcoded secret/token pattern detected",
                }
            )
        if ext == ".json":
            unpinned = False
            try:
                parsed = json.loads(text)
                unpinned = _check_json_unpinned_runners(parsed)
            except Exception as exc:
                if fp.name != "plugin.json":
                    findings.append(
                        {
                            "severity": "ERROR",
                            "code": "MALFORMED_JSON",
                            "path": str(fp),
                            "message": f"Invalid JSON: {exc}",
                        }
                    )
            if not unpinned and UNPINNED_RUNNER_RE.search(text):
                unpinned = True
            if unpinned:
                findings.append(
                    {
                        "severity": "WARNING",
                        "code": "UNPINNED_RUNNER",
                        "path": str(fp),
                        "message": "Unpinned npx -y or uvx runner detected",
                    }
                )

    if ext == ".py":
        try:
            ast.parse(raw_bytes.decode("utf-8", errors="replace"), filename=str(fp))
        except SyntaxError as exc:
            findings.append(
                {
                    "severity": "ERROR",
                    "code": "PY_SYNTAX_ERROR",
                    "path": str(fp),
                    "message": f"Python syntax error at line {exc.lineno}: {exc.msg}",
                }
            )


def _lint_dir_files(root: Path, findings: list[dict[str, str]], seen_files: set[Path]) -> None:
    if not root.is_dir():
        return
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in sorted(dirnames) if d not in SKIP_DIRS and not is_link_or_junction(Path(dirpath) / d)]
        dp = Path(dirpath)
        for fn in sorted(filenames):
            _lint_file(dp / fn, findings, seen_files)


def cmd_lint(args: argparse.Namespace) -> int:
    if args.inventory:
        inv_path = Path(args.inventory)
        if not inv_path.is_file():
            print(f"ERROR: inventory file not found: {inv_path}", file=sys.stderr)
            return 2
        inv = json.loads(inv_path.read_text(encoding="utf-8"))
    else:
        home = Path(args.home).expanduser() if args.home else Path.home()
        inv, _ = scan_inventory(home, [])

    target_spec = args.target or inv.get("target", "machine")
    if target_spec and target_spec != "machine":
        try:
            resolved = resolve_target(inv, target_spec)
        except (ValueError, LookupError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        target_skills = resolved["skills"]
        target_plugins = [resolved["plugin"]] if resolved["plugin"] else []
    else:
        target_skills = [s for s in inv.get("skills", []) if s.get("ownership") != "BUILTIN"]
        target_plugins = inv.get("plugins", [])

    findings: list[dict[str, str]] = []

    target_plugin_names = {p["name"] for p in target_plugins}
    for perr in inv.get("plugin_errors", []):
        if perr["plugin"] in target_plugin_names:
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

        raw = skill_md.read_text(encoding="utf-8", errors="replace")
        fm_name, fm_desc, fm_len = parse_frontmatter(raw)
        body = raw[fm_len:]
        folder = skill_dir.name

        if not fm_name:
            findings.append({"severity": "ERROR", "code": "MISSING_FM_NAME", "path": str(skill_md), "message": "Missing frontmatter name"})
        elif fm_name != folder:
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
            if len(fm_name) + len(fm_desc) > 1024:
                findings.append(
                    {
                        "severity": "ERROR",
                        "code": "FM_COMBINED_TOO_LONG",
                        "path": str(skill_md),
                        "message": f"name + description is {len(fm_name) + len(fm_desc)} chars (> 1024)",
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

        cleaned = _strip_code_spans(body)
        for m in MD_LINK_RE.finditer(cleaned):
            href = m.group(1).strip().split()[0]
            if not href or href.startswith(("http://", "https://", "mailto:", "#", "file://")) or "<" in href or ">" in href:
                continue
            rel = href.split("#", 1)[0]
            if not rel:
                continue
            target_file = (skill_dir / rel).resolve()
            if not target_file.exists():
                findings.append(
                    {
                        "severity": "ERROR",
                        "code": "BROKEN_REL_LINK",
                        "path": str(skill_md),
                        "message": f"Broken relative link: {href}",
                    }
                )

        _lint_dir_files(skill_dir, findings, seen_files)

    for p in target_plugins:
        _lint_dir_files(Path(p["path"]), findings, seen_files)

    if target_spec == "machine":
        for root_str in inv.get("roots_scanned", []):
            rp = Path(root_str)
            if rp.is_file():
                _lint_file(rp, findings, seen_files)
            elif rp.is_dir() and rp.name in ("rules", "mcp"):
                _lint_dir_files(rp, findings, seen_files)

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
        "findings": findings,
    }
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print(json.dumps(report, indent=2))
    return 1 if failed else 0


def _verify_lite(audit_dir: Path) -> list[str]:
    errors: list[str] = []
    required = [
        audit_dir / "raw" / "inventory.json",
        audit_dir / "raw" / "catalog_budget.json",
        audit_dir / "raw" / "lint.json",
        audit_dir / "MASTER_AUDIT_REPORT.md",
        audit_dir / "audit_ledger.json",
    ]
    for req in required:
        if not req.is_file():
            errors.append(f"MISSING required lite artifact: {req}")

    ledger_path = audit_dir / "audit_ledger.json"
    if ledger_path.is_file():
        try:
            ledger = json.loads(ledger_path.read_text(encoding="utf-8"))
            if not isinstance(ledger, dict):
                errors.append("audit_ledger.json root must be a JSON object")
            else:
                if ledger.get("depth") != "lite":
                    errors.append(f"lite depth requires audit_ledger.json depth='lite' (got {ledger.get('depth')!r})")
                skills = ledger.get("skills")
                if not isinstance(skills, list):
                    errors.append("audit_ledger.json missing required 'skills' list")
                else:
                    for s in skills:
                        if isinstance(s, dict):
                            if s.get("pristine") is not None:
                                errors.append(f"lite depth requires pristine=null (skill={s.get('slug')!r}, got {s.get('pristine')!r})")
                            if str(s.get("certification", "")).upper() == "PRISTINE":
                                errors.append(f"lite depth cannot certify PRISTINE (skill={s.get('slug')!r})")
                findings = ledger.get("findings")
                if not isinstance(findings, list):
                    errors.append("audit_ledger.json missing required 'findings' list")
                elif findings and not (audit_dir / "REMEDIATION_PLAN.md").is_file():
                    errors.append("MISSING REMEDIATION_PLAN.md (audit_ledger.json has findings)")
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
            d = json.loads(cf.read_text(encoding="utf-8"))
        except Exception as exc:
            errors.append(f"INVALID JSON in {cf}: {exc}")
            continue
        if not isinstance(d, dict):
            errors.append(f"{cf.name}: checkpoint must be a JSON object")
            continue
        if d.get("status") != "DONE":
            errors.append(f"{cf.name}: status must be 'DONE' (got {d.get('status')!r})")
        sc = d.get("skills_completed")
        if not isinstance(sc, list):
            errors.append(f"{cf.name}: skills_completed must be a list")
        else:
            covered.update(str(x) for x in sc)
        fc = d.get("findings_count")
        if not isinstance(fc, dict):
            errors.append(f"{cf.name}: findings_count must be an object")

    missing = sorted(expected_slugs - covered)
    if missing:
        errors.append(f"checkpoints missing skills_completed coverage for: {missing}")
    return errors


def cmd_verify(args: argparse.Namespace) -> int:
    audit_dir = Path(args.audit_dir)
    inv_path = audit_dir / "raw" / "inventory.json"
    if not inv_path.is_file():
        print(f"ERROR: missing inventory.json at {inv_path}", file=sys.stderr)
        return 2

    inv = json.loads(inv_path.read_text(encoding="utf-8"))
    depth = args.depth
    target_spec = args.target or inv.get("target", "machine")

    if depth == "lite":
        errors = _verify_lite(audit_dir)
        result = {
            "status": "PASS" if not errors else "FAIL",
            "depth": "lite",
            "target": target_spec,
            "error_count": len(errors),
            "errors": errors,
        }
        print(json.dumps(result, indent=2))
        return 0 if not errors else 1

    # Standard depth
    if target_spec and target_spec != "machine":
        try:
            resolved = resolve_target(inv, target_spec)
        except (ValueError, LookupError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        if resolved["kind"] == "skill" and resolved["skills"][0].get("ownership") == "BUILTIN":
            print(f"ERROR: standard TDD verify does not apply to built-in skill {target_spec!r}", file=sys.stderr)
            return 2
        expected = [s["slug"] for s in resolved["skills"] if s.get("ownership") != "BUILTIN"]
    else:
        expected = [s["slug"] for s in inv.get("skills", []) if s.get("ownership") != "BUILTIN"]

    tdd_dir = audit_dir / "tdd"
    errors: list[str] = []
    global_ids: dict[str, str] = {}

    if target_spec == "machine" and tdd_dir.is_dir():
        expected_set = set(expected)
        for tf in sorted(tdd_dir.glob("*.json")):
            if tf.stem not in expected_set:
                errors.append(f"ORPHAN TDD checkpoint not in inventory: {tf.name}")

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

        has_high_crit = d.get("has_high_or_critical_finding", False)
        if not isinstance(has_high_crit, bool):
            errors.append(f"{slug}: has_high_or_critical_finding must be boolean")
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
                if not isinstance(cid, str) or not cid.strip():
                    errors.append(f"{slug}: trigger_eval.conversation_ids contains empty/non-string ID")
                else:
                    skill_ids.append(cid.strip())

        for arm_name, arm in (("red", red), ("green", green)):
            reps = arm.get("reps")
            passed = arm.get("passed")
            ids = arm.get("conversation_ids")
            if not is_int(reps) or reps < min_reps:
                errors.append(f"{slug}: {arm_name}.reps must be int >= {min_reps} (got {reps!r})")
            if not is_int(passed) or (is_int(reps) and not (0 <= passed <= reps)):
                errors.append(f"{slug}: {arm_name}.passed must be int in 0..reps (got {passed!r})")
            elif reps == 3 and passed in (1, 2):
                errors.append(f"{slug}: {arm_name} split result ({passed}/3) must escalate to >= 5 reps")
            if not isinstance(ids, list) or not ids:
                errors.append(f"{slug}: {arm_name}.conversation_ids must be a non-empty list")
            else:
                if is_int(reps) and len(ids) != reps:
                    errors.append(f"{slug}: {arm_name}.conversation_ids length ({len(ids)}) != reps ({reps})")
                for cid in ids:
                    if not isinstance(cid, str) or not cid.strip():
                        errors.append(f"{slug}: {arm_name}.conversation_ids contains empty/non-string ID")
                    else:
                        skill_ids.append(cid.strip())

        if len(skill_ids) != len(set(skill_ids)):
            errors.append(f"{slug}: duplicate conversation_ids detected within skill")
        for cid in set(skill_ids):
            if cid in global_ids:
                errors.append(f"{slug}: conversation_id {cid!r} reused from skill {global_ids[cid]!r}")
            else:
                global_ids[cid] = slug

        if d.get("pristine") is True:
            g_reps = green.get("reps")
            g_passed = green.get("passed")
            loopholes = green.get("loopholes")
            if has_high_crit is True:
                errors.append(f"{slug}: pristine=true requires has_high_or_critical_finding=false")
            if d.get("verdict") != "PASS_STRONG":
                errors.append(f"{slug}: pristine=true requires verdict='PASS_STRONG' (got {d.get('verdict')!r})")
            if tp != 2 or fp_val != 0:
                errors.append(f"{slug}: pristine=true requires trigger_eval tp=2, fp=0 (got tp={tp!r}, fp={fp_val!r})")
            if not isinstance(loopholes, list) or len(loopholes) != 0:
                errors.append(f"{slug}: pristine=true requires green.loopholes=[]")
            if is_int(g_reps) and is_int(g_passed):
                req_pass = math.ceil(0.8 * g_reps) if g_reps >= 5 else g_reps
                if g_passed < req_pass:
                    errors.append(f"{slug}: pristine=true requires green.passed >= {req_pass} for {g_reps} reps (got {g_passed})")

        # Shallow transcript presence check
        tr_dir = tdd_dir / slug
        if not tr_dir.is_dir():
            errors.append(f"{slug}: missing raw transcript directory {tr_dir}")
        else:
            non_empty_jsonl = [f for f in tr_dir.glob("*.jsonl") if f.is_file() and f.stat().st_size > 0]
            if not non_empty_jsonl:
                errors.append(f"{slug}: no non-empty .jsonl transcript files in {tr_dir}")

    if target_spec == "machine" and expected:
        errors.extend(_verify_checkpoints(audit_dir, set(expected)))

    result = {
        "status": "PASS" if not errors else "FAIL",
        "depth": "standard",
        "target": target_spec,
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
    pi.set_defaults(func=cmd_inventory)

    pl = sub.add_parser("lint", help="Run fast stdlib static checks on target skills/plugins.")
    pl.add_argument("--inventory", help="Existing inventory.json path (avoids rescanning).")
    pl.add_argument("--target", help="Optional target scope: 'plugin:<name>' or 'skill:<slug-or-name>'.")
    pl.add_argument("--out", help="Optional output JSON report path.")
    pl.add_argument("--strict", action="store_true", help="Exit 1 on warnings as well as errors.")
    pl.add_argument("--home", help="Override home directory (for testing).")
    pl.set_defaults(func=cmd_lint)

    pv = sub.add_parser("verify", help="Run Phase 3 completeness gate and schema validation.")
    pv.add_argument("--audit-dir", required=True, help="Audit output directory containing raw/ and tdd/.")
    pv.add_argument("--depth", choices=sorted(VALID_DEPTHS), default="standard", help="Audit depth (default: standard).")
    pv.add_argument("--target", help="Optional target scope override: 'plugin:<name>' or 'skill:<slug-or-name>'.")
    pv.set_defaults(func=cmd_verify)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
