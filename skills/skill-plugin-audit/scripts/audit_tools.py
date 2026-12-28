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
import shlex
import sys
import urllib.parse
from pathlib import Path
from typing import Any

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

INVISIBLE_CHARS_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")
MD_LINK_RE = re.compile(r"(?<!!)\[[^\]]+\]\((<[^>]+>|[^)\s]+(?:\s+[^)]*)?)\)")
FENCED_CODE_RE = re.compile(
    r"(?m)^[ \t]{0,3}(?:(`{3,})[^\n]*\r?\n(?:.*?\r?\n)??[ \t]{0,3}\1`*|(~{3,})[^\n]*\r?\n(?:.*?\r?\n)??[ \t]{0,3}\2~*)[ \t]*(?:\r?\n|\Z)",
    flags=re.S,
)
INLINE_CODE_RE = re.compile(r"`[^`]*`")
HTML_COMMENT_RE = re.compile(r"<!--.*?-->", flags=re.S)
UNPINNED_RUNNER_RE = re.compile(r"""\b(?:npx\s+(?:-y|--yes)\s+["']?(?!@?[\w./-]+@\d)|uvx\s+["']?(?![\w.-]+==))""")
INLINE_SECRET_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:"
    r"sk-(?:proj-|ant-api\d*-)?[A-Za-z0-9_-]{20,}"
    r"|ghp_[A-Za-z0-9]{30,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|AIza[0-9A-Za-z\-_]{35}"
    r"|AKIA[0-9A-Z]{16}"
    r")"
)


def _has_inline_secret(text: str) -> bool:
    for m in INLINE_SECRET_RE.finditer(text):
        tok = m.group(0)
        if tok.startswith("sk-") and not tok.startswith(("sk-proj-", "sk-ant-api")):
            body = tok[3:]
            if not any(ch.isupper() or ch.isdigit() for ch in body):
                continue
        return True
    return False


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


def parse_target_spec(target: str) -> tuple[str, str]:
    if not target or ":" not in target:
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
}
_YAML_BLOCK_HEADER_RE = re.compile(r"(?:[>|][+-]?[1-9]?|[>|][1-9]?[+-]?)(?:\s+#.*)?")


def _strip_yaml_scalar(val: str) -> str:
    v = val.strip()
    if not v:
        return ""
    if v[0] == '"':
        out: list[str] = []
        i = 1
        n = len(v)
        while i < n:
            ch = v[i]
            if ch == "\\":
                if i + 1 < n:
                    nxt = v[i + 1]
                    out.append(_YAML_DOUBLE_ESCAPES.get(nxt, nxt))
                    i += 2
                    continue
                out.append("\\")
                i += 1
                continue
            if ch == '"':
                return "".join(out)
            out.append(ch)
            i += 1
        return "".join(out)
    if v[0] == "'":
        out = []
        i = 1
        n = len(v)
        while i < n:
            ch = v[i]
            if ch == "'":
                if i + 1 < n and v[i + 1] == "'":
                    out.append("'")
                    i += 2
                    continue
                return "".join(out)
            out.append(ch)
            i += 1
        return "".join(out)
    return re.sub(r"\s+#.*$", "", v).strip()


def parse_frontmatter(text: str) -> tuple[str, str, int]:
    m = re.match(r"\A---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|\Z)", text, flags=re.S)
    if not m:
        return "", "", 0
    fm = m.group(1)
    name_m = re.search(r"(?m)^name:[ \t]*(.+?)[ \t]*$", fm)
    name = _strip_yaml_scalar(name_m.group(1)) if name_m else ""

    desc = ""
    lines = fm.splitlines()
    for i, line in enumerate(lines):
        dm = re.match(r"^description:[ \t]*(.*)$", line)
        if dm:
            val = dm.group(1).strip()
            if val == "" or _YAML_BLOCK_HEADER_RE.fullmatch(val):
                parts: list[str] = []
                for nxt in lines[i + 1 :]:
                    if re.match(r"^[ \t]+\S", nxt):
                        parts.append(nxt.strip())
                    elif re.match(r"^\S", nxt):
                        break
                desc = " ".join(parts)
            else:
                parts = [_strip_yaml_scalar(val)]
                for nxt in lines[i + 1 :]:
                    if re.match(r"^[ \t]+\S", nxt):
                        parts.append(_strip_yaml_scalar(nxt))
                    elif re.match(r"^\S", nxt):
                        break
                desc = " ".join(p for p in parts if p)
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
                    "frontmatter": text_metrics(fm_text),
                    "body": text_metrics(body_text),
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
                    m = text_metrics(raw)
                    fm_m = re.match(r"\A---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|\Z)", raw, flags=re.S)
                    is_always_on = (
                        rf.name.upper() in ("AGENTS.MD", "GEMINI.MD")
                        or bool(fm_m and re.search(r"(?m)^trigger:[ \t]*always_on[ \t]*$", fm_m.group(1)))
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
            m = text_metrics(raw)
            budget_entries.append(
                {"slug": key, "kind": "always_on_rule", "ownership": "OWNED", "enabled": True, "frontmatter": m, "body": m}
            )
    if roots["config_rules"].is_dir() and not is_link_or_junction(roots["config_rules"]):
        for rf in sorted(roots["config_rules"].glob("*.md")):
            if is_link_or_junction(rf):
                continue
            raw = rf.read_text(encoding="utf-8-sig", errors="replace")
            m = text_metrics(raw)
            fm_m = re.match(r"\A---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|\Z)", raw, flags=re.S)
            is_always_on = bool(fm_m and re.search(r"(?m)^trigger:[ \t]*always_on[ \t]*$", fm_m.group(1)))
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
            metrics = text_metrics(combined)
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
            not isinstance(snap.get("files", {}), dict)
            or not isinstance(snap.get("symlinks", {}), dict)
            or not isinstance(snap.get("skipped_dirs", []), list)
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
    if args.target:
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
            "formula": "est_tokens = ceil(chars / 4)",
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


VALUE_TAKING_FLAGS = {"--python", "--with", "--index-url", "--extra-index-url", "--prefix", "-c", "--cache-dir"}
PKG_SPEC_FLAGS = {"-p", "--package", "--from"}


def _extract_pkg_spec(args: list[Any]) -> str | None:
    str_args = [a for a in args if isinstance(a, str)]
    for i, a in enumerate(str_args):
        if a in PKG_SPEC_FLAGS and i + 1 < len(str_args):
            return str_args[i + 1]
        for pf in ("--package=", "--from="):
            if a.startswith(pf):
                return a[len(pf) :]
    skip_next = False
    for a in str_args:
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


_SHELL_CMD_PREFIXES = {"&", ".", "call", "sudo", "env", "nohup", "time", "command", "exec"}
_SHELL_SEP_TOKENS = {";", "&&", "||", "|"}


def _unquote_shell_token(tok: str) -> str:
    if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in ("'", '"'):
        return tok[1:-1]
    return tok


def _has_unpinned_shell_runner(text: str) -> bool:
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("::") or re.match(r"(?i)^@?rem(?:\s|$)", stripped):
            continue
        try:
            lexer = shlex.shlex(stripped, posix=False, punctuation_chars=";&|")
            lexer.whitespace_split = True
            lexer.commenters = "#"
            tokens = list(lexer)
        except ValueError:
            tokens = stripped.split()

        segments: list[list[str]] = []
        cur: list[str] = []
        for tok in tokens:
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
            cmd_tok = _unquote_shell_token(seg[idx]).lstrip("@")
            cmd = re.split(r"[/\\]", cmd_tok)[-1].lower()
            rest = [_unquote_shell_token(a) for a in seg[idx + 1 :]]
            if cmd in ("npx", "npx.cmd"):
                if not any(a in ("-y", "--yes") for a in rest):
                    continue
                pkg = _extract_pkg_spec(rest)
                if pkg and not re.search(r"(?<!^)@\d", pkg):
                    return True
            elif cmd in ("uvx", "uvx.exe"):
                pkg = _extract_pkg_spec(rest)
                if pkg and "==" not in pkg:
                    return True
            elif cmd in _SHELL_WRAPPERS:
                if _check_runner_invocation(cmd, rest):
                    return True
    return False


_SHELL_WRAPPERS = {
    "cmd", "cmd.exe",
    "powershell", "powershell.exe",
    "pwsh", "pwsh.exe",
    "sh", "bash", "zsh",
}


def _find_shell_cmd_flag_index(shell_name: str, str_args: list[str]) -> int | None:
    if shell_name in ("cmd", "cmd.exe"):
        for i, a in enumerate(str_args):
            if a.lower() in ("/c", "/k"):
                return i
    elif shell_name in ("powershell", "powershell.exe", "pwsh", "pwsh.exe"):
        for i, a in enumerate(str_args):
            if a.lower() in ("-c", "-command", "/c", "/command"):
                return i
    elif shell_name in ("sh", "bash", "zsh"):
        for i, a in enumerate(str_args):
            if re.fullmatch(r"-[a-z]*c", a):
                return i
    return None


def _check_runner_invocation(cmd: str, args: list[Any], _depth: int = 0) -> bool:
    if _depth > 4:
        return False
    c = Path(cmd).name.lower()
    if c in ("npx", "npx.cmd"):
        pkg = _extract_pkg_spec(args)
        if pkg and not re.search(r"(?<!^)@\d", pkg):
            return True
        return False
    if c in ("uvx", "uvx.exe"):
        pkg = _extract_pkg_spec(args)
        if pkg and "==" not in pkg:
            return True
        return False
    if c in _SHELL_WRAPPERS:
        str_args = [a for a in args if isinstance(a, str)]
        flag_idx = _find_shell_cmd_flag_index(c, str_args)
        if flag_idx is None:
            return False
        tail = str_args[flag_idx + 1 :]
        if not tail:
            return False
        if len(tail) == 1:
            return _has_unpinned_shell_runner(tail[0])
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
            if _check_runner_invocation(seg_cmd, seg_rest, _depth + 1):
                return True
            if not seg_rest and any(ch.isspace() for ch in seg_cmd) and _has_unpinned_shell_runner(seg_cmd):
                return True
    return False


def _check_json_unpinned_runners(obj: Any) -> bool:
    if isinstance(obj, dict):
        cmd = obj.get("command")
        args = obj.get("args")
        if isinstance(cmd, str):
            if isinstance(args, list):
                if _check_runner_invocation(cmd, args):
                    return True
            elif args is None:
                if _has_unpinned_shell_runner(cmd):
                    return True
        return any(_check_json_unpinned_runners(v) for v in obj.values())
    if isinstance(obj, list):
        return any(_check_json_unpinned_runners(v) for v in obj)
    return False


def _lint_file(
    fp: Path,
    findings: list[dict[str, str]],
    seen_files: set[Path],
    reported_plugin_jsons: set[Path] | None = None,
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

    text_exts = {
        ".md", ".py", ".ps1", ".js", ".mjs", ".ts", ".json",
        ".sh", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".env", ".xml", ".bat", ".cmd", ".txt",
    }
    if ext in text_exts or fp.name == ".env":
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
        if _has_inline_secret(text):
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
            json_ok = False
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
                        "message": "Unpinned npx -y or uvx runner detected",
                    }
                )
        elif ext in {".sh", ".ps1", ".bat", ".cmd"} and _has_unpinned_shell_runner(text):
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
            ast.parse(raw_bytes, filename=str(fp))
        except SyntaxError as exc:
            findings.append(
                {
                    "severity": "ERROR",
                    "code": "PY_SYNTAX_ERROR",
                    "path": str(fp),
                    "message": f"Python syntax error at line {exc.lineno}: {exc.msg}",
                }
            )


def _lint_dir_files(
    root: Path,
    findings: list[dict[str, str]],
    seen_files: set[Path],
    reported_plugin_jsons: set[Path] | None = None,
) -> None:
    if is_link_or_junction(root) or not root.is_dir():
        return
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in sorted(dirnames) if d not in SKIP_DIRS and not is_link_or_junction(Path(dirpath) / d)]
        dp = Path(dirpath)
        for fn in sorted(filenames):
            _lint_file(dp / fn, findings, seen_files, reported_plugin_jsons)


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
        target_skills = [
            s
            for s in inv.get("skills", [])
            if s.get("ownership") != "BUILTIN" and (include_disabled or s.get("enabled", True))
        ]
        target_plugins = [
            p for p in inv.get("plugins", []) if include_disabled or p.get("enabled", True)
        ]

    findings: list[dict[str, str]] = []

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
        fm_name, fm_desc, fm_len = parse_frontmatter(raw)
        body = raw[fm_len:]
        folder = skill_dir.name
        is_top_level = bool(s.get("top_level")) or (bool(s.get("plugin")) and folder == "skills")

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
                if not href or href.startswith(("http://", "https://", "mailto:", "#", "file://")) or "<" in href or ">" in href:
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

        _lint_dir_files(lint_skill_dir, findings, seen_files, reported_plugin_jsons)

    for p in target_plugins:
        _lint_dir_files(Path(p["path"]), findings, seen_files, reported_plugin_jsons)

    if target_spec == "machine":
        for root_str in inv.get("roots_scanned", []):
            rp = Path(root_str)
            if rp.is_file():
                _lint_file(rp, findings, seen_files, reported_plugin_jsons)
            elif rp.is_dir() and (
                rp.name in ("rules", "mcp") or (rp.name == "plugins" and rp.parent.name == ".agents")
            ):
                _lint_dir_files(rp, findings, seen_files, reported_plugin_jsons)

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


def _validate_findings_list(findings: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(findings, list):
        return ["audit_ledger.json missing required 'findings' list"]
    for idx, f in enumerate(findings):
        if not isinstance(f, dict):
            errors.append(f"audit_ledger.json findings[{idx}] must be an object")
            continue
        for req_str in ("id", "target", "summary"):
            if not isinstance(f.get(req_str), str) or not f[req_str].strip():
                errors.append(f"audit_ledger.json findings[{idx}] missing non-empty '{req_str}'")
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
    for p in inv.get("plugins", []):
        if isinstance(p, dict) and p.get("name") and p.get("path"):
            plugin_dir_map[p["name"]] = Path(p["path"]).resolve()
    for s in inv.get("skills", []):
        if isinstance(s, dict) and s.get("slug") and s.get("path"):
            sdir = Path(s["path"]).resolve().parent
            skill_dir_map[s["slug"]] = sdir
            pname = s.get("plugin")
            skill_plugin_map[s["slug"]] = pname
            if pname:
                plugin_skill_dirs.setdefault(pname, []).append(sdir)
    return skill_dir_map, skill_plugin_map, plugin_dir_map, plugin_skill_dirs


def _load_lint_findings(lint_path: Path) -> tuple[list[Path], str | None]:
    if not lint_path.is_file() or lint_path.stat().st_size == 0:
        return [], f"MISSING or empty raw/lint.json: {lint_path}"
    try:
        lint_data = read_json_object(lint_path)
    except Exception as exc:
        return [], f"INVALID JSON in {lint_path}: {exc}"
    raw_findings = lint_data.get("findings")
    if not isinstance(raw_findings, list):
        return [], f"INVALID raw/lint.json ({lint_path}): 'findings' must be a list"
    paths: list[Path] = []
    for lf in raw_findings:
        if isinstance(lf, dict) and isinstance(lf.get("path"), str) and lf["path"].strip():
            paths.append(Path(lf["path"]).resolve())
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


def _finding_targets_skill(target: str, slug: str, plugin_name: str | None) -> bool:
    t = target.strip()
    if t in (slug, f"skill:{slug}"):
        return True
    if plugin_name and t in (plugin_name, f"plugin:{plugin_name}"):
        return True
    return False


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

    lint_path = audit_dir / "raw" / "lint.json"
    lint_finding_paths: list[Path] = []
    lint_error_msg: str | None = None
    if lint_path.is_file() and lint_path.stat().st_size > 0:
        lint_finding_paths, lint_error_msg = _load_lint_findings(lint_path)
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
                        for bf in blocking_findings:
                            if _finding_targets_skill(bf["target"], slug, pname):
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


def _verify_standard_deliverables(
    audit_dir: Path,
    target_spec: str,
    expected_slugs: set[str],
    tdd_results: dict[str, dict[str, Any]],
    skill_plugin_map: dict[str, str | None],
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
                    if pristine is True or cert == "PRISTINE":
                        pname = skill_plugin_map.get(slug)
                        for bf in blocking_findings:
                            if _finding_targets_skill(bf["target"], slug, pname):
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
    target_spec = args.target or inv.get("target", "machine")

    inv_maps = _build_inventory_maps(inv)

    if depth == "lite":
        if target_spec and target_spec != "machine":
            try:
                resolved = resolve_target(inv, target_spec)
            except (ValueError, LookupError) as exc:
                print(f"ERROR: {exc}", file=sys.stderr)
                return 2
            target_spec = resolved["spec"]
            lite_expected = {s["slug"] for s in resolved["skills"]}
        else:
            lite_expected = {
                s["slug"]
                for s in inv.get("skills", [])
                if s.get("ownership") != "BUILTIN" and (include_disabled or s.get("enabled", True))
            }
        errors = _verify_lite(audit_dir, target_spec, lite_expected, inv_maps=inv_maps)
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
    if target_spec and target_spec != "machine":
        try:
            resolved = resolve_target(inv, target_spec)
        except (ValueError, LookupError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        target_spec = resolved["spec"]
        if resolved["kind"] == "skill" and resolved["skills"][0].get("ownership") == "BUILTIN":
            print(f"ERROR: standard TDD verify does not apply to built-in skill {target_spec!r}", file=sys.stderr)
            return 2
        expected = [s["slug"] for s in resolved["skills"] if s.get("ownership") != "BUILTIN"]
    else:
        expected = [
            s["slug"]
            for s in inv.get("skills", [])
            if s.get("ownership") != "BUILTIN" and (include_disabled or s.get("enabled", True))
        ]

    skill_dir_map, skill_plugin_map, plugin_dir_map, plugin_skill_dirs = inv_maps

    errors: list[str] = []
    lint_path = audit_dir / "raw" / "lint.json"
    lint_finding_paths, lint_error_msg = _load_lint_findings(lint_path)
    if lint_error_msg:
        errors.append(lint_error_msg)

    tdd_dir = audit_dir / "tdd"
    global_ids: dict[str, str] = {}
    tdd_results: dict[str, dict[str, Any]] = {}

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
            if not isinstance(loopholes, list) or len(loopholes) != 0:
                errors.append(f"{slug}: pristine=true requires green.loopholes=[]")
            if is_int(g_reps) and is_int(g_passed):
                req_pass = math.ceil(0.8 * g_reps) if g_reps >= 5 else g_reps
                if g_passed < req_pass:
                    errors.append(f"{slug}: pristine=true requires green.passed >= {req_pass} for {g_reps} reps (got {g_passed})")
            if is_int(r_passed) and is_int(g_passed) and g_passed <= r_passed:
                errors.append(f"{slug}: pristine=true requires green.passed ({g_passed}) > red.passed ({r_passed})")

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
        errors.extend(_verify_standard_deliverables(audit_dir, target_spec, set(expected), tdd_results, skill_plugin_map))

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
    pi.set_defaults(func=cmd_inventory)

    pl = sub.add_parser("lint", help="Run fast stdlib static checks on target skills/plugins.")
    pl.add_argument("--inventory", help="Existing inventory.json path (avoids rescanning).")
    pl.add_argument("--target", help="Optional target scope: 'plugin:<name>' or 'skill:<slug-or-name>'.")
    pl.add_argument("--out", help="Optional output JSON report path.")
    pl.add_argument("--strict", action="store_true", help="Exit 1 on warnings as well as errors.")
    pl.add_argument("--include-disabled", action="store_true", help="Include disabled plugins and their skills on machine scope.")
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
    pv.set_defaults(func=cmd_verify)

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
