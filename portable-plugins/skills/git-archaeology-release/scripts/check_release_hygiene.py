#!/usr/bin/env python3
"""Zero-dependency Git release-hygiene verifier (Python 3 stdlib only).

Exit codes:
  0 - All executed release-hygiene checks passed.
  1 - One or more release-hygiene checks failed.
  2 - Invalid arguments, missing path, non-git directory, bare repo, or unborn HEAD.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Sequence

# Official SemVer 2.0.0 regex from https://semver.org/
SEMVER_RE = re.compile(
    r"^(?P<major>0|[1-9]\d*)\.(?P<minor>0|[1-9]\d*)\.(?P<patch>0|[1-9]\d*)"
    r"(?:-(?P<prerelease>(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)"
    r"(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?"
    r"(?:\+(?P<buildmetadata>[0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$"
)

KEEP_A_CHANGELOG_SECTIONS = frozenset(
    {"Added", "Changed", "Deprecated", "Removed", "Fixed", "Security"}
)

IN_PROGRESS_GIT_MARKERS = (
    ("BISECT_LOG", "git bisect"),
    ("MERGE_HEAD", "git merge"),
    ("rebase-merge", "git rebase (merge)"),
    ("rebase-apply", "git rebase (apply)"),
    ("CHERRY_PICK_HEAD", "git cherry-pick"),
    ("REVERT_HEAD", "git revert"),
)


@dataclass
class CheckResult:
    name: str
    status: str  # PASS | FAIL | SKIP
    detail: str


class UsageOrEnvError(Exception):
    """Raised for invalid arguments, missing paths, or non-git directories (exit 2)."""


def run_git(repo: Path, args: Sequence[str], *, check: bool = False) -> subprocess.CompletedProcess[str]:
    cmd = ["git", "-C", str(repo), *args]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    except FileNotFoundError as exc:
        raise UsageOrEnvError("git executable not found on PATH") from exc
    if check and proc.returncode != 0:
        err = (proc.stderr or proc.stdout).strip()
        raise UsageOrEnvError(f"git {' '.join(args)} failed (exit {proc.returncode}): {err}")
    return proc


def validate_repo(repo_arg: str) -> tuple[Path, Path, str]:
    if not repo_arg or not repo_arg.strip():
        raise UsageOrEnvError("Repository path must not be empty.")
    repo_path = Path(repo_arg).expanduser().resolve()
    if not repo_path.exists():
        raise UsageOrEnvError(f"Path does not exist: {repo_path}")
    if not repo_path.is_dir():
        raise UsageOrEnvError(f"Path is not a directory: {repo_path}")

    inside = run_git(repo_path, ["rev-parse", "--is-inside-work-tree"])
    if inside.returncode != 0 or inside.stdout.strip() != "true":
        err = (inside.stderr or inside.stdout).strip() or "not a git work tree"
        raise UsageOrEnvError(f"Not a valid git working tree ({repo_path}): {err}")

    top = run_git(repo_path, ["rev-parse", "--show-toplevel"], check=True).stdout.strip()
    top_path = Path(top).resolve()

    head = run_git(top_path, ["rev-parse", "--verify", "HEAD"])
    if head.returncode != 0:
        raise UsageOrEnvError(f"Repository has no commits (unborn HEAD): {top_path}")
    return top_path, repo_path, head.stdout.strip()


def validate_tag_arg(tag: str) -> str:
    if not tag or tag != tag.strip() or any(ch.isspace() for ch in tag):
        raise UsageOrEnvError(f"Invalid --tag argument (empty or contains whitespace): {tag!r}")
    if tag.startswith("-"):
        raise UsageOrEnvError(f"Invalid --tag argument (starts with '-'): {tag!r}")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in tag):
        raise UsageOrEnvError(f"Invalid --tag argument (control characters): {tag!r}")
    return tag


def parse_semver_tag(tag: str, *, strict_no_v: bool) -> tuple[bool, str, str]:
    """Return (is_valid, normalized_version, note)."""
    if strict_no_v:
        version = tag
        has_v = False
    elif tag.startswith("v"):
        version = tag[1:]
        has_v = True
    else:
        version = tag
        has_v = False

    if SEMVER_RE.match(version):
        note = "v-prefixed SemVer 2.0.0" if has_v else "SemVer 2.0.0"
        return True, version, note
    if strict_no_v and tag.startswith("v") and SEMVER_RE.match(tag[1:]):
        return False, version, "leading 'v' disallowed by --strict-semver"
    return False, version, "does not match SemVer 2.0.0 (MAJOR.MINOR.PATCH[-pre][+build])"


def check_clean_tree(repo: Path) -> CheckResult:
    st = run_git(repo, ["status", "--porcelain=v1", "--untracked-files=all"], check=True)
    dirty_lines = [line for line in st.stdout.splitlines() if line.strip()]

    active_ops: list[str] = []
    for marker, label in IN_PROGRESS_GIT_MARKERS:
        gp = run_git(repo, ["rev-parse", "--git-path", marker], check=True).stdout.strip()
        marker_path = Path(gp)
        if not marker_path.is_absolute():
            marker_path = (repo / marker_path).resolve()
        if marker_path.exists():
            active_ops.append(label)

    problems: list[str] = []
    if dirty_lines:
        sample = ", ".join(dirty_lines[:5])
        extra = f" (+{len(dirty_lines) - 5} more)" if len(dirty_lines) > 5 else ""
        problems.append(f"{len(dirty_lines)} dirty/untracked path(s): {sample}{extra}")
    if active_ops:
        problems.append(f"in-progress git state: {', '.join(active_ops)}")

    if problems:
        return CheckResult("clean_working_tree", "FAIL", "; ".join(problems))
    return CheckResult("clean_working_tree", "PASS", "working tree clean; no active merge/rebase/bisect")


def lookup_tag(repo: Path, tag: str) -> tuple[str, str, str] | None:
    """Return (objecttype, objectname, peeled_commit) for refs/tags/<tag>, or None."""
    ref = f"refs/tags/{tag}"
    proc = run_git(
        repo,
        ["for-each-ref", "--format=%(objecttype)\t%(objectname)\t%(*objectname)", ref],
        check=True,
    )
    lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    if not lines:
        return None
    parts = lines[0].split("\t")
    if len(parts) < 3:
        parts.extend([""] * (3 - len(parts)))
    return parts[0], parts[1], parts[2]


def detect_target_tag(repo: Path) -> tuple[str | None, str]:
    """Auto-detect tag pointing at HEAD, else most recent reachable tag."""
    at_head = run_git(
        repo,
        [
            "for-each-ref",
            "--points-at=HEAD",
            "--sort=-v:refname",
            "--format=%(refname:short)",
            "refs/tags",
        ],
        check=True,
    )
    head_tags = [ln.strip() for ln in at_head.stdout.splitlines() if ln.strip()]
    if head_tags:
        return head_tags[0], "HEAD"

    latest = run_git(repo, ["describe", "--tags", "--abbrev=0", "HEAD"])
    if latest.returncode == 0 and latest.stdout.strip():
        return latest.stdout.strip(), "latest_reachable"
    return None, "none"


def check_tag(
    repo: Path,
    head_sha: str,
    explicit_tag: str | None,
    *,
    pre_tag: bool,
    strict_semver: bool,
    allow_non_head_tag: bool,
) -> tuple[str | None, str | None, list[CheckResult]]:
    """Validate SemVer format and annotated tag object type.

    Returns (resolved_tag_name, normalized_semver_or_none, results).
    """
    results: list[CheckResult] = []

    if pre_tag and not explicit_tag:
        raise UsageOrEnvError("--pre-tag requires --tag <TAG>.")

    if explicit_tag is not None:
        tag_name = explicit_tag
        source = "explicit"
    else:
        tag_name, source = detect_target_tag(repo)
        if tag_name is None:
            results.append(
                CheckResult(
                    "semver_tag",
                    "FAIL",
                    "no tags found in repository (pass --tag <TAG> [--pre-tag])",
                )
            )
            results.append(CheckResult("annotated_tag", "FAIL", "no tag available to inspect"))
            return None, None, results

    ok_semver, norm_ver, note = parse_semver_tag(tag_name, strict_no_v=strict_semver)
    if ok_semver:
        results.append(CheckResult("semver_tag", "PASS", f"{tag_name} ({note}, source={source})"))
    else:
        results.append(CheckResult("semver_tag", "FAIL", f"{tag_name}: {note}"))

    tag_info = lookup_tag(repo, tag_name)
    if pre_tag:
        if tag_info is not None:
            results.append(
                CheckResult(
                    "annotated_tag",
                    "FAIL",
                    f"tag '{tag_name}' already exists (objecttype={tag_info[0]}); cannot use --pre-tag",
                )
            )
        else:
            results.append(
                CheckResult(
                    "annotated_tag",
                    "PASS",
                    f"pre-tag mode: '{tag_name}' does not yet exist (create with: git tag -a {tag_name} -m \"Release {tag_name}\")",
                )
            )
        return tag_name, norm_ver if ok_semver else None, results

    if tag_info is None:
        results.append(
            CheckResult(
                "annotated_tag",
                "FAIL",
                f"tag 'refs/tags/{tag_name}' does not exist (use --pre-tag for dry-run before tagging)",
            )
        )
        return tag_name, norm_ver if ok_semver else None, results

    obj_type, obj_sha, peeled_sha = tag_info
    target_commit = peeled_sha or obj_sha
    if obj_type != "tag":
        results.append(
            CheckResult(
                "annotated_tag",
                "FAIL",
                f"'{tag_name}' is a lightweight tag (objecttype={obj_type}); release tags must be annotated (-a or -s)",
            )
        )
    elif not allow_non_head_tag and target_commit != head_sha:
        results.append(
            CheckResult(
                "annotated_tag",
                "FAIL",
                f"annotated tag '{tag_name}' points to {target_commit[:12]}, not HEAD {head_sha[:12]} (pass --allow-non-head-tag to allow)",
            )
        )
    else:
        results.append(
            CheckResult(
                "annotated_tag",
                "PASS",
                f"'{tag_name}' is annotated (tag={obj_sha[:12]}, commit={target_commit[:12]})",
            )
        )

    return tag_name, norm_ver if ok_semver else None, results


def check_commit_range(
    repo: Path, tag_name: str | None, *, pre_tag: bool
) -> tuple[CheckResult, dict[str, object]]:
    """Compute commit range since previous tag."""
    if pre_tag or tag_name is None or lookup_tag(repo, tag_name) is None:
        upper_ref = "HEAD"
        prev_proc = run_git(repo, ["describe", "--tags", "--abbrev=0", "HEAD"])
        prev_tag = prev_proc.stdout.strip() if prev_proc.returncode == 0 else None
    else:
        upper_ref = f"refs/tags/{tag_name}"
        # Look for previous reachable tag before the tagged commit's first parent.
        parent_check = run_git(repo, ["rev-parse", "--verify", f"{upper_ref}^{{commit}}^"])
        if parent_check.returncode == 0:
            prev_proc = run_git(repo, ["describe", "--tags", "--abbrev=0", f"{upper_ref}^{{commit}}^"])
            prev_tag = prev_proc.stdout.strip() if prev_proc.returncode == 0 else None
        else:
            prev_tag = None

    rev_range = f"{prev_tag}..{upper_ref}" if prev_tag else upper_ref
    log_proc = run_git(repo, ["log", "--format=%h %s", rev_range], check=True)
    commits = [ln for ln in log_proc.stdout.splitlines() if ln.strip()]

    meta: dict[str, object] = {
        "previous_tag": prev_tag,
        "upper_ref": upper_ref,
        "range": rev_range,
        "commit_count": len(commits),
        "commits": commits[:20],
    }

    if pre_tag and len(commits) == 0:
        return (
            CheckResult(
                "commit_range",
                "FAIL",
                f"0 commits in {rev_range}; nothing new to release since {prev_tag}",
            ),
            meta,
        )

    preview = "; ".join(commits[:3])
    more = f" (+{len(commits) - 3} more)" if len(commits) > 3 else ""
    detail = f"{len(commits)} commit(s) in {rev_range}" + (f": {preview}{more}" if commits else "")
    return CheckResult("commit_range", "PASS", detail), meta


def check_changelog(
    repo: Path,
    version: str | None,
    *,
    explicit_path: str | None,
    require_changelog: bool,
    disable_changelog: bool,
) -> CheckResult:
    if disable_changelog:
        return CheckResult("changelog", "SKIP", "disabled via --no-changelog")

    if explicit_path is not None:
        cl_path = Path(explicit_path).expanduser()
        if not cl_path.is_absolute():
            cl_path = (repo / cl_path).resolve()
        if not cl_path.is_file():
            raise UsageOrEnvError(f"Specified changelog file not found: {cl_path}")
    else:
        cl_path = repo / "CHANGELOG.md"
        if not cl_path.is_file():
            if require_changelog:
                return CheckResult("changelog", "FAIL", f"missing required changelog: {cl_path}")
            return CheckResult("changelog", "SKIP", "CHANGELOG.md not present")

    if not version:
        return CheckResult("changelog", "FAIL", "cannot match CHANGELOG.md section without a valid SemVer version")

    try:
        text = cl_path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        raise UsageOrEnvError(f"Failed to read changelog '{cl_path}' as UTF-8: {exc}") from exc
    lines = text.splitlines()

    # Match Keep a Changelog heading: ## [1.2.3] or ## [1.2.3] - 2026-12-26 (optional [YANKED])
    heading_re = re.compile(
        rf"^##\s+\[?v?{re.escape(version)}\]?(?:\s+-\s+\d{{4}}-\d{{2}}-\d{{2}})?(?:\s+\[YANKED\])?\s*$"
    )
    start_idx: int | None = None
    for idx, line in enumerate(lines):
        if heading_re.match(line.strip()):
            start_idx = idx
            break

    if start_idx is None:
        return CheckResult(
            "changelog",
            "FAIL",
            f"no '## [{version}]' release section found in {cl_path.name}",
        )

    content_lines: list[str] = []
    sub_headings: list[str] = []
    for line in lines[start_idx + 1 :]:
        if re.match(r"^##\s+", line):
            break
        stripped = line.strip()
        if stripped:
            m_sub = re.match(r"^###\s+(.+)$", stripped)
            if m_sub:
                sub_headings.append(m_sub.group(1).strip())
            elif not re.match(r"^\[[^\]]+\]:\s+\S+", stripped):
                content_lines.append(stripped)

    if not content_lines:
        return CheckResult(
            "changelog",
            "FAIL",
            f"section '## [{version}]' in {cl_path.name} has no entries under its headings",
        )

    unknown_subs = [s for s in sub_headings if s not in KEEP_A_CHANGELOG_SECTIONS]
    if unknown_subs:
        return CheckResult(
            "changelog",
            "FAIL",
            f"section '## [{version}]' has non-standard Keep a Changelog subsection(s): {', '.join(unknown_subs)}",
        )

    sub_note = f" ({', '.join(sub_headings)})" if sub_headings else ""
    return CheckResult("changelog", "PASS", f"found non-empty section '## [{version}]' in {cl_path.name}{sub_note}")


def check_ignore_revs(
    repo: Path,
    *,
    explicit_path: str | None,
    require_ignore_revs: bool,
    disable_ignore_revs: bool,
) -> CheckResult:
    if disable_ignore_revs:
        return CheckResult("blame_ignore_revs", "SKIP", "disabled via --no-ignore-revs")

    if explicit_path is not None:
        ir_path = Path(explicit_path).expanduser()
        if not ir_path.is_absolute():
            ir_path = (repo / ir_path).resolve()
        if not ir_path.is_file():
            raise UsageOrEnvError(f"Specified ignore-revs file not found: {ir_path}")
    else:
        ir_path = repo / ".git-blame-ignore-revs"
        if not ir_path.is_file():
            if require_ignore_revs:
                return CheckResult("blame_ignore_revs", "FAIL", f"missing required file: {ir_path}")
            return CheckResult("blame_ignore_revs", "SKIP", ".git-blame-ignore-revs not present")

    fmt_proc = run_git(repo, ["rev-parse", "--show-object-format"])
    obj_fmt = fmt_proc.stdout.strip() if fmt_proc.returncode == 0 else "sha1"
    expected_len = 64 if obj_fmt == "sha256" else 40
    hex_re = re.compile(rf"^[0-9a-fA-F]{{{expected_len}}}$")

    try:
        raw = ir_path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        raise UsageOrEnvError(f"Failed to read ignore-revs file '{ir_path}' as UTF-8: {exc}") from exc
    errors: list[str] = []
    seen: set[str] = set()
    valid_count = 0

    for lineno, raw_line in enumerate(raw.splitlines(), start=1):
        # Git fsck.skipList / ignore-revs-file ignores '#' comments and surrounding whitespace.
        content = raw_line.split("#", 1)[0].strip()
        if not content:
            continue
        if not hex_re.match(content):
            errors.append(
                f"line {lineno}: invalid full {obj_fmt} hash {content!r} (must be exactly {expected_len} hex chars)"
            )
            continue
        norm = content.lower()
        if norm in seen:
            errors.append(f"line {lineno}: duplicate commit hash {norm[:12]}")
            continue
        seen.add(norm)

        cat = run_git(repo, ["cat-file", "-t", norm])
        if cat.returncode != 0 or cat.stdout.strip() != "commit":
            kind = cat.stdout.strip() if cat.returncode == 0 else "missing"
            errors.append(f"line {lineno}: {norm[:12]} is not an existing commit object ({kind})")
            continue
        valid_count += 1

    if errors:
        sample = "; ".join(errors[:5])
        extra = f" (+{len(errors) - 5} more)" if len(errors) > 5 else ""
        return CheckResult("blame_ignore_revs", "FAIL", f"{ir_path.name}: {sample}{extra}")
    return CheckResult("blame_ignore_revs", "PASS", f"{ir_path.name}: {valid_count} valid full {obj_fmt} commit hash(es)")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Verify Git repository release-engineering hygiene (zero external dependencies)."
    )
    p.add_argument("repo", nargs="?", default=".", help="Path to Git repository (default: current directory).")
    p.add_argument("--tag", default=None, help="Release tag to validate (default: auto-detect tag at HEAD or latest).")
    p.add_argument(
        "--pre-tag",
        action="store_true",
        help="Validate before creating --tag (requires --tag; fails if tag already exists or 0 new commits).",
    )
    p.add_argument(
        "--strict-semver",
        action="store_true",
        help="Disallow leading 'v' prefix on tag names (enforce pure SemVer 2.0.0 string).",
    )
    p.add_argument(
        "--allow-non-head-tag",
        action="store_true",
        help="Allow an existing annotated tag that does not point directly at HEAD.",
    )
    p.add_argument("--changelog", default=None, help="Explicit path to CHANGELOG.md (fails if missing).")
    p.add_argument("--check-changelog", action="store_true", help="Require CHANGELOG.md in repo root.")
    p.add_argument("--no-changelog", action="store_true", help="Skip CHANGELOG.md check even if file exists.")
    p.add_argument("--ignore-revs", default=None, help="Explicit path to .git-blame-ignore-revs (fails if missing).")
    p.add_argument("--check-ignore-revs", action="store_true", help="Require .git-blame-ignore-revs in repo root.")
    p.add_argument("--no-ignore-revs", action="store_true", help="Skip .git-blame-ignore-revs check even if file exists.")
    p.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON report.")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.check_changelog and args.no_changelog:
            raise UsageOrEnvError("Cannot combine --check-changelog with --no-changelog.")
        if args.changelog and args.no_changelog:
            raise UsageOrEnvError("Cannot combine --changelog with --no-changelog.")
        if args.check_ignore_revs and args.no_ignore_revs:
            raise UsageOrEnvError("Cannot combine --check-ignore-revs with --no-ignore-revs.")
        if args.ignore_revs and args.no_ignore_revs:
            raise UsageOrEnvError("Cannot combine --ignore-revs with --no-ignore-revs.")
        if args.tag is not None:
            validate_tag_arg(args.tag)

        repo_root, _, head_sha = validate_repo(args.repo)
        results: list[CheckResult] = []
        results.append(check_clean_tree(repo_root))

        tag_name, norm_ver, tag_results = check_tag(
            repo_root,
            head_sha,
            args.tag,
            pre_tag=args.pre_tag,
            strict_semver=args.strict_semver,
            allow_non_head_tag=args.allow_non_head_tag,
        )
        results.extend(tag_results)

        range_res, range_meta = check_commit_range(repo_root, tag_name, pre_tag=args.pre_tag)
        results.append(range_res)

        results.append(
            check_changelog(
                repo_root,
                norm_ver,
                explicit_path=args.changelog,
                require_changelog=args.check_changelog,
                disable_changelog=args.no_changelog,
            )
        )
        results.append(
            check_ignore_revs(
                repo_root,
                explicit_path=args.ignore_revs,
                require_ignore_revs=args.check_ignore_revs,
                disable_ignore_revs=args.no_ignore_revs,
            )
        )
    except UsageOrEnvError as exc:
        if args.as_json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    failed = [r for r in results if r.status == "FAIL"]
    ok = len(failed) == 0

    if args.as_json:
        payload = {
            "ok": ok,
            "repo": str(repo_root),
            "head": head_sha,
            "tag": tag_name,
            "commit_range": range_meta,
            "checks": [asdict(r) for r in results],
        }
        print(json.dumps(payload, indent=2))
    else:
        print(f"Repo: {repo_root} (HEAD {head_sha[:12]})")
        for r in results:
            print(f"[{r.status:<4}] {r.name}: {r.detail}")
        summary = "PASS" if ok else f"FAIL ({len(failed)} failed check(s))"
        print(f"Result: {summary}")

    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
