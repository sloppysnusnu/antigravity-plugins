#!/usr/bin/env python3
"""Zero-dependency CLI benchmark harness with statistical summary & regression gating.

Requires Python 3.10+ (verified on Python 3.15.2 stdlib only).

Exit codes:
  0: Completed successfully (and within regression threshold if --compare is used).
  1: Regression threshold breached during --compare.
  2: Invalid arguments, missing file/command, timeout, or non-zero command exit.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import math
import os
import platform
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
MAD_SCALE = 1.4826  # 1 / Phi^-1(0.75) for normal-distribution consistency
MOD_Z_THRESHOLD = 3.5  # Iglewicz & Hoaglin (1993) modified Z-score threshold
ALLOWED_METRICS = ("median", "p95", "mean", "min")


class BenchError(Exception):
    """Fail-fast error mapped to exit code 2."""


def percentile(sorted_values: list[float], p: float) -> float:
    """Linear-interpolation percentile (R-7 / inclusive) handling N >= 1."""
    if not sorted_values:
        raise ValueError("sorted_values must not be empty")
    if not (0.0 <= p <= 100.0):
        raise ValueError(f"percentile p must be in [0, 100], got {p}")
    n = len(sorted_values)
    if n == 1:
        return sorted_values[0]
    rank = (p / 100.0) * (n - 1)
    lo = math.floor(rank)
    hi = math.ceil(rank)
    if lo == hi:
        return sorted_values[lo]
    frac = rank - lo
    return sorted_values[lo] + frac * (sorted_values[hi] - sorted_values[lo])


def detect_outliers(samples: list[float], median_val: float, q1: float, q3: float) -> dict[str, Any]:
    """Flag statistical outliers via modified Z-score (MAD), with Tukey IQR fallback if MAD == 0."""
    n = len(samples)
    if n < 3:
        return {"method": "none", "count": 0, "indices": [], "mad_ms": 0.0}

    abs_devs = [abs(x - median_val) for x in samples]
    mad = statistics.median(abs_devs)
    if mad > 0.0:
        indices = [
            idx
            for idx, x in enumerate(samples)
            if abs((x - median_val) / (MAD_SCALE * mad)) > MOD_Z_THRESHOLD
        ]
        return {
            "method": "modified_z_mad",
            "threshold": MOD_Z_THRESHOLD,
            "count": len(indices),
            "indices": indices,
            "mad_ms": mad,
        }

    iqr = q3 - q1
    if iqr > 0.0:
        lo_fence = q1 - 1.5 * iqr
        hi_fence = q3 + 1.5 * iqr
        indices = [idx for idx, x in enumerate(samples) if x < lo_fence or x > hi_fence]
        return {
            "method": "tukey_iqr",
            "threshold": 1.5,
            "count": len(indices),
            "indices": indices,
            "mad_ms": 0.0,
        }

    return {"method": "modified_z_mad", "threshold": MOD_Z_THRESHOLD, "count": 0, "indices": [], "mad_ms": 0.0}


def compute_stats(samples_ms: list[float]) -> dict[str, Any]:
    """Compute robust + classic summary statistics in milliseconds."""
    if not samples_ms:
        raise BenchError("Cannot compute statistics on zero samples.")
    ordered = sorted(samples_ms)
    q1 = percentile(ordered, 25.0)
    med = percentile(ordered, 50.0)
    q3 = percentile(ordered, 75.0)
    p95 = percentile(ordered, 95.0)
    mean = statistics.fmean(ordered)
    stddev = statistics.stdev(ordered) if len(ordered) >= 2 else 0.0
    iqr = q3 - q1
    outliers = detect_outliers(samples_ms, med, q1, q3)
    return {
        "n": len(samples_ms),
        "min_ms": ordered[0],
        "q1_ms": q1,
        "median_ms": med,
        "q3_ms": q3,
        "p95_ms": p95,
        "max_ms": ordered[-1],
        "mean_ms": mean,
        "stddev_ms": stddev,
        "iqr_ms": iqr,
        "outliers": outliers,
    }


def run_once(
    cmd: list[str] | str,
    *,
    use_shell: bool,
    cwd: str | None,
    timeout: float | None,
    allow_nonzero: bool,
    phase: str,
    iteration: int,
) -> float:
    """Execute command once and return wall-clock duration in milliseconds."""
    start_ns = time.perf_counter_ns()
    try:
        proc = subprocess.run(
            cmd,
            shell=use_shell,
            cwd=cwd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            timeout=timeout,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    except FileNotFoundError as exc:
        raise BenchError(f"Command executable not found ({phase} #{iteration}): {exc}") from exc
    except PermissionError as exc:
        raise BenchError(f"Command not executable ({phase} #{iteration}): {exc}") from exc
    except subprocess.TimeoutExpired as exc:
        raise BenchError(f"Command timed out after {timeout}s ({phase} #{iteration}).") from exc
    except OSError as exc:
        raise BenchError(f"OS error running command ({phase} #{iteration}): {exc}") from exc

    elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
    if proc.returncode != 0 and not allow_nonzero:
        err_snip = (proc.stderr or "").strip().splitlines()
        tail = " | ".join(err_snip[-3:]) if err_snip else "(no stderr)"
        raise BenchError(
            f"Command failed with exit code {proc.returncode} during {phase} #{iteration}. "
            f"Use --allow-nonzero to override. Stderr: {tail}"
        )
    return elapsed_ms


def load_baseline(path: Path, metric_key: str) -> dict[str, Any]:
    """Load and strictly validate a baseline JSON file."""
    if not path.exists():
        raise BenchError(f"Baseline file does not exist: {path}")
    if not path.is_file():
        raise BenchError(f"Baseline path is not a file: {path}")
    try:
        raw = path.read_text(encoding="utf-8-sig")
        data = json.loads(raw)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BenchError(f"Failed to read/parse baseline JSON '{path}': {exc}") from exc

    if not isinstance(data, dict) or not isinstance(data.get("stats"), dict):
        raise BenchError(f"Invalid baseline JSON schema in '{path}': missing 'stats' object.")
    val = data["stats"].get(metric_key)
    if not isinstance(val, (int, float)) or isinstance(val, bool) or not math.isfinite(val) or val < 0:
        raise BenchError(
            f"Invalid baseline metric '{metric_key}' in '{path}': expected finite non-negative number, got {val!r}."
        )
    return data


def compare_against_baseline(
    baseline: dict[str, Any],
    candidate_stats: dict[str, Any],
    metric: str,
    max_regression_pct: float,
) -> dict[str, Any]:
    """Compare candidate metric against baseline and evaluate regression threshold."""
    metric_key = f"{metric}_ms"
    base_val = float(baseline["stats"][metric_key])
    cand_val = float(candidate_stats[metric_key])
    delta_ms = cand_val - base_val
    if base_val == 0.0:
        delta_pct = 0.0 if cand_val == 0.0 else float("inf")
        regressed = cand_val > 0.0
    else:
        delta_pct = (delta_ms / base_val) * 100.0
        regressed = delta_pct > max_regression_pct

    base_iqr = float(baseline["stats"].get("iqr_ms", 0.0))
    cand_iqr = float(candidate_stats.get("iqr_ms", 0.0))
    noisy = abs(delta_ms) < max(base_iqr, cand_iqr) and max(base_iqr, cand_iqr) > 0.0

    return {
        "metric": metric,
        "baseline_ms": base_val,
        "candidate_ms": cand_val,
        "delta_ms": delta_ms,
        "delta_pct": None if math.isinf(delta_pct) else delta_pct,
        "max_regression_pct": max_regression_pct,
        "regressed": regressed,
        "within_iqr_noise": noisy,
        "verdict": "FAIL" if regressed else "PASS",
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bench_cmd.py",
        description="Run a command with warmup + N measured runs, compute robust stats, and optionally gate regressions against a JSON baseline.",
    )
    parser.add_argument("--warmup", type=int, default=3, help="Warmup runs discarded before timing (default: 3, must be >= 0).")
    parser.add_argument("--runs", type=int, default=10, help="Measured runs (default: 10, must be >= 1).")
    parser.add_argument("--shell", action="store_true", help="Run a single command string via system shell (off by default).")
    parser.add_argument("--cwd", type=str, default=None, help="Working directory for the benchmarked command.")
    parser.add_argument("--timeout", type=float, default=None, help="Per-run timeout in seconds (must be > 0).")
    parser.add_argument("--allow-nonzero", action="store_true", help="Do not fail if the benchmarked command returns a non-zero exit code.")
    parser.add_argument("--save-json", type=str, default=None, help="Write full benchmark report JSON to this path.")
    parser.add_argument("--compare", type=str, default=None, help="Path to baseline JSON report for regression gating.")
    parser.add_argument("--metric", choices=ALLOWED_METRICS, default="median", help="Metric to compare against baseline (default: median).")
    parser.add_argument("--max-regression-pct", type=float, default=5.0, help="Max allowed slowdown %% before failing with exit code 1 (default: 5.0, must be >= 0).")
    parser.add_argument("--json", dest="emit_json", action="store_true", help="Print full JSON report to stdout instead of human-readable summary.")
    parser.add_argument("command", nargs=argparse.REMAINDER, help="Command to benchmark (prefix with -- to separate flags).")
    return parser


def parse_and_validate(argv: list[str]) -> tuple[argparse.Namespace, list[str] | str]:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.warmup < 0:
        raise BenchError(f"--warmup must be >= 0, got {args.warmup}.")
    if args.runs < 1:
        raise BenchError(f"--runs must be >= 1, got {args.runs}.")
    if args.max_regression_pct < 0 or not math.isfinite(args.max_regression_pct):
        raise BenchError(f"--max-regression-pct must be a finite number >= 0, got {args.max_regression_pct}.")
    if args.timeout is not None and (args.timeout <= 0 or not math.isfinite(args.timeout)):
        raise BenchError(f"--timeout must be a finite number > 0, got {args.timeout}.")
    if args.cwd is not None:
        cwd_path = Path(args.cwd)
        if not cwd_path.exists() or not cwd_path.is_dir():
            raise BenchError(f"--cwd does not exist or is not a directory: {args.cwd}")

    cmd_tokens = list(args.command)
    if cmd_tokens and cmd_tokens[0] == "--":
        cmd_tokens = cmd_tokens[1:]
    if not cmd_tokens:
        raise BenchError("No command provided. Pass the command after '--', e.g.: bench_cmd.py --runs 10 -- python script.py")

    if args.shell:
        if len(cmd_tokens) != 1 or not cmd_tokens[0].strip():
            raise BenchError("--shell requires a single non-empty command string after '--'.")
        cmd: list[str] | str = cmd_tokens[0]
    else:
        if not cmd_tokens[0].strip():
            raise BenchError("Command executable token cannot be empty.")
        cmd = cmd_tokens

    return args, cmd


def format_report(report: dict[str, Any]) -> str:
    s = report["stats"]
    out = s["outliers"]
    lines = [
        f"Command: {report['command']}",
        f"Runs: {s['n']} measured (warmup: {report['config']['warmup']})",
        f"  min:    {s['min_ms']:10.3f} ms",
        f"  q1:     {s['q1_ms']:10.3f} ms",
        f"  median: {s['median_ms']:10.3f} ms",
        f"  p95:    {s['p95_ms']:10.3f} ms",
        f"  max:    {s['max_ms']:10.3f} ms",
        f"  mean:   {s['mean_ms']:10.3f} ms (stddev: {s['stddev_ms']:.3f} ms)",
        f"  IQR:    {s['iqr_ms']:10.3f} ms (MAD: {out['mad_ms']:.3f} ms)",
    ]
    if out["count"] > 0:
        lines.append(
            f"  WARNING: {out['count']} outlier(s) detected via {out['method']} "
            f"(indices: {out['indices']}); check background load/throttling."
        )
    if "comparison" in report:
        c = report["comparison"]
        pct_str = "inf%" if c["delta_pct"] is None else f"{c['delta_pct']:+.2f}%"
        lines.append(
            f"Compare ({c['metric']}): baseline={c['baseline_ms']:.3f} ms, "
            f"candidate={c['candidate_ms']:.3f} ms, delta={c['delta_ms']:+.3f} ms ({pct_str}), "
            f"threshold=+{c['max_regression_pct']:.2f}% -> {c['verdict']}"
        )
        if c["within_iqr_noise"]:
            lines.append("  NOTE: |delta| is smaller than max(baseline IQR, candidate IQR); delta may be within noise.")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    try:
        args, cmd = parse_and_validate(sys.argv[1:] if argv is None else argv)

        baseline_data: dict[str, Any] | None = None
        if args.compare is not None:
            # Fail fast BEFORE spending time running benchmarks if baseline is missing/invalid.
            baseline_data = load_baseline(Path(args.compare), f"{args.metric}_ms")

        for i in range(1, args.warmup + 1):
            run_once(
                cmd,
                use_shell=args.shell,
                cwd=args.cwd,
                timeout=args.timeout,
                allow_nonzero=args.allow_nonzero,
                phase="warmup",
                iteration=i,
            )

        samples_ms: list[float] = []
        for i in range(1, args.runs + 1):
            elapsed = run_once(
                cmd,
                use_shell=args.shell,
                cwd=args.cwd,
                timeout=args.timeout,
                allow_nonzero=args.allow_nonzero,
                phase="measured",
                iteration=i,
            )
            samples_ms.append(elapsed)

        stats = compute_stats(samples_ms)
        report: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
            "platform": platform.platform(),
            "python_version": platform.python_version(),
            "command": cmd,
            "config": {
                "warmup": args.warmup,
                "runs": args.runs,
                "shell": args.shell,
                "cwd": os.path.abspath(args.cwd) if args.cwd else os.getcwd(),
                "timeout": args.timeout,
                "allow_nonzero": args.allow_nonzero,
            },
            "samples_ms": samples_ms,
            "stats": stats,
        }

        exit_code = 0
        if baseline_data is not None:
            comp = compare_against_baseline(
                baseline_data,
                stats,
                args.metric,
                args.max_regression_pct,
            )
            report["comparison"] = comp
            if comp["regressed"]:
                exit_code = 1

        if args.save_json is not None:
            out_path = Path(args.save_json)
            try:
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
            except OSError as exc:
                raise BenchError(f"Failed to write --save-json '{out_path}': {exc}") from exc

        if args.emit_json:
            print(json.dumps(report, indent=2))
        else:
            print(format_report(report))

        return exit_code

    except BenchError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
