#!/usr/bin/env python3
"""Validate a JSONL pre-training/SFT corpus before tokenization or packing.

Pure Python 3 standard library. Fails fast with non-zero exit code on invalid
inputs, malformed JSON, empty files, or breached thresholds under --strict.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import sys
from typing import Any, Dict, List

_WS_RE = re.compile(r"\s+")


def _percentile(sorted_vals: List[int], p: float) -> int:
    if not sorted_vals:
        return 0
    idx = int(math.ceil((p / 100.0) * len(sorted_vals))) - 1
    idx = max(0, min(idx, len(sorted_vals) - 1))
    return sorted_vals[idx]


def validate_corpus(
    input_jsonl: str,
    text_field: str = "text",
    seq_len: int = 4096,
    chars_per_token: float = 4.0,
    max_dup_rate: float = 0.05,
    min_chars: int = 20,
) -> Dict[str, Any]:
    if not os.path.isfile(input_jsonl):
        raise ValueError(f"Input file not found: {input_jsonl}")
    if seq_len <= 0:
        raise ValueError(f"--seq-len must be > 0, got {seq_len}")
    if chars_per_token <= 0:
        raise ValueError(f"--chars-per-token must be > 0, got {chars_per_token}")
    if min_chars < 0:
        raise ValueError(f"--min-chars must be >= 0, got {min_chars}")
    if not (0.0 <= max_dup_rate <= 1.0):
        raise ValueError(f"--max-dup-rate must be in [0, 1], got {max_dup_rate}")
    if not text_field:
        raise ValueError("--text-field must be non-empty")

    total_rows = 0
    empty_or_missing = 0
    short_rows = 0
    duplicate_rows = 0
    seen_hashes: set[str] = set()
    lengths: List[int] = []
    total_chars = 0

    with open(input_jsonl, "r", encoding="utf-8") as fh:
        for line_no, raw in enumerate(fh, start=1):
            stripped = raw.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON on line {line_no}: {exc}") from exc
            if not isinstance(obj, dict):
                raise ValueError(f"Expected JSON object on line {line_no}, got {type(obj).__name__}")

            total_rows += 1
            val = obj.get(text_field)
            if not isinstance(val, str) or not val.strip():
                empty_or_missing += 1
                lengths.append(0)
                continue

            char_len = len(val)
            lengths.append(char_len)
            total_chars += char_len
            if char_len < min_chars:
                short_rows += 1

            norm = _WS_RE.sub(" ", val.strip()).lower()
            digest = hashlib.sha256(norm.encode("utf-8")).hexdigest()
            if digest in seen_hashes:
                duplicate_rows += 1
            else:
                seen_hashes.add(digest)

    if total_rows == 0:
        raise ValueError(f"Input JSONL contains 0 records: {input_jsonl}")

    lengths.sort()
    dup_rate = duplicate_rows / total_rows
    empty_rate = empty_or_missing / total_rows
    est_tokens = total_chars / chars_per_token
    est_packed_seqs = est_tokens / seq_len

    issues: List[str] = []
    if empty_or_missing > 0:
        issues.append(f"{empty_or_missing} empty/missing '{text_field}' rows")
    if dup_rate > max_dup_rate:
        issues.append(f"exact dup rate {dup_rate:.4f} exceeds max {max_dup_rate:.4f}")
    if short_rows > 0:
        issues.append(f"{short_rows} rows shorter than --min-chars={min_chars}")

    return {
        "input_jsonl": input_jsonl,
        "text_field": text_field,
        "total_rows": total_rows,
        "empty_or_missing_rows": empty_or_missing,
        "empty_rate": round(empty_rate, 6),
        "short_rows": short_rows,
        "duplicate_rows": duplicate_rows,
        "exact_dup_rate": round(dup_rate, 6),
        "unique_nonempty_rows": len(seen_hashes),
        "total_chars": total_chars,
        "char_len": {
            "min": lengths[0],
            "p50": _percentile(lengths, 50),
            "p95": _percentile(lengths, 95),
            "max": lengths[-1],
        },
        "est_tokens": round(est_tokens, 1),
        "est_packed_seqs": round(est_packed_seqs, 2),
        "seq_len": seq_len,
        "chars_per_token": chars_per_token,
        "max_dup_rate": max_dup_rate,
        "min_chars": min_chars,
        "issues": issues,
        "pass": len(issues) == 0,
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Validate a JSONL corpus (schema, empty/short rows, exact dup rate, packing estimate)."
    )
    parser.add_argument("input_jsonl", help="Path to input JSONL file")
    parser.add_argument("--text-field", default="text", help="JSON field containing text (default: text)")
    parser.add_argument("--seq-len", type=int, default=4096, help="Target packed sequence length (default: 4096)")
    parser.add_argument("--chars-per-token", type=float, default=4.0, help="Chars/token heuristic (default: 4.0)")
    parser.add_argument("--max-dup-rate", type=float, default=0.05, help="Max allowed exact dup rate [0,1] (default: 0.05)")
    parser.add_argument("--min-chars", type=int, default=20, help="Minimum expected char length (default: 20)")
    parser.add_argument("--strict", action="store_true", help="Exit non-zero if any validation issue is found")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON output")
    return parser


def main(argv: List[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        report = validate_corpus(
            input_jsonl=args.input_jsonl,
            text_field=args.text_field,
            seq_len=args.seq_len,
            chars_per_token=args.chars_per_token,
            max_dup_rate=args.max_dup_rate,
            min_chars=args.min_chars,
        )
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        status = "PASS" if report["pass"] else "WARN"
        print(f"[{status}] {report['input_jsonl']}: {report['total_rows']} rows")
        print(
            f"  empty/missing={report['empty_or_missing_rows']}  "
            f"short(<{report['min_chars']})={report['short_rows']}  "
            f"exact_dups={report['duplicate_rows']} ({report['exact_dup_rate']*100:.2f}%)"
        )
        cl = report["char_len"]
        print(f"  char_len: min={cl['min']} p50={cl['p50']} p95={cl['p95']} max={cl['max']}")
        print(
            f"  est_tokens={report['est_tokens']:,.0f}  "
            f"est_packed_seqs(@{report['seq_len']})={report['est_packed_seqs']:,.2f}"
        )
        for issue in report["issues"]:
            print(f"  ISSUE: {issue}")

    if args.strict and not report["pass"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
