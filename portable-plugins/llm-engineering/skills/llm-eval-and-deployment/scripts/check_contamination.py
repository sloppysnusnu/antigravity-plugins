#!/usr/bin/env python3
"""Check normalized word n-gram contamination between train and eval JSONL files.

Pure Python 3 standard library. Fails fast with non-zero exit code on invalid
inputs, missing files, bad JSON, or contamination above --threshold under
--fail-on-contamination.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import defaultdict
from typing import Any, Dict, List, Tuple

_WORD_RE = re.compile(r"\w+", re.UNICODE)


def _tokenize_norm(text: str) -> List[str]:
    return _WORD_RE.findall(text.lower())


def _ngrams(tokens: List[str], n: int) -> List[Tuple[str, ...]]:
    if len(tokens) < n:
        return []
    return [tuple(tokens[i : i + n]) for i in range(len(tokens) - n + 1)]


def check_contamination(
    train_jsonl: str,
    eval_jsonl: str,
    train_field: str = "text",
    eval_field: str = "prompt",
    ngram: int = 13,
    threshold: float = 0.05,
    max_matches: int = 20,
) -> Dict[str, Any]:
    if not os.path.isfile(train_jsonl):
        raise ValueError(f"Train file not found: {train_jsonl}")
    if not os.path.isfile(eval_jsonl):
        raise ValueError(f"Eval file not found: {eval_jsonl}")
    if ngram <= 0:
        raise ValueError(f"--ngram must be > 0, got {ngram}")
    if not (0.0 <= threshold <= 1.0):
        raise ValueError(f"--threshold must be in [0, 1], got {threshold}")
    if max_matches < 0:
        raise ValueError(f"--max-matches must be >= 0, got {max_matches}")

    # Build lookup index: n-gram -> list of eval row indices
    gram_to_eval_idxs: Dict[Tuple[str, ...], List[int]] = defaultdict(list)
    eval_rows = 0
    eval_too_short = 0
    eval_missing_field = 0

    with open(eval_jsonl, "r", encoding="utf-8") as fh:
        for line_no, raw in enumerate(fh, start=1):
            stripped = raw.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON in eval line {line_no}: {exc}") from exc
            if not isinstance(obj, dict):
                raise ValueError(f"Expected JSON object in eval line {line_no}, got {type(obj).__name__}")

            idx = eval_rows
            eval_rows += 1
            if eval_field not in obj or not isinstance(obj[eval_field], str):
                eval_missing_field += 1
                continue
            val = obj[eval_field]
            toks = _tokenize_norm(val)
            if len(toks) < ngram:
                eval_too_short += 1
                continue
            for g in set(_ngrams(toks, ngram)):
                gram_to_eval_idxs[g].append(idx)

    if eval_rows == 0:
        raise ValueError(f"Eval JSONL contains 0 records: {eval_jsonl}")
    if eval_missing_field == eval_rows:
        raise ValueError(
            f"Field '{eval_field}' missing or non-string in all {eval_rows} eval records: {eval_jsonl}"
        )

    eval_match_counts: Dict[int, int] = defaultdict(int)
    train_rows = 0
    with open(train_jsonl, "r", encoding="utf-8") as fh:
        for line_no, raw in enumerate(fh, start=1):
            stripped = raw.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON in train line {line_no}: {exc}") from exc
            if not isinstance(obj, dict):
                raise ValueError(f"Expected JSON object in train line {line_no}, got {type(obj).__name__}")

            train_rows += 1
            val = obj.get(train_field)
            if not isinstance(val, str):
                continue
            toks = _tokenize_norm(val)
            if len(toks) < ngram:
                continue
            for g in set(_ngrams(toks, ngram)):
                idxs = gram_to_eval_idxs.get(g)
                if idxs:
                    for e_idx in idxs:
                        eval_match_counts[e_idx] += 1

    if train_rows == 0:
        raise ValueError(f"Train JSONL contains 0 records: {train_jsonl}")

    contaminated_count = len(eval_match_counts)
    rate = contaminated_count / eval_rows
    top_matches = [
        {"eval_index": e_idx, "matched_ngrams": cnt}
        for e_idx, cnt in sorted(eval_match_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:max_matches]
    ]

    return {
        "train_jsonl": train_jsonl,
        "eval_jsonl": eval_jsonl,
        "ngram": ngram,
        "threshold": threshold,
        "train_rows": train_rows,
        "eval_rows": eval_rows,
        "eval_too_short_for_ngram": eval_too_short,
        "contaminated_eval_rows": contaminated_count,
        "contamination_rate": round(rate, 6),
        "exceeds_threshold": rate > threshold,
        "top_matches": top_matches,
    }


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Detect normalized word n-gram contamination between train and eval JSONL files."
    )
    p.add_argument("--train", required=True, help="Path to train JSONL")
    p.add_argument("--eval", required=True, dest="eval_path", help="Path to eval JSONL")
    p.add_argument("--train-field", default="text")
    p.add_argument("--eval-field", default="prompt")
    p.add_argument("--ngram", type=int, default=13, help="N-gram word length (default: 13; Open-R1 uses 8)")
    p.add_argument("--threshold", type=float, default=0.05, help="Max allowed contamination rate [0,1]")
    p.add_argument("--max-matches", type=int, default=20)
    p.add_argument("--fail-on-contamination", action="store_true", help="Exit non-zero if rate > threshold")
    p.add_argument("--json", action="store_true")
    return p


def main(argv: List[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        res = check_contamination(
            train_jsonl=args.train,
            eval_jsonl=args.eval_path,
            train_field=args.train_field,
            eval_field=args.eval_field,
            ngram=args.ngram,
            threshold=args.threshold,
            max_matches=args.max_matches,
        )
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(res, indent=2))
    else:
        status = "CONTAMINATED" if res["exceeds_threshold"] else "PASS"
        print(
            f"[{status}] {res['contaminated_eval_rows']} / {res['eval_rows']} eval rows "
            f"({res['contamination_rate']*100:.2f}%) share {res['ngram']}-grams with train "
            f"(too_short={res['eval_too_short_for_ngram']})"
        )
        for m in res["top_matches"][:10]:
            print(f"  eval_index={m['eval_index']}  matched_ngrams={m['matched_ngrams']}")

    if args.fail_on_contamination and res["exceeds_threshold"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
