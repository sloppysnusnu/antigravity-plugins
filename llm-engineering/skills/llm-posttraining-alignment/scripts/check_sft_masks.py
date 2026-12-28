#!/usr/bin/env python3
"""Audit SFT conversational JSONL datasets for assistant-only loss masking risks.

Pure Python 3 standard library. Fails fast with non-zero exit code on invalid
inputs, bad JSON, empty files, or violations under --strict.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Dict, List

VALID_ROLES = {"system", "user", "assistant", "tool"}


def check_sft_masks(
    dataset_jsonl: str,
    messages_field: str = "messages",
    max_seq_len: int = 4096,
    chars_per_token: float = 4.0,
    forbid_eos_in_content: str | None = None,
) -> Dict[str, Any]:
    if not os.path.isfile(dataset_jsonl):
        raise ValueError(f"Input file not found: {dataset_jsonl}")
    if max_seq_len <= 0:
        raise ValueError(f"--max-seq-len must be > 0, got {max_seq_len}")
    if chars_per_token <= 0:
        raise ValueError(f"--chars-per-token must be > 0, got {chars_per_token}")
    if not messages_field:
        raise ValueError("--messages-field must be non-empty")

    total_rows = 0
    invalid_schema_rows = 0
    zero_assistant_rows = 0
    empty_assistant_rows = 0
    misplaced_system_rows = 0
    consecutive_role_rows = 0
    truncated_assistant_rows = 0
    forbidden_eos_rows = 0
    total_est_tokens = 0.0
    assistant_est_tokens = 0.0

    with open(dataset_jsonl, "r", encoding="utf-8") as fh:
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
            msgs = obj.get(messages_field)
            if not isinstance(msgs, list) or len(msgs) == 0:
                invalid_schema_rows += 1
                continue

            has_assistant = False
            has_nonempty_assistant = False
            has_empty_assistant = False
            has_misplaced_system = False
            has_consecutive_dup = False
            has_forbidden_eos = False
            schema_bad = False

            prev_role: str | None = None
            cum_tokens = 0.0
            row_assistant_kept = 0.0

            for idx, m in enumerate(msgs):
                if not isinstance(m, dict):
                    schema_bad = True
                    break
                role = m.get("role")
                content = m.get("content")
                if role not in VALID_ROLES or not isinstance(content, str):
                    schema_bad = True
                    break
                if idx > 0 and role == "system":
                    has_misplaced_system = True
                if prev_role in {"user", "assistant"} and role == prev_role:
                    has_consecutive_dup = True
                if forbid_eos_in_content and forbid_eos_in_content in content:
                    has_forbidden_eos = True

                est_tok = len(content) / chars_per_token
                total_est_tokens += est_tok

                if role == "assistant":
                    has_assistant = True
                    if not content.strip():
                        has_empty_assistant = True
                    else:
                        has_nonempty_assistant = True
                        assistant_est_tokens += est_tok
                        if cum_tokens < max_seq_len:
                            kept = min(est_tok, max_seq_len - cum_tokens)
                            row_assistant_kept += kept

                cum_tokens += est_tok
                prev_role = role

            if schema_bad:
                invalid_schema_rows += 1
                continue
            if not has_assistant:
                zero_assistant_rows += 1
            elif has_nonempty_assistant and row_assistant_kept <= 0.0:
                truncated_assistant_rows += 1
            if has_empty_assistant:
                empty_assistant_rows += 1
            if has_misplaced_system:
                misplaced_system_rows += 1
            if has_consecutive_dup:
                consecutive_role_rows += 1
            if has_forbidden_eos:
                forbidden_eos_rows += 1

    if total_rows == 0:
        raise ValueError(f"Input JSONL contains 0 records: {dataset_jsonl}")

    assistant_ratio = (assistant_est_tokens / total_est_tokens) if total_est_tokens > 0 else 0.0

    issues: List[str] = []
    if invalid_schema_rows:
        issues.append(f"{invalid_schema_rows} rows with invalid/missing '{messages_field}' schema")
    if zero_assistant_rows:
        issues.append(f"{zero_assistant_rows} rows with 0 assistant turns")
    if empty_assistant_rows:
        issues.append(f"{empty_assistant_rows} rows with empty assistant content")
    if misplaced_system_rows:
        issues.append(f"{misplaced_system_rows} rows with system role at index > 0")
    if consecutive_role_rows:
        issues.append(f"{consecutive_role_rows} rows with consecutive duplicate user/assistant roles")
    if truncated_assistant_rows:
        issues.append(f"{truncated_assistant_rows} rows with assistant turn fully truncated beyond max_seq_len={max_seq_len}")
    if forbidden_eos_rows:
        issues.append(f"{forbidden_eos_rows} rows containing forbidden EOS string '{forbid_eos_in_content}'")

    return {
        "dataset_jsonl": dataset_jsonl,
        "messages_field": messages_field,
        "total_rows": total_rows,
        "invalid_schema_rows": invalid_schema_rows,
        "zero_assistant_rows": zero_assistant_rows,
        "empty_assistant_rows": empty_assistant_rows,
        "misplaced_system_rows": misplaced_system_rows,
        "consecutive_role_rows": consecutive_role_rows,
        "truncated_assistant_rows": truncated_assistant_rows,
        "forbidden_eos_rows": forbidden_eos_rows,
        "est_total_tokens": round(total_est_tokens, 1),
        "est_assistant_tokens": round(assistant_est_tokens, 1),
        "est_assistant_coverage_ratio": round(assistant_ratio, 4),
        "max_seq_len": max_seq_len,
        "chars_per_token": chars_per_token,
        "issues": issues,
        "pass": len(issues) == 0,
    }


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Check SFT conversational JSONL for assistant-only (-100) loss masking bugs."
    )
    p.add_argument("dataset_jsonl", help="Path to SFT JSONL file")
    p.add_argument("--messages-field", default="messages", help="Field containing list of role/content dicts")
    p.add_argument("--max-seq-len", type=int, default=4096)
    p.add_argument("--chars-per-token", type=float, default=4.0)
    p.add_argument("--forbid-eos-in-content", default=None, help="Flag literal EOS token strings inside message content")
    p.add_argument("--strict", action="store_true", help="Exit non-zero if any issue is detected")
    p.add_argument("--json", action="store_true")
    return p


def main(argv: List[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        report = check_sft_masks(
            dataset_jsonl=args.dataset_jsonl,
            messages_field=args.messages_field,
            max_seq_len=args.max_seq_len,
            chars_per_token=args.chars_per_token,
            forbid_eos_in_content=args.forbid_eos_in_content,
        )
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        status = "PASS" if report["pass"] else "WARN"
        print(f"[{status}] {report['dataset_jsonl']}: {report['total_rows']} rows")
        print(
            f"  est_assistant_coverage={report['est_assistant_coverage_ratio']*100:.2f}% "
            f"({report['est_assistant_tokens']:,.0f} / {report['est_total_tokens']:,.0f} tokens)"
        )
        for issue in report["issues"]:
            print(f"  ISSUE: {issue}")

    if args.strict and not report["pass"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
