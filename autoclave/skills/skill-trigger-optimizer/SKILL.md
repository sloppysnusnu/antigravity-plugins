---
name: skill-trigger-optimizer
description: >-
  Use when remediating skill trigger collisions, under-triggering, or
  over-triggering from REMEDIATION_PLAN.md or tuning an owned skill's YAML
  description against the full host catalog (not for read-only audits; use
  skill-plugin-audit instead).
---

# Skill Trigger Optimizer

## Overview
Remediation-phase companion to `skill-plugin-audit`. Iteratively optimizes an `OWNED` skill's (or colliding `OWNED` pair's) YAML `description` against the **full live host catalog** via a blinded 60/40 train/test split, paired catalog-order shuffling, and a single-finalist held-out gate.

Read [references/eval-schema.md](references/eval-schema.md) before authoring `eval_set.json`, `overrides.json`, or dispatching workers.

## Guardrails
- **Owned Only**: Refuses `THIRD_PARTY_LOCAL`, `MARKETPLACE`, and `BUILTIN` skills. Forward `--owner <name>` for owned local plugins with `author` in `plugin.json`. Never mutate `REMEDIATION_PLAN.md`.
- **Two Mandatory Pauses**: Pause once for user approval of `<OPT_DIR>/eval_set.json` before launching workers, and once for explicit diff approval before running `apply`.
- **Anti-Overfit & Anti-Bias**: Never show test queries to the candidate rewriter. Pick **1 finalist** on train only; use held-out test strictly as a 1-shot confirmation gate.
- **No Error Coercion**: Worker crash, unparseable route, malformed `trajectory`, or `verify-transcript` failure (`read_file_count > 0` or empty/corrupt JSONL on single-turn workers) scores `ERROR` (never `False`). Retry once; fail-fast if `> 1` `ERROR` persists (`score` exits `2`).
- **Redirected Boundaries**: Narrow positive scope first. If a negative boundary is needed, redirect (`not for X; use <competitor> instead`)—never add a bare prohibition.

## Workflow (`<OPT>` = `python -B <SKILL_DIR>/scripts/optimizer_tools.py`; `<OPT_DIR>` = `<ArtifactDir>/trigger-opt/<slug-or-pair>`)

1. **Prepare**:
   `<OPT> prepare --target <skill:slug|pair:a,b> --out-dir <OPT_DIR> [--owner <name>] [--tdd-json <path>] [--include-disabled]`
   Writes `catalog.json`, `competitors.json` (top-3 BM25), and `eval_set_scaffold.json`. Excludes disabled skills by default.
2. **Build & Approve Eval Set**:
   Write `<OPT_DIR>/eval_set.json` per [references/eval-schema.md](references/eval-schema.md) (`20` queries `12/8` for `single`; `24` queries `15/9` for `pair`). **Pause** for user approval.
3. **Train Hill-Climbing (`iter 0` baseline + `<= 4` rewrites, `1` rep/query)**:
   - Pre-check every candidate (`--no-unslop` disables built-in `desc_hygiene` advisory; in `pair` mode run once per skill):
     `<OPT> check-candidate --name <name> --desc "<cand>" --baseline-desc "<base>"`
   - Write `<OPT_DIR>/overrides_<iter>.json` (`{"slug": "<cand>"}`) and render via `<OPT> render-catalog --catalog <OPT_DIR>/catalog.json --overrides <ov.json> --query-id <id> --rep 1`. Dispatch `<= 12` fresh `Gemini Helium (Medium)` workers (`EnableWriteTools: false`).
   - Score: `<OPT> score --eval-set <OPT_DIR>/eval_set.json --results <res.json> --split train --overrides <ov.json> [--trajectory|--no-trajectory] [--max-turns 3] [--acceptable-skills <csv>] --out <score.json>`. On `100%` train (`12/12` or `15/15`), run a **2nd train pass with `--rep 2`** (shuffled) before early-stopping.
   - Pass full `PREVIOUS ATTEMPTS` history (train only) to propose rewrites. Pick **1 finalist**: `<OPT> select --mode train --candidates <OPT_DIR>/train_candidates.json [--trajectory]`.
4. **Held-Out Gate (`3` reps/query, baseline vs. 1 finalist)**:
   - Render Rep `1` (`--rep 1`, alpha) and Reps `2–3` (`--rep 2|3`, paired shuffle) with `--catalog` + `--query-id` (+ `--overrides` on finalist).
   - Score both (`--split test --out <arm_test.json>`) and gate: `<OPT> select --mode holdout --baseline <base_test.json> --finalist <fin_test.json> [--trajectory]`.
5. **Diff, Approve & Apply** *(in `pair` mode, run `diff` and `apply` once per skill)*:
   - Run `<OPT> diff --skill-path <path> --desc "<winner>"`, show scorecard, and **pause for approval**.
   - On approval, run `<OPT> apply --skill-path <path> --slug <slug> --desc "<winner>" --out-dir <OPT_DIR> [--owner <name>]` (atomic YAML rewrite + `audit_tools.py lint`, auto-rolls back on lint failure). Offer a `skill-plugin-audit` (`standard` depth) re-audit.
