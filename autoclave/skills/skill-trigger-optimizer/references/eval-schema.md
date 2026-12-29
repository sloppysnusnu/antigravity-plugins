# `skill-trigger-optimizer` Schemas & Worker Contract

## 1. `<OPT_DIR>/eval_set.json`
Stratified 60/40 split (`expected` is the target skill's `name` for positives, or `"NONE"` for negatives/external competitors):
- **`single` mode**: `20` queries (`10` positive + `10` hard near-miss negative targeting top-3 BM25 competitors) → `12` train (`6/6`) + `8` test (`4/4`).
- **`pair` mode**: `24` queries (`8` A-only + `8` B-only + `8` neither/external) → `15` train (`5/5/5`) + `9` test (`3/3/3`).

### Single Example
```json
{
  "mode": "single",
  "targets": [
    {"slug": "example-skill", "name": "example-skill", "path": "/abs/path/SKILL.md", "baseline_description": "Use when..."}
  ],
  "queries": [
    {"id": "q01", "split": "train", "expected": "example-skill", "prompt": "direct positive user prompt"},
    {"id": "q02", "split": "train", "expected": "NONE", "competitor": "closest-skill", "prompt": "near-miss negative prompt"},
    {"id": "q13", "split": "test", "expected": "example-skill", "prompt": "oblique symptom-only prompt"}
  ]
}
```

### Pair Example
```json
{
  "mode": "pair",
  "targets": [
    {"slug": "skill-a", "name": "skill-a", "path": "/abs/a/SKILL.md", "baseline_description": "Use when A..."},
    {"slug": "skill-b", "name": "skill-b", "path": "/abs/b/SKILL.md", "baseline_description": "Use when B..."}
  ],
  "queries": [
    {"id": "q01", "split": "train", "expected": "skill-a", "prompt": "prompt for A only"},
    {"id": "q02", "split": "train", "expected": "skill-b", "prompt": "prompt for B only"},
    {"id": "q03", "split": "train", "expected": "NONE", "competitor": "skill-c", "prompt": "prompt for neither"}
  ]
}
```

## 2. `<OPT_DIR>/overrides_<iter>.json`
JSON object mapping target `slug` (or `name`) to its candidate `description` (omit `--overrides` for baseline `iter 0`):
```json
{
  "skill-a": "Use when A... (not for B; use skill-b instead).",
  "skill-b": "Use when B... (not for A; use skill-a instead)."
}
```

## 3. Routing Worker Contract
- Invoke a fresh `Gemini Helium (Medium)` subagent per `(query_id, rep)` (`EnableWriteTools: false`, max `12` concurrent).
- **Prompt template**:
  > You are a skill router. Do NOT call any tools or read any files. Given the user request and the skill catalog below, output ONLY the exact `name` of the single best matching skill, or `NONE` if no skill clearly applies.
  >
  > **Catalog:**
  > `<output of render-catalog --catalog <OPT_DIR>/catalog.json --query-id <id> --rep <r> [--overrides <ov.json>] --format markdown>`
  >
  > **User Request:**
  > `<query.prompt>`
- **Transcript check**:
  - Single-turn routing workers: run `python -B <SKILL_DIR>/scripts/optimizer_tools.py verify-transcript --path <appDataDir>/brain/<conversationId>/.system_generated/logs/transcript.jsonl`. Any tool call (`read_file_count > 0`), corrupt/empty JSONL, timeout, or unparseable route MUST be recorded as `"status": "ERROR"` (never `"NONE"`).
  - Multi-step trajectory runs: record ordered skill invocations in `"trajectory"` (bounded by `max_turns`, default `3`) and verify post-routing execution transcripts with `skill-plugin-audit`'s `audit_tools.py check-adherence`.

## 4. `<OPT_DIR>/results_<arm>.json` (Input to `score`)
Single-turn results require `routed_to`. Multi-step trajectory runs may also include an optional `"trajectory"` list (`<= max_turns`, default `3`); neutral helper/router skills listed in `eval_set.json`'s optional `"acceptable_skills"` (top-level or per-query) or `--acceptable-skills <csv>` are stripped before computing `entrypoint_accuracy`, `trajectory_reachability`, `step_mrr`, and `skill_redundancy` (pass `--no-trajectory` to disable):
```json
[
  {"query_id": "q01", "rep": 1, "status": "OK", "routed_to": "example-skill", "trajectory": ["helper-router", "example-skill"], "conversation_id": "uuid-1"},
  {"query_id": "q02", "rep": 1, "status": "ERROR", "routed_to": null, "conversation_id": "uuid-2"}
]
```
- `entrypoint_accuracy`: Turn-1 exact match on the `acceptable_skills`-filtered sequence.
- `trajectory_reachability`: Expected skill reached within `max_turns` (for `NONE`, zero target skills triggered within `max_turns`).
- `step_mrr`: `1 / step_index` (1-indexed) on first hit across positive runs, `0.0` on miss.
- `skill_redundancy`: `max(0, len(filtered_seq) - 1)` on positives; `len(filtered_seq)` on `NONE`.

## 5. `<OPT_DIR>/train_candidates.json` (Input to `select --mode train`)
Array of `score --split train --overrides <ov.json>` outputs (each augmented with `"id"`). `select --mode train` accepts `fp_count`/`query_passed` directly (as well as `train_fp_count`/`train_passed`); callers should omit baseline `iter 0` from `--candidates` unless comparing it against candidates. Pass `--trajectory` to `select --mode train|holdout` to use `trajectory_reachability` and `step_mrr` as tie-breakers after the `0` FP regression and accuracy gates:
```json
[
  {"id": "iter-1", "fp_count": 0, "query_passed": 11, "trajectory_reachability": 1.0, "step_mrr": 0.916667, "total_desc_len": 210}
]
```

## 6. Pairwise 3-Way Error Accounting
For `pair:<slugA>,<slugB>`:
- `expected == A`, `routed_to == B` (cross-steal): **always** increments `run_fp_count`; also increments query-level `fp_count` and misses `query_passed` when the query fails (`rate < 0.5` or `q_errors > 0`).
- `expected == A`, `routed_to == NONE` or external skill: increments `fn_count` when the query fails (not FP).
- `expected == NONE`, `routed_to in {A, B}`: increments `run_fp_count` (and query-level `fp_count` when `fp_rate >= 0.5`).
- Tie-break length: `total_desc_len = len(descA) + len(descB)`.
