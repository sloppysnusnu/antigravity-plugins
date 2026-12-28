---
name: perf-profiling
description: >-
  Use when diagnosing slow code, memory growth, or tail latency, or
  benchmarking/verifying speedups (Python 3.15 profiling.sampling, cProfile,
  tracemalloc, flamegraphs; not functional bug fixes or completion checks).
---

# Performance Profiling & Statistical Benchmarking

## 1. Scope & Baseline Loop
- Capture a repeatable baseline and profile before editing. Change one variable at a time and revert gains inside noise.
- Use for latency, throughput, CPU, or memory bottlenecks—not functional bugs (`systematic-debugging`) or generic completion checks (`verification-before-completion`).

## 2. Profiler Dimension & Flame Graphs
- **High CPU** → sample on-CPU stacks (`--mode cpu`).
- **Low CPU, high latency** → sample off-CPU / wall-clock wait (`--mode wall`, `--mode gil`, or `--async-aware`).
- **RSS growth or GC pauses** → diff heap snapshots (`tracemalloc` / heap profiler) after warmup.
- **Flame graphs**: X-axis is alphabetical sample share (**not** chronological time). Use `--diff-flamegraph` to confirm the target stack shrank without shifting cost elsewhere.

## 3. Python 3.15 Profiling & Microbenchmarks
- **Sampling (default first step on Python 3.15+)**:
  ```powershell
  python -m profiling.sampling run --mode wall --flamegraph -o profile.html script.py
  python -m profiling.sampling run --mode cpu --binary -o base.bin script.py
  python -m profiling.sampling run --mode cpu --diff-flamegraph base.bin -o diff.html script.py
  ```
  - Modes: `wall`, `cpu`, `gil`, `exception`; takes a script or `-m module` (not `-c`).
  - `--async-aware` is incompatible with non-wall `--mode`, `--binary`, `--native`, `--no-gc`, and `--all-threads` (and may hang on pure-sync scripts on Windows Python 3.15).
- **Deterministic (`cProfile`)**: `python -m cProfile -o out.prof script.py`, then inspect `pstats.Stats('out.prof').sort_stats('cumtime').print_stats(20)`. Switch to sampling when call-count overhead distorts tight loops.
- **Memory (`tracemalloc`)**: `tracemalloc.start(5)`, capture `s1 = tracemalloc.take_snapshot()` after warmup, run target, capture `s2`, and inspect `s2.compare_to(s1, 'lineno')[:10]`.
- **Snippets (`timeit`)**: `python -m timeit -r 5 -s "setup" "stmt"` (defaults to `time.perf_counter()`, `-p` for `process_time()`).
- Read [references/ecosystem-tools.md](references/ecosystem-tools.md) for `.NET`, `JVM`, `Node.js`, `Browser` commands and validity pitfalls (DCE, cold vs. warm state, coordinated omission, env bias).

## 4. Statistical Benchmarking & Regression Gates
- Use `--warmup >= 3` and `N >= 10` (`>= 20` on noisy hosts). Report `median` (`p50`), `p95`, and `IQR`—means hide skewed tails.
- Flag high MAD outliers instead of deleting them; investigate throttling, GC pauses, or background load.
- Run [scripts/bench_cmd.py](scripts/bench_cmd.py) (stdlib-only; exits `0` pass, `1` regression breach, `2` invalid args/file/command failure):
  ```powershell
  python scripts/bench_cmd.py --warmup 3 --runs 15 --save-json base.json -- python workload.py
  python scripts/bench_cmd.py --warmup 3 --runs 15 --compare base.json --max-regression-pct 5 -- python workload.py
  ```
