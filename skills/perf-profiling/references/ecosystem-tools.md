# Cross-Runtime Profiling Pointers & Benchmark Pitfalls

Concise verified commands for non-Python stacks and common statistical traps.

## 1. Cross-Runtime Profiling Cheat Sheet

| Stack | CPU / Wall Sampling | Memory / Allocations | Microbenchmarking |
|---|---|---|---|
| **.NET** | `dotnet-trace collect -p <PID> --profile cpu-sampling --format Speedscope` (or `-- <cmd>`) | `dotnet-counters collect -p <PID> --format json -o c.json`; heap snapshot: `dotnet-dump collect -p <PID> --type Heap` | `BenchmarkDotNet` (`[Benchmark]`, `[MemoryDiagnoser]`, run with `dotnet run -c Release`) |
| **JVM** | `jcmd <PID> JFR.start duration=60s filename=rec.jfr` or `asprof -d 30 -e cpu\|wall -f fg.html <PID>` | `asprof -d 30 -e alloc -f alloc.html <PID>` (avoids safepoint bias) | `JMH` (`@Benchmark`, forks + warmup iterations; never time in a plain `for` loop) |
| **Node.js** | `node --cpu-prof --cpu-prof-dir=./prof app.js` (load `.cpuprofile` in Chrome DevTools / Speedscope) | `node --heap-prof --heap-prof-dir=./prof app.js` (load `.heapprofile` in DevTools Memory tab) | Isolated process runs via `scripts/bench_cmd.py` or `hyperfine --warmup 3` |
| **Browser** | Chrome DevTools **Performance** panel (record interaction, inspect Main thread flame chart & Long Tasks) | Chrome DevTools **Memory** panel (Allocation sampling / Heap snapshot comparison) | Core Web Vitals targets: **LCP** <= 2.5 s, **INP** <= 200 ms, **CLS** <= 0.1 |

Notes:
- `asprof` is the v3+/v4+ CLI for `async-profiler` (replaces older `profiler.sh` with the same flags).
- Load Speedscope, `.cpuprofile`, or Gecko traces in `speedscope.app` or `profiler.firefox.com` when an interactive flame graph is needed.

## 2. Benchmark Validity Checklist
- **Dead-code elimination / constant folding**: consume computed outputs (return, checksum, or blackhole) so JIT/compilers do not optimize the benchmark body away.
- **Cold vs. warm state**: decide explicitly whether you are measuring cold start (clear/reset caches each run) or steady state (`--warmup >= 3`). Never mix them in one sample set.
- **Coordinated omission (load testing)**: closed-loop clients that wait for a response before sending the next request pause during server stalls and hide tail latency. Use an open-loop arrival schedule for latency SLAs.
- **Layout and environment bias**: keep build flags, working directory, env var sizes, power plan (plugged in, no thermal throttle), and background load constant between baseline and candidate runs.
- **Noisy comparisons**: if candidate delta is smaller than `IQR / median`, collect more runs or reduce host noise before claiming an improvement or regression.
