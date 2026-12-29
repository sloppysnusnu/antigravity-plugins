# Antigravity Portable Plugins & Skills

Portable Antigravity plugins and standalone Agent Skills for LLM engineering, Minecraft modding (`1.7.10` / `1.12.2` / `1.21.x`), security auditing, performance profiling, Git forensics, PowerShell 5.1, and prose editing.

## Quick Install

- **Plugins** (`autoclave/`, `llm-engineering/`, `minecraft-modding/`, `wild-brainstorm/`):
  - **Windows:** copy into `%USERPROFILE%\.gemini\config\plugins\`
  - **macOS / Linux:** copy into `~/.gemini/config/plugins/`
- **Standalone Skills** (`skills/*`):
  - **Windows:** copy into `%USERPROFILE%\.agents\skills\`
  - **macOS / Linux:** copy into `~/.agents/skills/`

---

## Plugins (4)

### `autoclave`
Zero-dependency Python 3 auditing and trigger-optimization plugin for Antigravity skills, plugins, rules, hooks, and MCP configs:
- `skill-plugin-audit` — Read-only machine-wide or single-target audit with deterministic snapshot integrity, YAML/link/AST/secret/RCE/MCP/prompt-injection linting, and Phase 3/4 completeness verification (`audit_tools.py`)
- `skill-trigger-optimizer` — Evidence-backed skill description and trigger-collision optimizer with paired train/holdout scoring, transcript zero-tool verification, and portable slop/fact-drift hygiene (`optimizer_tools.py`, `desc_hygiene.py`)

### `llm-engineering`
End-to-end LLM engineering skills with 5 zero-dependency Python 3 calculators and validators:
- `llm-architecture-and-pretraining` — Transformer/MoE architecture, AdamW/Muon, WSD/cosine LR, Chinchilla/muP scaling (`calc_scaling_and_params.py`)
- `llm-data-and-tokenization` — MinHash deduplication, quality/annealing mixes, sequence packing, BPE, memmap/MDS/Parquet (`validate_corpus_jsonl.py`)
- `llm-distributed-and-perf` — VRAM/MFU budgeting, PyTorch FSDP2/DDP, `torch.compile` + AC, FlashAttention/SDPA, FP8, NCCL (`estimate_vram_and_mfu.py`)
- `llm-posttraining-alignment` — SFT, LoRA/QLoRA/DoRA, Unsloth, chat templates, DPO/ORPO/SimPO, RLVR/GRPO/DAPO (`check_sft_masks.py`)
- `llm-eval-and-deployment` — Decontamination, `lm-eval-harness`, LLM-as-judge mitigation, QLoRA merge, AWQ/GPTQ/FP8/GGUF, vLLM/llama.cpp (`check_contamination.py`)

### `minecraft-modding`
Minecraft modding, modpack auditing, resource packs, and CraftTweaker ZenScript rules (`rules/crafttweaker.md`):
- `modpack-1-12-2` & `modpack-1-7-10` — Modpack hygiene, unification, loot/config audits, and verification scripts
- `moddev-1-12-2` & `fabric-moddev-1-21` — 1.12.2 Forge/Cleanroom (RFG/MixinBooter) and 1.21.x Fabric (Loom/JDK 21) mod development
- `mc-1-12-2-resourcepack-3d` — 3D JSON models and OptiFine G5 (`_e`, CTM, CIT, LabPBR) with `check_resourcepack.py`
- `patchouli-1-12-2` — Patchouli 1.0-20 guidebook formatting, UV crop, and recipe/link checks (`check_patchouli.py`)
- `ruins-1-12-2` — AtomicStryker's Ruins `.tml` / `ruins.txt` invariants (`check_ruins.ps1`)
- `alchemistry-dissolver-design` — Alchemistry Dissolver/Combiner/Fission/Fusion balance and probability checks (`check_dissolver_probs.ps1`)

> **Platform note:** 6 of 8 helper scripts in `minecraft-modding` are Windows PowerShell (`.ps1`); `check_resourcepack.py` and `check_patchouli.py` are cross-platform Python 3.

### `wild-brainstorm`
Read-only divergent ideation mode pairing a grounded `[VERIFIED]` reality check with 5 creative lenses (`TRIZ`, `SCAMPER`, `Lateral "Po"`, `Oblique`, `Scale/Sequence Flip`) and 3 optional parallel persona subagents (`wild-brainstorm-messiah`, `wild-brainstorm-devil`, `wild-brainstorm-hippy`).

---

## Standalone Skills (`skills/`, 8)

### Security & Auditing
- **`security-audit`** — Code, config, CI, OWASP/CWE, secrets, and Windows localhost/junction security audits (`scan_security_hygiene.py`, Python 3.12+ stdlib).
- **`mcp-agent-security`** — Vet external MCP servers, plugins, skills, rules, and hooks for tool poisoning, rug pulls, Unicode backdoors, unpinned runners, and hook RCE (`scan_agent_configs.py`, Python 3.12+ stdlib).
- **`skill-plugin-audit`** — Read-only machine-wide audit across installed skills, plugins, global rules, hooks, and MCP configs (`audit_tools.py`, Python 3 stdlib).

### Performance & Git
- **`perf-profiling`** — Python 3.15 `profiling.sampling`, `cProfile`, `tracemalloc`, flame graphs, and statistical benchmarking (`bench_cmd.py`, Python 3.10+ stdlib).
- **`git-archaeology-release`** — Git regression hunting (`bisect`/pickaxe/`blame`), commit-range audits, `reflog`/`fsck` recovery, and SemVer release hygiene (`check_release_hygiene.py`, Python 3 stdlib).

### Windows Tooling
- **`powershell-5-automation`** *(Windows)* — Windows PowerShell 5.1 guardrails, UTF-8 encoding, StrictMode, and AST static checker (`check_ps51_script.ps1`).
- **`antigravity-windows-plugin-dev`** *(Windows)* — Building, validating (`--strict`), and reloading Antigravity Desktop plugins and MCP Apps on Windows.

---

## Requirements
- **Python 3.10+** (3.12+ recommended) for Python validator/calculator scripts (stdlib-only, no `pip install` needed).
- **Windows PowerShell 5.1** for Windows-specific `.ps1` scripts.
