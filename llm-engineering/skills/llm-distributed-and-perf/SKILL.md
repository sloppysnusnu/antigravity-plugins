---
name: llm-distributed-and-perf
description: Use when budgeting LLM training VRAM, configuring PyTorch FSDP2 vs DDP, wrapping torch.compile with activation checkpointing, selecting FlashAttention/SDPA or torchao FP8, computing MFU, tuning single-node NCCL, or debugging loss spikes/NaNs.
---

# LLM Distributed Systems, Performance & Debugging

## Overview
Size VRAM and MFU before launching multi-GPU jobs, follow the strict TorchTitan wrap order for PyTorch `FSDP2`, and triage NaNs/loss spikes systematically instead of guessing hyperparameters.

## Hardware & Scale Gate

| Capability | 1× 16–24GB Consumer (`sm_89`) | 1-Node 4–8× Enterprise (`sm_90` / `sm_100`) |
| :--- | :--- | :--- |
| **Strategy** | QLoRA (`~0.516 B/param`) + AC `use_reentrant=False` + paged 8-bit AdamW for `>=7B`; full FT only `<=1–2B` | `FSDP2` (`fully_shard`, `reshard_after_forward=True` ZeRO-3 / `False` ZeRO-2) + `torch.compile` |
| **Attention** | `attn_implementation="sdpa"` or `"flash_attention_2"` | `"flash_attention_3"` (`sm_90`, CUDA >= 12.3) or `"sdpa"` (`CUDNN_ATTENTION`/`FLASH_ATTENTION`) |
| **FP8 (`torchao`)** | `sm_89` basic `_scaled_mm`, dims `% 16 == 0`, requires `torch.compile()` (`sm_80` A100 has NO native FP8) | `sm_90` native FP8; `sm_100` native OCP MXFP8 |
| **NCCL** | Consumer multi-PCIe: `NCCL_IB_DISABLE=1`, `NCCL_P2P_LEVEL=PIX` (fallback `NCCL_P2P_DISABLE=1`) | Keep P2P on NVLink; set `TORCH_NCCL_ASYNC_ERROR_HANDLING=1` & `TORCH_NCCL_ENABLE_MONITORING=1` |

## Core Rules & Workflow

1. **Estimate VRAM & MFU first** using the bundled zero-dependency calculator:
   ```bash
   python -B scripts/estimate_vram_and_mfu.py vram --params-b 7 --layers 32 --d-model 4096 --n-heads 32 --seq-len 2048 --micro-batch 1 --mode qlora --optimizer adamw8bit --vram-gb 24
   python -B scripts/estimate_vram_and_mfu.py mfu --active-params-b 7 --tokens-per-sec 80000 --gpus 8 --peak-tflops 989 --seq-len 4096 --layers 32 --d-model 4096
   ```
   Supports `--json` and `--help`.
2. **Strict TorchTitan Wrap Order (FSDP2):**
   `PP -> TP -> Activation Checkpointing (use_reentrant=False) -> torch.compile -> FSDP2 (fully_shard bottom-up: layers first, root last) -> instantiate AdamW last`.
   Save/load sharded checkpoints via `torch.distributed.checkpoint` (DCP) with `get_model_state_dict` / `set_model_state_dict`.
3. **NaN / Loss Spike Triage Protocol:**
   - Roll back to the **last healthy checkpoint** (do not resume from a NaN checkpoint—`0.1 * NaN = NaN`).
   - Replay from that checkpoint with a **different batch** to bisect data artifact (vanishes) vs numerical instability (recurs).
   - Temporarily set `AdamW(fused=False)` during triage (a single NaN can poison fused CUDA state buffers) and log per-layer max grad norms.
   - Keep `max_norm=1.0` clipping and **FP32** optimizer states (`exp_avg`, `exp_avg_sq`). Never cast AdamW moments to `bf16` (7 mantissa bits -> silent divergence).
4. **Attention & Env Hygiene:** Use `from torch.nn.attention import SDPBackend, sdpa_kernel` (replaces deprecated `torch.backends.cuda.sdp_kernel`) and `TORCH_NCCL_ASYNC_ERROR_HANDLING=1` (replaces deprecated `NCCL_ASYNC_ERROR_HANDLING`).

## Runnable FSDP2 Wrap Example

```python
import torch
from torch.distributed.fsdp import fully_shard, MixedPrecisionPolicy

# 1. Activation checkpointing (use_reentrant=False) applied to blocks first
# 2. torch.compile per block
for i, layer in enumerate(model.layers):
    model.layers[i] = torch.compile(layer)

# 3. Bottom-up fully_shard (layers first, root last)
mp = MixedPrecisionPolicy(param_dtype=torch.bfloat16, reduce_dtype=torch.float32)
for layer in model.layers:
    fully_shard(layer, mp_policy=mp, reshard_after_forward=True)
fully_shard(model, mp_policy=mp, reshard_after_forward=True)

# 4. Optimizer LAST so it tracks DTensor shards
optimizer = torch.optim.AdamW(model.parameters(), lr=3e-4, betas=(0.9, 0.95), fused=True)
```

## Common Mistakes & Rationalizations

| Excuse / Trap | Reality & Fix |
| :--- | :--- |
| "Call `torch.compile` before AC or after `fully_shard`." | Causes graph breaks or redundant recomputation. Order: AC -> `compile` -> `fully_shard` -> `AdamW`. |
| "Resume from the NaN checkpoint at 0.1× LR." | `0.1 * NaN = NaN`. Roll back to last healthy checkpoint and bisect batch vs numerics. |
| "Cast `exp_avg`/`exp_avg_sq` to `bf16` to save VRAM." | Only 7 mantissa bits -> silent divergence. Keep AdamW moments in FP32. |
| "Use `AdamW(fused=True)` while debugging NaNs." | Single NaN poisons fused buffers silently. Set `fused=False` during triage. |
| "Use `fully_shard` on root only." | Defeats layer-wise sharding and prefetching. Wrap layers first, root last. |

## References & Siblings
- Peak TFLOP/s table, DCP snippets, and Korthikanti/ZeRO formulas: [distributed-and-debugging.md](./references/distributed-and-debugging.md)
- Pre-training loop/arch: `llm-architecture-and-pretraining` · Eval/serving: `llm-eval-and-deployment`
