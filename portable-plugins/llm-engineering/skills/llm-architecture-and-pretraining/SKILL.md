---
name: llm-architecture-and-pretraining
description: Use when designing Transformer or MoE LLM architectures, configuring AdamW or Muon optimizers, choosing WSD vs cosine LR schedules, computing Chinchilla/overtraining token budgets or muP scaling, or debugging pre-training loop setup.
---

# LLM Architecture & Pre-Training

## Overview
Build stable, modern dense or MoE Transformer pre-training loops without silent scaling or dtype bugs. Measure both `active_params` (compute) and `total_params` (VRAM/storage) before launching a run.

## Hardware & Scale Gate

| Decision | 1× 16–24GB GPU | 1-node 4–8× GPU |
| :--- | :--- | :--- |
| **Parallelism** | Single device + grad accum | `DDP` (fits 1 GPU) or `FSDP2` (`fully_shard` + `DeviceMesh`, `param_dtype=bf16`, `reduce_dtype=fp32`) |
| **Precision** | `bf16` autocast, **no `GradScaler`** (Ampere+); `fp16`+`GradScaler` only on Turing/Volta | `bf16` native (+ optional FP8 on Hopper/Blackwell) |
| **Optimizer** | `Muon` (2D hidden) + fused `AdamW` (1D/embed/`lm_head`) | Fused `AdamW` works cleanly under FSDP2; **naive `Muon` breaks under FSDP2 sharding** |
| **Compile** | `torch.compile(model)` with static shapes | Wrap `DDP` **first**, then `torch.compile(model)` |

## Core Rules & Workflow

1. **Size params, FLOPs, and WSD steps first** using the bundled zero-dependency calculator:
   ```bash
   python -B scripts/calc_scaling_and_params.py --layers 24 --d-model 2048 --n-heads 16 --n-kv-heads 4 --d-ff 5632 --vocab-size 128256 --tokens-per-param 20 --global-batch-tokens 524288
   ```
   Supports `--tied-embeddings`, `--num-experts`, `--top-k`, `--warmup-ratio`, `--decay-ratio`, `--json`, and `--help`.
2. **Modern Block Defaults:**
   - **Pre-RMSNorm + QK-Norm:** Always pass `eps=1e-6` explicitly to `nn.RMSNorm`. Apply QK-Norm to `Q`/`K` before attention.
   - **GQA & SDPA:** Pass keyword-only `enable_gqa=True` to `F.scaled_dot_product_attention`.
   - **SwiGLU FFN:** `d_ff = 256 * ((int(8 * d_model / 3) + 255) // 256)`, no biases.
   - **RoPE Base:** `rope_theta=500_000` (Llama 3) or `1_000_000` (Qwen3), not legacy `10_000`.
   - **Init & Stability:** Residual `o_proj`/`down_proj` init std `0.02 / sqrt(2 * n_layer)`; logit z-loss `1e-5 * mean(logsumexp(logits, -1) ** 2)`.
   - **Aux-Loss-Free MoE:** Dynamic non-gradient routing bias `gamma=0.001` (main) -> `0.0` (final cooldown) + `alpha=0.0001` seq balance loss.
3. **Optimizer Setup:**
   - **Fused AdamW:** `betas=(0.9, 0.95)`, `weight_decay=0.1` (**0.0 on norms, biases, and embeddings**), `eps=1e-8`, `fused=True` on CUDA.
   - **Muon + AdamW (PyTorch 2.9+):** Feed **only 2D hidden matrices** to `torch.optim.Muon(..., adjust_lr_fn="match_rms_adamw")`; feed embeddings, `lm_head`, norms, and biases to `AdamW`.
4. **Schedule & Scaling:** Prefer **WSD** (`1 - sqrt` cooldown, **10–20%** of total steps) over fixed-horizon cosine. Track `active_params` for `6ND` FLOPs (Chinchilla `20×`, overtraining `100×–500×+`) and `total_params` for VRAM. Use muP + coordinate check before scaling width.
5. **Loop Hygiene:** Wrap non-final DDP grad-accum micro-steps in `model.no_sync()`, divide loss by `grad_accum_steps` (or total global tokens), and call `optimizer.zero_grad(set_to_none=True)`.

## Runnable Hybrid Optimizer Example

```python
import torch

muon_params, decay_params, nodecay_params = [], [], []
for name, p in model.named_parameters():
    if not p.requires_grad:
        continue
    if p.ndim == 2 and "embed" not in name and "lm_head" not in name:
        muon_params.append(p)
    elif p.ndim >= 2 and "embed" not in name:
        decay_params.append(p)
    else:
        nodecay_params.append(p)

opt_muon = torch.optim.Muon(muon_params, lr=3e-4, weight_decay=0.1, adjust_lr_fn="match_rms_adamw")
opt_adam = torch.optim.AdamW(
    [{"params": decay_params, "weight_decay": 0.1}, {"params": nodecay_params, "weight_decay": 0.0}],
    lr=3e-4, betas=(0.9, 0.95), eps=1e-8, fused=True,
)
```

## Common Mistakes & Rationalizations

| Excuse / Trap | Reality & Fix |
| :--- | :--- |
| "`nn.RMSNorm(dim)` default `eps=None` is fine." | Under `bf16`, `eps` becomes `torch.finfo(bf16).eps ≈ 0.0078125`. Always pass `eps=1e-6`. |
| "Keep `GradScaler` with `bf16` just in case." | Corrupts scaling logic; `GradScaler` is for `fp16` only. |
| "Apply `weight_decay=0.1` to everything." | Over-regularizes embeddings, norms, and biases. Exclude them. |
| "Feed all params to `torch.optim.Muon`." | Breaks embeddings, `lm_head`, and 1D params. Split strictly by `ndim == 2` hidden matrices. |
| "Use cosine with fixed horizon when data may arrive." | Locks cooldown and wastes compute on restarts. Use WSD (`1 - sqrt`, 10–20% cooldown). |
| "Size MoE FLOPs with `total_params`." | Overestimates compute; use `active_params` for `6ND` and `total_params` for VRAM/storage. |

## References & Siblings
- Full formulas, muP table, and PyTorch 2.9 API signatures: [architecture-and-schedules.md](./references/architecture-and-schedules.md)
- Upstream data: `llm-data-and-tokenization` · Distributed/VRAM/MFU: `llm-distributed-and-perf`
