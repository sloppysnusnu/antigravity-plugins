---
name: llm-posttraining-alignment
description: Use when fine-tuning LLMs with SFT, LoRA/QLoRA/DoRA, Unsloth, chat templates, DPO/ORPO/SimPO preference tuning, or RLVR/GRPO/DAPO post-training (TRL, PEFT, verl).
---

# LLM Post-Training & Alignment

## Overview
Prevent silent masking, reference-model, and RLVR length-bias bugs during SFT, PEFT, preference tuning, and GRPO. Always validate assistant-only `-100` masking and EOS integrity before launching a run.

## Hardware & Scale Gate

| Stage | 1× 16–24GB GPU | 1-node 4–8× GPU |
| :--- | :--- | :--- |
| **SFT / PEFT** | QLoRA NF4 + double-quant (`~4.127 bpw`) + `bf16` compute, `target_modules="all-linear"`, grad ckpt `use_reentrant=False` | FullFT or high-rank LoRA with `bf16` + FSDP2 |
| **Preference** | DPO two-adapter pattern (`model_adapter_name`/`ref_adapter_name`), or reference-free ORPO/SimPO | FullFT DPO (`beta=0.1`, `lr=1e-6`) or SimPO/ORPO |
| **RLVR / GRPO** | `use_vllm=True`, `vllm_mode="colocate"`, `beta=0.0` (avoid Unsloth+vLLM in same process) | `vllm_mode="server"` or `verl` (`rollout.mode: async`, `use_dynamic_bsz: True`) |

## Core Rules & Workflow

1. **Audit SFT JSONL before training** using the bundled zero-dependency checker:
   ```bash
   python -B scripts/check_sft_masks.py sft.jsonl --max-seq-len 4096 --strict
   ```
   Supports `--messages-field`, `--chars-per-token`, `--forbid-eos-in-content`, `--json`, and `--help`.
2. **EOS / Pad Safety:** Never set `tokenizer.pad_token = tokenizer.eos_token` (collators mask every EOS label to `-100`, causing infinite loops). Add a distinct `<|pad|>` token + `model.resize_token_embeddings(len(tokenizer))` and set `tokenizer.padding_side = "right"`.
3. **TRL >= v0.20.0 SFT Masking:** `DataCollatorForCompletionOnlyLM` was **removed** in TRL `v0.20.0`. Use `SFTConfig(completion_only_loss=True)` for `{"prompt", "completion"}` datasets, or `SFTConfig(assistant_only_loss=True)` for conversational `messages` (requires `{% generation %}...{% endgeneration %}` Jinja tags). Do **not** combine `completion_only_loss=True` with `formatting_func` (raises `ValueError`).
4. **PEFT / LoRA / Unsloth:**
   - Use `target_modules="all-linear"` (omits `lm_head`; caution on VLMs/MoEs where it sweeps encoders/experts).
   - LoRA LR ≈ `10×` FullFT LR (e.g., FullFT `2e-5` -> LoRA `2e-4`).
   - `import unsloth` **must** precede `transformers`, `trl`, and `peft`.
5. **Preference Tuning:** Use `processing_class=tokenizer` (replaces `tokenizer=`). When doing SFT LoRA -> DPO, pass `model_adapter_name="trainable"` and `ref_adapter_name="reference"` (do **not** pass `ref_model=None` with an unmerged SFT adapter—it silently uses the raw base model).
6. **RLVR / GRPO:** Use `loss_type="dapo"` (TRL default) or `"dr_grpo"` instead of vanilla `"grpo"` to eliminate length bias. Set `num_generations=8..16`, `beta=0.0` for pure verifiable RLVR, and Clip-Higher (`epsilon=0.20`, `epsilon_high=0.28`). Audit verifiable reward functions for length/format hacking.

## Runnable TRL v0.20+ Config Example

```python
from trl import SFTConfig, SFTTrainer, GRPOConfig

sft_args = SFTConfig(
    output_dir="./sft_out",
    assistant_only_loss=True,   # requires {% generation %} tags in chat template
    packing=False,
    bf16=True,
    gradient_checkpointing=True,
    gradient_checkpointing_kwargs={"use_reentrant": False},
)

grpo_args = GRPOConfig(
    output_dir="./grpo_out",
    loss_type="dapo",           # eliminates per-response length bias
    num_generations=8,
    max_completion_length=1024,
    beta=0.0,                   # frees ref model VRAM for pure RLVR
    epsilon=0.20,
    epsilon_high=0.28,          # Clip-Higher
    use_vllm=True,
    vllm_mode="server",
    bf16=True,
)
```

## Common Mistakes & Rationalizations

| Excuse / Trap | Reality & Fix |
| :--- | :--- |
| "Set `pad_token = eos_token` to avoid resizing embeddings." | Collators replace every EOS label with `-100` -> infinite generation loops. Add distinct `<|pad|>`. |
| "Keep `DataCollatorForCompletionOnlyLM`." | Removed in TRL `v0.20.0`. Use `SFTConfig(completion_only_loss=True)` or `assistant_only_loss=True`. |
| "Pass `ref_model=None` to `DPOTrainer` on SFT LoRA." | Silently disables SFT adapter and uses the raw base model as reference. Use two named adapters. |
| "Use vanilla `grpo`, `num_generations=2`, high `beta`." | Causes length bloat, noisy advantages, and wasted VRAM. Use `dapo`/`dr_grpo`, `8..16`, `beta=0.0`. |
| "Import `transformers` before `unsloth`." | Silently skips Unsloth kernel patches. Import `unsloth` first. |

## References & Siblings
- Full TRL/PEFT/DPO/ORPO/SimPO/`verl` API table: [posttraining-and-rl.md](./references/posttraining-and-rl.md)
- Eval/merging/quantization: `llm-eval-and-deployment` · VRAM/MFU/FSDP2: `llm-distributed-and-perf`
