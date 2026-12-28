# LLM Post-Training, Preference Tuning & RLVR/GRPO Reference

## 1. TRL >= v0.20.0 SFT API (`VERIFIED`)

- **Breaking Change:** `DataCollatorForCompletionOnlyLM` was **removed** in TRL `v0.20.0` (raises `ImportError`).
- **Replacement:** Use explicit `{"prompt": ..., "completion": ...}` columns with `SFTConfig(completion_only_loss=True)`, OR conversational `messages` with `SFTConfig(assistant_only_loss=True)` (requires `{% generation %}` / `{% endgeneration %}` Jinja tags in chat template).
- `completion_only_loss=True` + `formatting_func` raises `ValueError`.
- `processing_class=tokenizer` replaces legacy `tokenizer=` in `DPOTrainer`, etc.

## 2. PEFT / LoRA / QLoRA (`VERIFIED`)

- `target_modules="all-linear"` (omits `lm_head`). Warning: on VLMs it sweeps vision/audio encoders; on MoEs it sweeps all experts.
- LoRA LR ≈ `10×` FullFT LR (e.g., FullFT `2e-5` -> LoRA `2e-4`).
- `use_rslora=True` switches scaling to `1 / sqrt(r)` (helpful at `r >= 64`).
- QLoRA `BitsAndBytesConfig`: `load_in_4bit=True, bnb_4bit_quant_type="nf4", bnb_4bit_use_double_quant=True, bnb_4bit_compute_dtype=torch.bfloat16` (~4.127 bpw).
- **Unsloth import order:** `import unsloth` MUST come before `transformers`, `trl`, and `peft`.

## 3. Preference Tuning Defaults (`VERIFIED`)

| Method | Trainer / Config | Key Defaults | Notes |
| :--- | :--- | :--- | :--- |
| **DPO** | `DPOTrainer` / `DPOConfig` | `beta=0.1`, FullFT LR `1e-6`, LoRA LR `1e-5` | For SFT LoRA -> DPO, use `model_adapter_name="trainable"`, `ref_adapter_name="reference"` (not `ref_model=None`!) |
| **ORPO** | `ORPOTrainer` / `ORPOConfig` | `beta=0.1`, practical LR `5e-6..8e-6` | Reference-free |
| **SimPO** | `trl.experimental.cpo.CPOTrainer` | `loss_type="simpo"`, `cpo_alpha=0.0`, `beta=2.5`, `simpo_gamma=1.375`, `lr=1e-6` | Reference-free |

## 4. RLVR & GRPO / DAPO (`VERIFIED`)

- Prefer `loss_type="dapo"` (TRL default, global-batch token-level loss) or `"dr_grpo"` (constant `max_completion_length` denominator) over per-response `"grpo"` to eliminate length bias.
- Pure RLVR / R1-Zero: `beta=0.0` (disables KL penalty and ref model VRAM).
- Group size: `num_generations=8..16`.
- Asymmetric **Clip-Higher**: TRL `GRPOConfig`: `epsilon=0.20`, `epsilon_high=0.28` (DAPO paper notation: `epsilon_low=0.20`, `epsilon_high=0.28`).
- `vllm_mode="server"` for multi-GPU (decouples rollout); `"colocate"` for 1x GPU (watch VRAM contention).
- `verl` YAML keys: `algorithm.adv_estimator: grpo`, `actor_rollout_ref.actor.kl_loss_coef: 0.001`, `kl_loss_type: low_var_kl`, `clip_ratio: 0.2`, `use_dynamic_bsz: True`, `rollout.name: vllm`, `rollout.mode: async`, `top_k: -1`.
