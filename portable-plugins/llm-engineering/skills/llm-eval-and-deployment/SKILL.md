---
name: llm-eval-and-deployment
description: Use when running train/eval decontamination checks, configuring lm-eval-harness (lm_eval), mitigating LLM-as-judge biases, merging QLoRA adapters to safetensors, quantizing with llm-compressor/AWQ/GPTQ/FP8/GGUF, or checking vLLM/llama.cpp serving parity.
---

# LLM Evaluation, Quantization & Deployment

## Overview
Verify benchmarks are uncontaminated and properly templated, merge QLoRA adapters from unquantized BF16 base weights only, quantize with domain-matched calibration, and enforce serving parity across HF, `vLLM`, and `llama.cpp`.

## Hardware & Scale Gate

| Stage | 1× 16–24GB GPU (RTX 4090/3090/L4) | 1-Node 4–8× GPU (A100/H100/L40S) |
| :--- | :--- | :--- |
| **QLoRA BF16 Merge** | `<= 8B` in VRAM (~16GB); larger uses `device_map="auto"` + `offload_folder` | 8B–70B+ directly in GPU/host RAM |
| **FP8 (`vLLM`)** | **4090 / L4 (CC 8.9):** native W8A8 FP8. **3090 (CC 8.6):** W8A16 Marlin | **H100 / L40S / Blackwell (CC >= 8.9):** native W8A8 FP8. **A100 (CC 8.0):** W8A16 Marlin |
| **GGUF / `imatrix`** | `-ngl 99` (`Q4_K_M` / `Q5_K_M` / `IQ4_XS`) | Multi-GPU/CPU offload for 70B+ BF16 master |
| **`lm_eval` (`vllm`)** | `tensor_parallel_size=1`, `gpu_memory_utilization=0.90` | `tensor_parallel_size=4` or `8` via `CUDA_VISIBLE_DEVICES` |

## Core Rules & Workflow

1. **Decontaminate train vs eval first** using the bundled zero-dependency checker:
   ```bash
   python -B scripts/check_contamination.py --train train.jsonl --eval eval.jsonl --ngram 13 --threshold 0.05 --fail-on-contamination
   ```
   Use `--ngram 8` for post-training / reasoning datasets (Open-R1 default). Supports `--train-field`, `--eval-field`, `--max-matches`, `--json`, and `--help`.
2. **Eval with `lm-eval-harness` (v0.4.10+):**
   - Install extras: `pip install "lm_eval[vllm]"` (`pip install lm_eval` no longer installs PyTorch/HF).
   - Use `lm_eval run --model vllm` with `--apply_chat_template --fewshot_as_multiturn` on generative CoT tasks (`mmlu_pro`, `gsm8k`, `ifeval`, `evalplus`). Avoid raw `loglikelihood` MMLU with chat templates.
   - Prefer verifiable suites over LLM-as-judge; when using judges, control position bias (dual-pass A/B swap), verbosity bias (LC-AlpacaEval), and self-enhancement (cross-family panel).
3. **Merge QLoRA Safely:** **Never** call `merge_and_unload()` on a 4-bit `bitsandbytes` base model. Reload the unquantized **BF16** base (`dtype="auto"`, `device_map="auto"`, `low_cpu_mem_usage=True`), attach the 16-bit adapter via `PeftModel.from_pretrained`, merge, and save as `.safetensors` (`safe_serialization=False` removed in `transformers` v5.0).
4. **Quantize Without Silent Drift:**
   - `AutoAWQ` is **deprecated** — use **`llm-compressor`** (`FP8_DYNAMIC` if no calibration set, or AWQ/GPTQ calibrated on ~512 domain-matched samples) or `GPTQModel`.
   - GGUF: convert from **BF16/F16 master** (never `--allow-requantize`), run `llama-imatrix` on domain text, then `llama-quantize --imatrix`.
5. **Serving Parity (`vLLM` & `llama.cpp`):**
   - `vLLM`: keep `--generation-config auto` (preserves native `eos_token_id` and stop tokens).
   - `llama-server`: always pass `--jinja --flash-attn on` so embedded GGUF Jinja chat templates match HF/vLLM.

## Runnable `lm_eval` + QLoRA Merge Example

```python
import torch
from peft import PeftModel
from transformers import AutoModelForCausalLM, AutoTokenizer

base = AutoModelForCausalLM.from_pretrained(
    "base-model-id", dtype=torch.bfloat16, device_map="auto", low_cpu_mem_usage=True
)
merged = PeftModel.from_pretrained(base, "./qlora-adapter").merge_and_unload()
merged.save_pretrained("./merged-bf16")
AutoTokenizer.from_pretrained("./qlora-adapter").save_pretrained("./merged-bf16")
```

## Common Mistakes & Rationalizations

| Excuse / Trap | Reality & Fix |
| :--- | :--- |
| "Call `merge_and_unload()` on the 4-bit model to save RAM." | Locks weights into 4-bit grid and corrupts perplexity. Reload BF16 base first. |
| "Run `lm_eval` on `mmlu` `loglikelihood` with `--apply_chat_template`." | Artificially deflates instruct scores. Use generative CoT tasks (`mmlu_pro`, `gsm8k`, `ifeval`). |
| "Use `autoawq` calibrated on WikiText-2 for a domain model." | Deprecated + domain mismatch corrupts activation scales. Use `llm-compressor` + domain data or `FP8_DYNAMIC`. |
| "Override vLLM generation config without copying `eos_token_id`." | Causes runaway generation. Keep `--generation-config auto`. |
| "Start `llama-server` without `--jinja`." | Falls back to hard-coded C++ templates -> prompt drift. Always pass `--jinja`. |
| "Re-quantize `Q8_0` to `Q4_K_M` with `--allow-requantize`." | Compounds rounding error. Quantize from BF16/F16 master GGUF. |

## References & Siblings
- `lm_eval` v0.4.10+ flags, `llm-compressor` recipes, and GGUF bpw table: [eval-quant-serving.md](./references/eval-quant-serving.md)
- Post-training/SFT/GRPO: `llm-posttraining-alignment`
