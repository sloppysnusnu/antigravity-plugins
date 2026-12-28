# LLM Evaluation, Quantization & Serving Reference

## 1. Decontamination & `lm-evaluation-harness` (`VERIFIED`)

- **GPT-3 baseline:** 13-word lowercase/no-punct n-grams; excision `±200 chars`; drop fragments `< 200 chars`; drop doc if `> 10` splits; ignore n-grams appearing in `> 10` docs.
- **Open-R1 post-training / reasoning:** `--ngram_size 8` (`python scripts/decontaminate.py --dataset <id> --split train --ngram_size 8 --problem_column problem --cleanup`).
- **`lm_eval` v0.4.10+ breaking changes:** `pip install lm_eval` no longer installs PyTorch/HF—use `lm_eval[hf]`, `lm_eval[vllm]`, or `lm_eval[api]`. CLI split into `lm_eval run`, `ls`, `validate`. Env var renamed `LOGLEVEL` -> `LMEVAL_LOG_LEVEL`.
- **Canonical `lm_eval run` + `vllm`:**
  ```bash
  CUDA_VISIBLE_DEVICES=0,1 lm_eval run --model vllm \
    --model_args pretrained=<path>,gpu_memory_utilization=0.90,max_model_len=4096,tensor_parallel_size=2,dtype=auto,enable_thinking=True,think_end_token="</think>" \
    --tasks gsm8k --apply_chat_template --fewshot_as_multiturn \
    --gen_kwargs "max_gen_toks=4096" --batch_size auto --output_path ./results/
  ```
- **Judge bias controls (MT-Bench):** Position bias (dual-pass A/B swap); Verbosity bias (LC-AlpacaEval GLM at `Δlength=0`, Spearman `0.94 -> 0.98`); Self-enhancement bias (cross-family judge panel).

## 2. Merging & `transformers` v5.0 (`VERIFIED`)

- `torch_dtype=` deprecated in v4.56+ -> use `dtype=`.
- v5.0 removes `safe_serialization=False` (`safetensors` mandatory).
- **QLoRA merge:** Reload unquantized **BF16** base (`device_map="auto"`, `low_cpu_mem_usage=True`), attach adapter with `PeftModel.from_pretrained`, run `merge_and_unload()`, save `.safetensors`. Never merge into 4-bit `bitsandbytes` weights.

## 3. Quantization & Serving (`VERIFIED`)

- **`AutoAWQ` is deprecated:** Use **`llm-compressor`** (`QuantizationModifier(scheme="FP8_DYNAMIC")` for data-free, or `GPTQModifier` / `AWQModifier` with ~512 domain-matched calibration samples) or `GPTQModel`.
- **Hardware compute capability:** Native W8A8 FP8 on CC `>= 8.9` (RTX 4090 / L4 / H100 / Blackwell); weight-only W8A16 Marlin on Ampere CC `8.0/8.6` (A100 / RTX 3090).
- **GGUF / `llama.cpp` measured bpw:** `Q8_0` `~8.5` | `Q6_K` `~6.6` | `Q5_K_M` `~5.67` | `Q4_K_M` `~4.83` | `IQ4_XS` `~4.32` | `IQ3_S` `~3.52` | `IQ2_XXS` `~2.20`.
- Always convert from BF16/F16 master GGUF; generate `llama-imatrix` before `llama-quantize --imatrix`. Never `--allow-requantize`.
- **KV Cache bytes/token:** `2 * num_layers * num_key_value_heads * head_dim * bytes_per_element`.
