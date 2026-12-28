# LLM Architecture, Optimizers & Pre-Training Schedules Reference

## 1. Modern Transformer Block Defaults (`VERIFIED`)

- **Pre-RMSNorm + QK-Norm:** `nn.RMSNorm(dim, eps=1e-6)` (never omit `eps`—`eps=None` defaults to `torch.finfo(bf16).eps ≈ 0.0078125`!). Apply QK-Norm to `Q` and `K` before attention matmul to prevent logit blowup.
- **GQA:** Default 4:1 Q:KV head ratio (e.g., Qwen3-8B: 32Q / 8KV). Pass keyword-only `enable_gqa=True` to `F.scaled_dot_product_attention`.
- **SwiGLU FFN:** `d_ff = 256 * ((int(8 * d_model / 3) + 255) // 256)` (no bias).
- **RoPE Base:** `rope_theta = 500_000` (Llama 3) or `1_000_000` (Qwen3), not legacy `10_000`. Use YaRN for dynamic context extension.
- **Residual Output Projection Init:** `std = 0.02 / sqrt(2 * n_layer)` on `o_proj` and `down_proj`.
- **Logit Z-Loss:** `w_z * mean(logsumexp(logits, dim=-1) ** 2)` with `w_z = 1e-5` (OLMo 2) or `1e-4` (PaLM).
- **Auxiliary-Loss-Free MoE (DeepSeek-V3):** Dynamic non-gradient routing bias `b_i` updated with `gamma=0.001` (main) -> `0.0` (final cooldown); complementary seq-wise balance `alpha=0.0001`.

## 2. Optimizers (`VERIFIED`)

- **Fused AdamW:** `betas=(0.9, 0.95)`, `weight_decay=0.1` (0 on norms, biases, and **embeddings**), `eps=1e-8`, `fused=True` on CUDA.
- **Muon + AdamW Hybrid (PyTorch 2.9+ `torch.optim.Muon`):**
  - **Muon** ONLY on 2D hidden weight matrices (attention & MLP projections).
  - **AdamW** on embeddings, `lm_head`, norms, biases, and 1D/0D params.
  - Defaults: `momentum=0.95`, `nesterov=True`, `ns_steps=5`, `ns_coefficients=(3.4445, -4.775, 2.0315)`, `adjust_lr_fn="match_rms_adamw"` (`0.2 * sqrt(max(A, B))`).
  - **FSDP2 warning:** Naive Muon on sharded 2D weights breaks Newton-Schulz orthogonality; all-gather the full matrix first or use FlexShard/MatrixFSDP.

## 3. WSD Schedule & Scaling Laws (`VERIFIED`)

- **WSD (`1 - sqrt` cooldown):** `lr(t) = lr_max * (1 - sqrt((t - T_0) / (T - T_0)))`, cooldown ratio **10–20%** of total steps/tokens.
- **Token/param ratios:** Chinchilla `~20×` active params; inference-optimal overtraining `100×–500×+` (Llama 3 8B: `~1,875×`).
- **muP width transfer (`m = n / n_base`):** Embed init `Θ(1)` / LR `1×`; Hidden init var `1/n` / LR `1/m`; Readout init var `1/n_base` / LR `1×` / logits `× 1/m`; Attention scale `1/d_head`. Verify with coordinate check (flat L1 curves across widths).
