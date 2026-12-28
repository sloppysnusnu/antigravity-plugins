# Distributed Training, VRAM, MFU & Debugging Reference

## 1. PyTorch FSDP2 & DCP (`VERIFIED`)

- **Strict TorchTitan wrap order:** `PP -> TP -> Activation Checkpointing (use_reentrant=False) -> torch.compile -> FSDP2 (fully_shard)`.
- Apply `fully_shard` **bottom-up** (transformer blocks first, root module last).
- Instantiate `AdamW` **after** `fully_shard` so optimizer tracks `DTensor` shards.
- `reshard_after_forward=True` ≈ ZeRO-3 (lowest VRAM); `False` ≈ ZeRO-2 (faster, higher VRAM).
- **DCP checkpointing:** Use `torch.distributed.checkpoint` with `get_model_state_dict` / `set_model_state_dict` + `StateDictOptions(full_state_dict=True, cpu_offload=True)` for consolidated export.

## 2. SDPA & `torchao` FP8 (`VERIFIED`)

- Use `from torch.nn.attention import SDPBackend, sdpa_kernel` (replaces deprecated `torch.backends.cuda.sdp_kernel`).
- Hopper `sm_90`: `attn_implementation="flash_attention_3"` (CUDA >= 12.3). Ampere/Ada: `"flash_attention_2"` or `"sdpa"`.
- `torchao` FP8 requires compute capability `>= 8.9` (`sm_89` Ada / `sm_90` Hopper / `sm_100` Blackwell MXFP8), and `in_features`/`out_features % 16 == 0`. Ampere `sm_80` (A100) has no native FP8.

## 3. Single-Node NCCL Env Vars (`VERIFIED`)

- `export TORCH_NCCL_ASYNC_ERROR_HANDLING=1` (replaces deprecated `NCCL_ASYNC_ERROR_HANDLING`).
- `export TORCH_NCCL_ENABLE_MONITORING=1` and `export TORCH_NCCL_HEARTBEAT_TIMEOUT_SEC=600`.
- `export NCCL_IB_DISABLE=1` on consumer boxes without InfiniBand.
- Consumer PCIe hangs (e.g., multi-RTX 4090): try `export NCCL_P2P_LEVEL=PIX` first; fallback `export NCCL_P2P_DISABLE=1`.

## 4. VRAM & MFU Constants (`VERIFIED`)

- **ZeRO/FSDP2 persistent bytes/param:** `16 * N` (BF16 weights 2B + BF16 grads 2B + FP32 master 4B + AdamW `m,v` 8B).
- **Activation bytes/layer (Korthikanti 2022, BF16):** `s * b * h * (34 + 5 * a * s / h)`. Selective AC drops `5*a*s/h`. Full AC ≈ `2 * s * b * h`.
- **QLoRA NF4:** `4.5 bpw` (`0.5625 B`) no DQ; `4.127 bpw` (`0.516 B`) with double quant.
- **Peak Dense BF16 TFLOP/s:** A100 SXM4 `312` | H100 SXM5 `989` | B200 SXM6 `2250` | RTX 4090 `165.2` (FP32 acc) | RTX 5090 `209.5` (FP32 acc) / `419` (FP16 acc).
