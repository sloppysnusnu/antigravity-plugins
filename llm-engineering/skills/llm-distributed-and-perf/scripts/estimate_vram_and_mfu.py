#!/usr/bin/env python3
"""Estimate LLM training VRAM breakdown and MFU from step throughput.

Pure Python 3 standard library. Fails fast with non-zero exit code on invalid inputs.
"""
from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Dict, List

GIB = float(1024 ** 3)


def estimate_vram(
    params_b: float,
    layers: int,
    d_model: int,
    n_heads: int,
    seq_len: int,
    micro_batch: int,
    mode: str = "bf16",
    lora_rank: int = 16,
    gpus: int = 1,
    strategy: str = "single",
    grad_ckpt: str = "full",
    optimizer: str = "adamw",
    vram_gb: float = 24.0,
) -> Dict[str, Any]:
    if params_b <= 0:
        raise ValueError(f"--params-b must be > 0, got {params_b}")
    for name, val in [("layers", layers), ("d-model", d_model), ("n-heads", n_heads), ("seq-len", seq_len), ("micro-batch", micro_batch), ("gpus", gpus)]:
        if val <= 0:
            raise ValueError(f"--{name} must be > 0, got {val}")
    if mode in {"lora", "qlora"} and lora_rank <= 0:
        raise ValueError(f"--lora-rank must be > 0 for mode={mode}, got {lora_rank}")
    if vram_gb <= 0:
        raise ValueError(f"--vram-gb must be > 0, got {vram_gb}")
    if strategy == "single" and gpus != 1:
        raise ValueError(f"--strategy single requires --gpus 1, got {gpus}")
    if strategy in {"ddp", "fsdp2"} and gpus < 1:
        raise ValueError(f"--gpus must be >= 1, got {gpus}")

    n_params = params_b * 1e9
    shard_div = float(gpus) if strategy == "fsdp2" else 1.0

    opt_bytes_per_param = {"adamw": 8.0, "adamw8bit": 2.0, "sgd": 4.0}[optimizer]

    if mode == "bf16":
        weights_bytes = n_params * 2.0 / shard_div
        grads_bytes = n_params * 2.0 / shard_div
        master_and_opt_bytes = n_params * (4.0 + opt_bytes_per_param) / shard_div
        trainable_params = n_params
    elif mode == "lora":
        # Approximate all-linear LoRA trainable params per layer: 4 attn + 3 mlp ~ 14 * r * d_model
        trainable_params = layers * 14.0 * lora_rank * d_model
        weights_bytes = (n_params * 2.0 / shard_div) + (trainable_params * 2.0 / shard_div)
        grads_bytes = trainable_params * 2.0 / shard_div
        master_and_opt_bytes = trainable_params * (4.0 + opt_bytes_per_param) / shard_div
    else:  # qlora
        trainable_params = layers * 14.0 * lora_rank * d_model
        # NF4 + double quant = ~0.516 B/param
        weights_bytes = (n_params * 0.516) + (trainable_params * 2.0 / shard_div)
        grads_bytes = trainable_params * 2.0 / shard_div
        master_and_opt_bytes = trainable_params * (4.0 + opt_bytes_per_param) / shard_div

    # Activation memory per layer (Korthikanti et al. 2022, BF16 bytes)
    s, b, h, a = float(seq_len), float(micro_batch), float(d_model), float(n_heads)
    if grad_ckpt == "none":
        act_per_layer = s * b * h * (34.0 + 5.0 * a * s / h)
    elif grad_ckpt == "selective":
        act_per_layer = s * b * h * 34.0
    else:  # full
        act_per_layer = s * b * h * 2.0
    act_bytes = layers * act_per_layer

    # Fixed CUDA context + allocator overhead heuristic
    cuda_overhead_bytes = 1.5 * GIB
    total_bytes = weights_bytes + grads_bytes + master_and_opt_bytes + act_bytes + cuda_overhead_bytes
    total_gib = total_bytes / GIB

    utilization = total_gib / vram_gb
    if total_gib <= vram_gb * 0.85:
        verdict = "FITS"
    elif total_gib <= vram_gb:
        verdict = "TIGHT"
    else:
        verdict = "OOM"

    levers: List[str] = []
    if verdict in {"TIGHT", "OOM"}:
        if grad_ckpt != "full":
            levers.append("Enable --grad-ckpt full")
        if micro_batch > 1:
            levers.append("Reduce --micro-batch and increase gradient accumulation")
        if mode == "bf16" and strategy != "fsdp2":
            levers.append("Switch to --strategy fsdp2 (multi-GPU) or --mode lora/qlora")
        if optimizer == "adamw":
            levers.append("Use --optimizer adamw8bit (for QLoRA/LoRA)")

    return {
        "verdict": verdict,
        "vram_gb_per_gpu": vram_gb,
        "estimated_gib_per_gpu": round(total_gib, 3),
        "utilization_ratio": round(utilization, 4),
        "trainable_params_m": round(trainable_params / 1e6, 2),
        "breakdown_gib": {
            "weights": round(weights_bytes / GIB, 3),
            "gradients": round(grads_bytes / GIB, 3),
            "master_and_optimizer": round(master_and_opt_bytes / GIB, 3),
            "activations": round(act_bytes / GIB, 3),
            "cuda_overhead": round(cuda_overhead_bytes / GIB, 3),
        },
        "config": {
            "params_b": params_b,
            "mode": mode,
            "strategy": strategy,
            "gpus": gpus,
            "grad_ckpt": grad_ckpt,
            "optimizer": optimizer,
            "seq_len": seq_len,
            "micro_batch": micro_batch,
        },
        "levers": levers,
    }


def estimate_mfu(
    active_params_b: float,
    tokens_per_sec: float,
    gpus: int,
    peak_tflops: float,
    seq_len: int | None = None,
    layers: int | None = None,
    d_model: int | None = None,
) -> Dict[str, Any]:
    if active_params_b <= 0:
        raise ValueError(f"--active-params-b must be > 0, got {active_params_b}")
    if tokens_per_sec <= 0:
        raise ValueError(f"--tokens-per-sec must be > 0, got {tokens_per_sec}")
    if gpus <= 0:
        raise ValueError(f"--gpus must be > 0, got {gpus}")
    if peak_tflops <= 0:
        raise ValueError(f"--peak-tflops must be > 0, got {peak_tflops}")

    attn_args = (seq_len, layers, d_model)
    if any(x is not None for x in attn_args):
        if any(x is None or x <= 0 for x in attn_args):
            raise ValueError("--seq-len, --layers, and --d-model must all be provided and > 0 together")
        attn_flops_per_tok = 12.0 * float(layers) * float(d_model) * float(seq_len)
    else:
        attn_flops_per_tok = 0.0

    flops_per_token = 6.0 * active_params_b * 1e9 + attn_flops_per_tok
    achieved_tflops_total = (tokens_per_sec * flops_per_token) / 1e12
    achieved_tflops_per_gpu = achieved_tflops_total / float(gpus)
    mfu = achieved_tflops_per_gpu / peak_tflops

    warnings: List[str] = []
    if mfu > 1.0:
        warnings.append("MFU > 100%: verify --peak-tflops (dense BF16, FP32 acc on consumer GPUs) and --tokens-per-sec.")
    elif mfu < 0.25:
        warnings.append("MFU < 25%: check sequence packing, FlashAttention/SDPA backend, torch.compile, or data-loader stalls.")

    return {
        "flops_per_token": flops_per_token,
        "attn_flops_per_token": attn_flops_per_tok,
        "achieved_tflops_per_gpu": round(achieved_tflops_per_gpu, 2),
        "peak_tflops_per_gpu": peak_tflops,
        "mfu": round(mfu, 4),
        "mfu_pct": round(mfu * 100.0, 2),
        "warnings": warnings,
    }


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Estimate LLM training VRAM breakdown and MFU.")
    sub = p.add_subparsers(dest="cmd", required=True)

    pv = sub.add_parser("vram", help="Estimate per-GPU VRAM breakdown")
    pv.add_argument("--params-b", type=float, required=True)
    pv.add_argument("--layers", type=int, required=True)
    pv.add_argument("--d-model", type=int, required=True)
    pv.add_argument("--n-heads", type=int, required=True)
    pv.add_argument("--seq-len", type=int, required=True)
    pv.add_argument("--micro-batch", type=int, required=True)
    pv.add_argument("--mode", choices=["bf16", "lora", "qlora"], default="bf16")
    pv.add_argument("--lora-rank", type=int, default=16)
    pv.add_argument("--gpus", type=int, default=1)
    pv.add_argument("--strategy", choices=["single", "ddp", "fsdp2"], default="single")
    pv.add_argument("--grad-ckpt", choices=["none", "selective", "full"], default="full")
    pv.add_argument("--optimizer", choices=["adamw", "adamw8bit", "sgd"], default="adamw")
    pv.add_argument("--vram-gb", type=float, default=24.0)
    pv.add_argument("--json", action="store_true")

    pm = sub.add_parser("mfu", help="Compute Model FLOPs Utilization (MFU)")
    pm.add_argument("--active-params-b", type=float, required=True)
    pm.add_argument("--tokens-per-sec", type=float, required=True)
    pm.add_argument("--gpus", type=int, required=True)
    pm.add_argument("--peak-tflops", type=float, required=True)
    pm.add_argument("--seq-len", type=int, default=None)
    pm.add_argument("--layers", type=int, default=None)
    pm.add_argument("--d-model", type=int, default=None)
    pm.add_argument("--json", action="store_true")
    return p


def main(argv: List[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        if args.cmd == "vram":
            res = estimate_vram(
                params_b=args.params_b, layers=args.layers, d_model=args.d_model,
                n_heads=args.n_heads, seq_len=args.seq_len, micro_batch=args.micro_batch,
                mode=args.mode, lora_rank=args.lora_rank, gpus=args.gpus,
                strategy=args.strategy, grad_ckpt=args.grad_ckpt, optimizer=args.optimizer,
                vram_gb=args.vram_gb,
            )
        else:
            res = estimate_mfu(
                active_params_b=args.active_params_b, tokens_per_sec=args.tokens_per_sec,
                gpus=args.gpus, peak_tflops=args.peak_tflops, seq_len=args.seq_len,
                layers=args.layers, d_model=args.d_model,
            )
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(res, indent=2))
    elif args.cmd == "vram":
        b = res["breakdown_gib"]
        print(
            f"[{res['verdict']}] {res['estimated_gib_per_gpu']:.2f} / {res['vram_gb_per_gpu']:.1f} GiB "
            f"({res['utilization_ratio']*100:.1f}%)"
        )
        print(
            f"  weights={b['weights']:.2f}  grads={b['gradients']:.2f}  "
            f"master+opt={b['master_and_optimizer']:.2f}  act={b['activations']:.2f}  "
            f"overhead={b['cuda_overhead']:.2f} GiB"
        )
        for lever in res["levers"]:
            print(f"  LEVER: {lever}")
    else:
        print(
            f"MFU: {res['mfu_pct']:.2f}%  "
            f"({res['achieved_tflops_per_gpu']:.1f} / {res['peak_tflops_per_gpu']:.1f} TFLOPs/GPU)"
        )
        for w in res["warnings"]:
            print(f"  WARNING: {w}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
