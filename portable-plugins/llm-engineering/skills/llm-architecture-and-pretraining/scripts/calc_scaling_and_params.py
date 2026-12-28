#!/usr/bin/env python3
"""Compute exact dense/GQA/MoE parameter counts, 6ND FLOPs, scaling budgets, and WSD steps.

Pure Python 3 standard library. Fails fast with non-zero exit code on invalid inputs.
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from typing import Any, Dict, List


def calc_scaling_and_params(
    layers: int,
    d_model: int,
    n_heads: int,
    n_kv_heads: int,
    d_ff: int,
    vocab_size: int,
    tied_embeddings: bool = False,
    num_experts: int = 1,
    top_k: int = 1,
    tokens_per_param: float = 20.0,
    global_batch_tokens: int | None = None,
    warmup_ratio: float = 0.02,
    decay_ratio: float = 0.10,
) -> Dict[str, Any]:
    for name, val in [
        ("layers", layers),
        ("d_model", d_model),
        ("n_heads", n_heads),
        ("n_kv_heads", n_kv_heads),
        ("d_ff", d_ff),
        ("vocab_size", vocab_size),
        ("num_experts", num_experts),
        ("top_k", top_k),
    ]:
        if val <= 0:
            raise ValueError(f"--{name.replace('_', '-')} must be > 0, got {val}")
    if d_model % n_heads != 0:
        raise ValueError(f"d_model ({d_model}) must be divisible by n_heads ({n_heads})")
    if n_heads % n_kv_heads != 0:
        raise ValueError(f"n_heads ({n_heads}) must be divisible by n_kv_heads ({n_kv_heads})")
    if not (1 <= top_k <= num_experts):
        raise ValueError(f"top_k ({top_k}) must satisfy 1 <= top_k <= num_experts ({num_experts})")
    if tokens_per_param <= 0:
        raise ValueError(f"--tokens-per-param must be > 0, got {tokens_per_param}")
    if global_batch_tokens is not None and global_batch_tokens <= 0:
        raise ValueError(f"--global-batch-tokens must be > 0, got {global_batch_tokens}")
    if warmup_ratio < 0 or decay_ratio < 0 or (warmup_ratio + decay_ratio) >= 1.0:
        raise ValueError(
            f"warmup_ratio ({warmup_ratio}) and decay_ratio ({decay_ratio}) must be >= 0 and sum < 1.0"
        )

    head_dim = d_model // n_heads
    kv_dim = n_kv_heads * head_dim

    embed_params = vocab_size * d_model
    lm_head_params = 0 if tied_embeddings else vocab_size * d_model

    # GQA attention projections (no bias): q, k, v, o
    attn_per_layer = d_model * d_model + 2 * (d_model * kv_dim) + d_model * d_model

    # SwiGLU FFN per expert (no bias): gate, up, down
    ffn_per_expert = 3 * d_model * d_ff
    router_per_layer = (d_model * num_experts) if num_experts > 1 else 0
    ffn_total_per_layer = ffn_per_expert * num_experts + router_per_layer
    ffn_active_per_layer = ffn_per_expert * top_k + router_per_layer

    # RMSNorm: 2 per layer + 1 final norm
    norm_per_layer = 2 * d_model
    final_norm = d_model

    total_params = (
        embed_params
        + lm_head_params
        + layers * (attn_per_layer + ffn_total_per_layer + norm_per_layer)
        + final_norm
    )
    active_params = (
        embed_params
        + lm_head_params
        + layers * (attn_per_layer + ffn_active_per_layer + norm_per_layer)
        + final_norm
    )

    non_embed_total = total_params - embed_params - lm_head_params
    non_embed_active = active_params - embed_params - lm_head_params

    target_tokens = int(round(active_params * tokens_per_param))
    chinchilla_20x_tokens = active_params * 20
    overtrain_100x_tokens = active_params * 100
    overtrain_200x_tokens = active_params * 200
    flops_6nd = 6.0 * active_params * target_tokens

    result: Dict[str, Any] = {
        "architecture": {
            "layers": layers,
            "d_model": d_model,
            "n_heads": n_heads,
            "n_kv_heads": n_kv_heads,
            "head_dim": head_dim,
            "d_ff": d_ff,
            "recommended_swiglu_d_ff": 256 * ((int(8 * d_model / 3) + 255) // 256),
            "vocab_size": vocab_size,
            "tied_embeddings": tied_embeddings,
            "num_experts": num_experts,
            "top_k": top_k,
            "residual_proj_init_std": round(0.02 / math.sqrt(2.0 * layers), 6),
        },
        "params": {
            "embedding": embed_params,
            "lm_head": lm_head_params,
            "attn_per_layer": attn_per_layer,
            "ffn_total_per_layer": ffn_total_per_layer,
            "ffn_active_per_layer": ffn_active_per_layer,
            "norms_total": layers * norm_per_layer + final_norm,
            "non_embed_total": non_embed_total,
            "non_embed_active": non_embed_active,
            "total_params": total_params,
            "active_params": active_params,
            "total_params_b": round(total_params / 1e9, 4),
            "active_params_b": round(active_params / 1e9, 4),
        },
        "scaling": {
            "tokens_per_param": tokens_per_param,
            "target_tokens": target_tokens,
            "target_tokens_b": round(target_tokens / 1e9, 4),
            "chinchilla_20x_tokens_b": round(chinchilla_20x_tokens / 1e9, 4),
            "overtrain_100x_tokens_b": round(overtrain_100x_tokens / 1e9, 4),
            "overtrain_200x_tokens_b": round(overtrain_200x_tokens / 1e9, 4),
            "flops_6nd": flops_6nd,
            "flops_6nd_e21": round(flops_6nd / 1e21, 4),
        },
    }

    if global_batch_tokens is not None:
        total_steps = math.ceil(target_tokens / global_batch_tokens)
        warmup_steps = int(round(total_steps * warmup_ratio))
        decay_steps = int(round(total_steps * decay_ratio))
        stable_steps = max(0, total_steps - warmup_steps - decay_steps)
        result["wsd_schedule"] = {
            "global_batch_tokens": global_batch_tokens,
            "total_steps": total_steps,
            "warmup_ratio": warmup_ratio,
            "decay_ratio": decay_ratio,
            "warmup_steps": warmup_steps,
            "stable_steps": stable_steps,
            "decay_steps": decay_steps,
        }

    return result


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Compute dense/GQA/MoE active & total params, 6ND FLOPs, scaling budgets, and WSD steps."
    )
    p.add_argument("--layers", type=int, required=True)
    p.add_argument("--d-model", type=int, required=True)
    p.add_argument("--n-heads", type=int, required=True)
    p.add_argument("--n-kv-heads", type=int, required=True)
    p.add_argument("--d-ff", type=int, required=True)
    p.add_argument("--vocab-size", type=int, required=True)
    p.add_argument("--tied-embeddings", action="store_true")
    p.add_argument("--num-experts", type=int, default=1)
    p.add_argument("--top-k", type=int, default=1)
    p.add_argument("--tokens-per-param", type=float, default=20.0)
    p.add_argument("--global-batch-tokens", type=int, default=None)
    p.add_argument("--warmup-ratio", type=float, default=0.02)
    p.add_argument("--decay-ratio", type=float, default=0.10)
    p.add_argument("--json", action="store_true")
    return p


def main(argv: List[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        res = calc_scaling_and_params(
            layers=args.layers,
            d_model=args.d_model,
            n_heads=args.n_heads,
            n_kv_heads=args.n_kv_heads,
            d_ff=args.d_ff,
            vocab_size=args.vocab_size,
            tied_embeddings=args.tied_embeddings,
            num_experts=args.num_experts,
            top_k=args.top_k,
            tokens_per_param=args.tokens_per_param,
            global_batch_tokens=args.global_batch_tokens,
            warmup_ratio=args.warmup_ratio,
            decay_ratio=args.decay_ratio,
        )
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(res, indent=2))
    else:
        pr = res["params"]
        sc = res["scaling"]
        ar = res["architecture"]
        print(
            f"Params: total={pr['total_params']:,} ({pr['total_params_b']:.4f}B)  "
            f"active={pr['active_params']:,} ({pr['active_params_b']:.4f}B)"
        )
        print(
            f"  embed={pr['embedding']:,}  lm_head={pr['lm_head']:,}  "
            f"attn/layer={pr['attn_per_layer']:,}  res_init_std={ar['residual_proj_init_std']}"
        )
        print(
            f"Scaling (@{sc['tokens_per_param']}x active): target={sc['target_tokens_b']:.2f}B tokens  "
            f"6ND={sc['flops_6nd_e21']:.3f}e21 FLOPs"
        )
        print(
            f"  budgets: 20x={sc['chinchilla_20x_tokens_b']:.2f}B  "
            f"100x={sc['overtrain_100x_tokens_b']:.2f}B  200x={sc['overtrain_200x_tokens_b']:.2f}B"
        )
        if "wsd_schedule" in res:
            w = res["wsd_schedule"]
            print(
                f"WSD ({w['total_steps']} steps @ {w['global_batch_tokens']:,} tok/step): "
                f"warmup={w['warmup_steps']}  stable={w['stable_steps']}  decay={w['decay_steps']}"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
