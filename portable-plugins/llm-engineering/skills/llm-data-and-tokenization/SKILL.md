---
name: llm-data-and-tokenization
description: Use when curating LLM pre-training or SFT corpora, configuring MinHash deduplication, designing quality/annealing mixes, packing variable-length sequences, choosing/training BPE tokenizers, or selecting sharded token storage formats (memmap, MDS, Parquet).
---

# LLM Data & Tokenization

## Overview
Curate clean, deduplicated, leak-free token streams before spending GPU hours. Every silent data bug (cross-document attention leakage, `uint16` token overflow, unmasked empty rows, duplicate boilerplate) degrades loss and benchmarks without crashing.

## Hardware & Scale Gate

| Component | 1× 16–24GB GPU (Local Dev) | 1-node 4–8× GPU (Box/Cluster) |
| :--- | :--- | :--- |
| **Dedup (`datatrove`)** | 32-bit hashes or `num_buckets >= 16` to avoid RAM swap cliff | `HashConfig(hash_fc="sha1", precision=64)`, `num_buckets=14`, `hashes_per_bucket=8` |
| **Quality Scoring** | FastText CPU proxy (`fineweb-edu-fasttext-classifier`, >2k docs/s) or DCLM FastText | Batched transformer scorer (`Snowflake-arctic-embed-m` head) |
| **Packing** | `DataCollatorWithFlattening` + `flash_attention_2` (or explicit 4D block mask for SDPA) | Same + `bf16`; verify 2D `position_ids` |
| **Vocab & Dtype** | 32k–64k (`uint16`, max ID 65,535, 2 B/token) | 128k–152k (`uint32`, 4 B/token) |
| **Storage** | Local `numpy.memmap` | `numpy.memmap` on NVMe, or Mosaic `MDSWriter` (`.mds`, `zstd`) for S3/GCS |

## Core Rules & Workflow

1. **Validate raw JSONL first** using the bundled zero-dependency checker:
   ```bash
   python -B scripts/validate_corpus_jsonl.py train.jsonl --seq-len 4096 --max-dup-rate 0.05 --strict
   ```
   Supports `--text-field`, `--chars-per-token`, `--min-chars`, `--json`, and `--help`.
2. **Exact + Fuzzy Deduplication:** Run URL/exact dedup before `datatrove` 4-stage MinHash LSH (`n_grams=5`, `num_buckets=14`, `hashes_per_bucket=8`, 112 permutations, `t ≈ 0.719`). If `MinhashDedupBuckets` hits RAM pressure, raise `num_buckets` (`14 -> 16+`).
3. **Quality Filtering & Cooldown Mix:** Apply LID (`lid.176 >= 0.65`, or GlotLID for multilingual), heuristic filters, and classifier scoring (FineWeb-Edu `>= 3` or DCLM top 10%). Reserve **2–10%** of total pre-training tokens for WSD cooldown/annealing with purged raw web and upsampled math/code/instruction.
4. **Leak-Free Sequence Packing:** Use `DataCollatorWithFlattening(return_position_ids=True, separator_id=-100, return_flash_attn_kwargs=True)` with `attn_implementation="flash_attention_2"` and `remove_unused_columns=False`. Pre-filter empty rows (`len(input_ids) > 0`).
5. **Tokenizer & Storage Safety:** Always assert `max_token_id <= 65535` before writing `np.uint16`; otherwise use `np.uint32`. Use byte-fallback BPE and `\p{N}{1,3}` (Llama 3) or `\p{N}` (Qwen) digit splitting. Never stream raw Parquet inside PyTorch `DataLoader` for training; pre-tokenize to `memmap` or `.mds`.

## Runnable Packing Example

```python
from transformers import DataCollatorWithFlattening

# 1. Pre-filter empty rows before packing
ds = ds.filter(lambda x: len(x["input_ids"]) > 0)

# 2. Pack with boundary isolation (requires attn_implementation="flash_attention_2")
collator = DataCollatorWithFlattening(
    return_position_ids=True,
    separator_id=-100,
    return_flash_attn_kwargs=True,
)
# In TrainingArguments / SFTConfig: remove_unused_columns=False
```

## Common Mistakes & Rationalizations

| Excuse / Trap | Reality & Fix |
| :--- | :--- |
| "Packing runs without crashing on `sdpa`." | Silent cross-document attention leakage. Use `flash_attention_2` + `return_flash_attn_kwargs=True`, or pass an explicit 4D block-diagonal mask. |
| "Leave `remove_unused_columns=True`." | Trainer strips boundary metadata before the collator sees it, disabling packing isolation. Set `remove_unused_columns=False`. |
| "Use `uint16` for Llama 3 / Qwen to save disk." | Vocab > 65,535 silently wraps modulo 65,536. Use `uint32` or a `<=65,536` vocab tokenizer. Do not clip IDs. |
| "`GopherQualityFilter.max_non_alpha_words_ratio=0.8` drops non-alpha." | Misnomer: it actually enforces **min 80% alphabetic words**. |
| "Stream raw Parquet directly to save disk." | Poor random-access latency starves GPUs. Pre-tokenize to `numpy.memmap` or Mosaic `.mds`. |

## References & Siblings
- Full API signatures, OLMo 2 cooldown mix table, and MinHash S-curve math: [pipelines-and-tokenizers.md](./references/pipelines-and-tokenizers.md)
- Next lifecycle skill: `llm-architecture-and-pretraining`
