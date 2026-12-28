# LLM Data Pipelines, Packing, Tokenizers & Sharded Storage Reference

## 1. Deduplication (`datatrove` MinHash LSH)

4-stage pipeline: `MinhashDedupSignature` -> `MinhashDedupBuckets` -> `MinhashDedupCluster` -> `MinhashDedupFilter`.

Canonical FineWeb defaults (`VERIFIED`):
```python
from datatrove.pipeline.dedup.minhash import MinhashConfig
from datatrove.utils.hashing import HashConfig

MinhashConfig(
    hash_config=HashConfig(hash_fc="sha1", precision=64),  # 32-bit default; 64-bit recommended
    num_buckets=14,         # bands b
    hashes_per_bucket=8,    # rows r per band (112 total permutations)
    n_grams=5,              # word/token 5-gram shingles
)
```

- **S-curve match probability:** $P(\text{match} \mid s) = 1 - (1 - s^r)^b$, inflection $t \approx (1/b)^{1/r}$.
- For $b=14, r=8$: $t \approx 0.719$; $P(0.75) \approx 77\%$, $P(0.80) \approx 92\%$, $P(0.85) \approx 98.8\%$.
- Run URL/exact document dedup *before* fuzzy MinHash to shrink cluster graphs.
- Watch RAM spikes in `MinhashDedupBuckets` with 64-bit hashes; raise `num_buckets` (e.g., 14 -> 16+) to cap per-bucket RAM.

## 2. Filtering & Quality Classifiers

| Filter / Classifier | Key Defaults / Thresholds | Notes |
| :--- | :--- | :--- |
| FastText LID (`lid.176` / `lid.218`) | English score `>= 0.65` | Use **GlotLID** for 1,000+ languages |
| `GopherQualityFilter` | `min_doc_words=50`, `max_doc_words=100_000`, `min_avg_word_length=3`, `max_avg_word_length=10`, `max_symbol_to_word_ratio=0.1`, `min_stop_words=2` | **Bug:** `max_non_alpha_words_ratio=0.8` actually enforces **min 80% alphabetic words** |
| `C4QualityFilter` | `min_num_sentences=5`, `min_num_words=3`, `max_word_length=1000` | FineWeb sets `filter_no_terminal_punct=False` |
| DCLM FastText (`fasttext-oh-eli5`) | `wordNgrams=2`, keep **top 10%** | Broadening past 15–20% hurts MMLU |
| FineWeb-Edu scorer | Score `>= 3` / 5 (~8.7–10% retention) | CPU proxy: `kenhktsui/fineweb-edu-fasttext-classifier` (>2k docs/s) |

## 3. Domain Mixing & Annealing (WSD Cooldown)

- Reserve **2–10%** of total pretraining tokens for cooldown/annealing with raw web purged and math/code/instruction upsampled.
- Reference **OLMo 2 (`Dolmino Mix 1124`)** 50B / 100B / 300B cooldown mixes:
  - DCLM Baseline: 47.2% / 50.2% / 51.9%
  - FLAN: 16.6% / 16.7% / 11.3%
  - peS2o (STEM): 5.85% / 9.52% / 19.4%
  - Wikipedia / Wikibooks: 7.11% / 3.57% / 4.86%
  - StackExchange: 2.45% / 2.47% / 1.68%
  - Stage 2 Math Mix: 20.8% / 17.5% / 10.8%

## 4. Sequence Packing API (`transformers` + `flash_attention_2`)

```python
from transformers import DataCollatorWithFlattening

collator = DataCollatorWithFlattening(
    return_position_ids=True,       # resets to 0 per packed document
    separator_id=-100,              # CrossEntropyLoss ignore_index
    return_flash_attn_kwargs=True,  # emits cu_seq_lens_q/k, max_length_q/k
)
```
- **Required:** `attn_implementation="flash_attention_2"` (or explicit 4D block-diagonal mask if using SDPA).
- **Required:** `remove_unused_columns=False` in `TrainingArguments` / `SFTConfig`.
- **Required:** Pre-filter empty rows (`len(input_ids) > 0`).

## 5. Tokenizers & Storage Sizing

- Common vocab sizes: `cl100k_base` (~100,256), Llama 3 (128,256), Qwen 2.5/3 (151,643+), `o200k_base` (~200,019), Gemma 2 (256,000).
- **Digit splitting:** Llama 3 uses `\p{N}{1,3}`; Qwen 2.5 uses `\p{N}`.
- **Storage dtypes:**
  - `uint16`: max ID **65,535**, 2 bytes/token (1B tokens = 2.0 GB).
  - `uint32`: max ID **4,294,967,295**, 4 bytes/token (1B tokens = 4.0 GB).
- **Formats:** Local NVMe -> `numpy.memmap`; Cloud object store -> Mosaic `MDSWriter` (`.mds`, `size_limit='64mb'`, optional `zstd`); Parquet -> curation/interchange lake only.
