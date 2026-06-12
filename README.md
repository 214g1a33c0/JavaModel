# Java Security Assistant PoC

This repository contains a two-day Proof-of-Concept for fine-tuning `Qwen/Qwen2.5-7B-Instruct` into a Java-aware security assistant that can:

- detect Java vulnerabilities
- assign CWE identifiers and severities
- explain findings
- generate secure Java remediations
- identify weak cryptography
- assess post-quantum cryptography readiness
- provide practical PQC migration guidance
- serve the resulting model with vLLM on ROCm

The implementation is intentionally optimized for delivery speed, demo quality, and operational reliability on AMD MI300X rather than maximum benchmark performance.

## What is included

- Synthetic Java security dataset generator for OWASP-style vulnerabilities and PQC migration cases
- Optional Java-only CVEFixes ingestion pipeline
- BF16 LoRA fine-tuning script for Qwen2.5-7B-Instruct
- Adapter merge/export flow for vLLM serving
- vLLM ROCm serve script
- Offline evaluation harness against a held-out JSONL set
- Prompt, schema, and runbook assets

## Recommended PoC workflow

1. Create the synthetic dataset.
2. Optionally enrich it with Java CVEFixes records if available locally.
3. Fine-tune Qwen2.5-7B-Instruct with BF16 LoRA.
4. Merge the adapter into a standalone model directory.
5. Serve the merged model using vLLM on ROCm.
6. Run the evaluation script against the served endpoint.

## Repository layout

```text
configs/                     Training hyperparameters and dataset settings
data/
  eval/                      Small manual evaluation set
docs/                        Design and execution runbook
prompts/                     System prompt and task framing
schemas/                     Structured response schema
scripts/                     Entry-point scripts for build/train/eval/serve
src/java_security_assistant/ Core dataset and evaluation helpers
serve/                       vLLM ROCm launch helper
```

## Quickstart

### 1. Install dependencies

Use a fresh Python environment on the Linux ROCm host.

```bash
python -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

### 2. Build the dataset

```bash
python scripts/build_synthetic_dataset.py \
  --output-dir data/generated/base \
  --target-size 1400 \
  --seed 7
```

Optional CVEFixes enrichment:

```bash
python scripts/ingest_cvefixes_java.py \
  --input-jsonl /path/to/cvefixes.jsonl \
  --output-jsonl data/generated/base/cvefixes_java.jsonl
```

To reshuffle the synthetic base set together with the enriched Java CVEFixes records:

```bash
python scripts/merge_jsonl_datasets.py \
  --base-dir data/generated/base \
  --extra-jsonl data/generated/base/cvefixes_java.jsonl \
  --output-dir data/generated/combined \
  --seed 7
```

### 3. Fine-tune

```bash
python scripts/train_lora.py \
  --config configs/train_qwen25_java_security.yaml \
  --train-file data/generated/base/train.jsonl \
  --validation-file data/generated/base/validation.jsonl \
  --output-dir outputs/qwen25-java-security-lora
```

### 4. Merge adapter

```bash
python scripts/merge_lora.py \
  --base-model Qwen/Qwen2.5-7B-Instruct \
  --adapter-dir outputs/qwen25-java-security-lora/checkpoint-final \
  --output-dir outputs/qwen25-java-security-merged
```

### 5. Serve with vLLM on ROCm

```bash
bash serve/vllm_rocm_serve.sh outputs/qwen25-java-security-merged
```

If the host-side Python vLLM install is troublesome, use the official ROCm container path documented in [docs/RUNBOOK.md](/d:/AI/JavaModel/docs/RUNBOOK.md:1).

### 6. Evaluate

```bash
python scripts/run_eval.py \
  --eval-file data/generated/base/test.jsonl \
  --endpoint http://localhost:8000/v1/chat/completions \
  --model outputs/qwen25-java-security-merged
```

## Expected dataset composition

The generator targets roughly `1200-1500` instruction examples and mixes:

- SQL injection
- command injection
- path traversal
- XXE
- insecure deserialization
- hardcoded secrets
- weak randomness
- weak password hashing
- insecure symmetric encryption
- trust-all TLS
- PQC readiness and migration scenarios

## Training profile for MI300X

Default settings are chosen for a single AMD Instinct MI300X with BF16:

- Base model: `Qwen/Qwen2.5-7B-Instruct`
- Fine-tuning: LoRA only
- Precision: BF16
- Context length: `4096`
- No quantization
- No RLHF/DPO
- No training from scratch

## Output contract

The assistant is trained to return structured JSON matching [schemas/security_review.schema.json](/d:/AI/JavaModel/schemas/security_review.schema.json:1), covering:

- vulnerabilities
- CWE IDs
- severities
- explanations
- secure remediation code
- weak cryptography observations
- PQC readiness
- migration guidance
- references

## Runbook

Implementation details, tradeoffs, and exact commands are documented in [docs/RUNBOOK.md](/d:/AI/JavaModel/docs/RUNBOOK.md:1).
