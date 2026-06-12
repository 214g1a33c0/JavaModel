# Runbook

## Goal

Fine-tune `Qwen/Qwen2.5-7B-Instruct` into a Java security assistant within a two-day PoC window using BF16 LoRA on AMD MI300X and serve the merged model with vLLM on ROCm.

## Design choices

### Why Qwen2.5-7B-Instruct

- Strong general instruction following
- Good code competence for a 7B-class model
- Long native context, while training is intentionally capped to `4096` for cost and stability
- Easy deployment path with Hugging Face and vLLM

### Why LoRA in BF16

- Fits the two-day timeline
- Avoids full-model fine-tuning cost and operational risk
- Uses MI300X memory headroom without 4-bit complexity
- Keeps deployment simple after adapter merge

### Why synthetic Java data

- The requested scope is Java-specific
- High-quality, controlled examples are more valuable than large noisy corpora in a short PoC
- Synthetic generation lets us enforce the exact output schema, CWE mapping, secure code style, and PQC fields

## Dataset strategy

### Primary sources inside the PoC

- Synthetic Java OWASP-style dataset
- Synthetic Java PQC readiness and migration dataset
- Optional local Java CVEFixes enrichment

### Target size

Generate about `1400` total examples:

- `~1000` vulnerability and remediation examples
- `~400` PQC readiness and crypto-agility examples

### Example families

- `CWE-89` SQL injection
- `CWE-78` command injection
- `CWE-22` path traversal
- `CWE-611` XXE
- `CWE-502` insecure deserialization
- `CWE-798` hardcoded secrets
- `CWE-330` weak randomness
- `CWE-328` weak password hashing
- `CWE-327` insecure cipher choice
- `CWE-295` trust-all TLS

### PQC coverage

- RSA key establishment and certificate use
- ECDSA and ECDH dependencies
- Crypto agility gaps
- Storage and protocol assumptions that block hybrid migration
- Practical migration steps around ML-KEM, ML-DSA, and SLH-DSA adoption planning

## Training profile

### Default hyperparameters

- Context length: `4096`
- Precision: `bf16`
- Optimizer: `adamw_torch`
- LoRA rank: `32`
- LoRA alpha: `64`
- LoRA dropout: `0.05`
- Epochs: `3`
- Micro-batch: `2`
- Gradient accumulation: `8`

### Expected runtime

The runtime depends on storage speed, ROCm stack quality, and final dataset size. For a `1200-1500` example dataset, a single MI300X should be sufficient for a same-day training cycle with room left for one retune if the first pass is weak.

## Serving profile

Merge the LoRA adapter before vLLM serving. This avoids extra moving parts and gives the cleanest demo.

Recommended serve shape:

- Tensor parallel size: `1`
- Data type: `bfloat16`
- Max model length: `4096`
- OpenAI-compatible chat endpoint

### ROCm serving options

#### Preferred for this repo

- Install vLLM in the host Python environment and use [serve/vllm_rocm_serve.sh](/d:/AI/JavaModel/serve/vllm_rocm_serve.sh:1)
- This keeps local paths simple for merged model testing

#### Fast fallback

- Use the official ROCm container image: `vllm/vllm-openai-rocm:latest`
- This is the most reliable fallback when host package versions drift
- Mount the Hugging Face cache and the merged model directory into the container

Example:

```bash
docker run --rm \
  --group-add=video \
  --cap-add=SYS_PTRACE \
  --security-opt seccomp=unconfined \
  --device /dev/kfd \
  --device /dev/dri \
  -v ~/.cache/huggingface:/root/.cache/huggingface \
  -v /models/qwen25-java-security-merged:/model \
  -p 8000:8000 \
  --ipc=host \
  vllm/vllm-openai-rocm:latest \
  --model /model \
  --dtype bfloat16 \
  --max-model-len 4096
```

## Evaluation strategy

The included evaluation script scores:

- valid JSON rate
- presence of expected CWE values
- presence of expected severities
- remediation code presence
- PQC status match
- weak-crypto keyword recall

This is intentionally lightweight and fast enough for repeated PoC iterations.

## Two-day plan

### Day 1

1. Build the synthetic dataset and optional enrichment set.
2. Run the first LoRA fine-tuning job.
3. Validate sample outputs locally with held-out prompts.

### Day 2

1. Adjust prompt and dataset balance if first outputs are inconsistent.
2. Re-run or continue training if needed.
3. Merge the adapter.
4. Serve with vLLM.
5. Run evaluation and capture demo prompts.

## External references used for this PoC design

- Qwen2.5-7B-Instruct model card: https://huggingface.co/Qwen/Qwen2.5-7B-Instruct
- TRL SFT Trainer docs: https://huggingface.co/docs/trl/en/sft_trainer
- vLLM GPU and ROCm install docs: https://docs.vllm.ai/en/latest/getting_started/installation/gpu/
- NIST FIPS 203 ML-KEM: https://csrc.nist.gov/pubs/fips/203/final
- NIST FIPS 204 ML-DSA: https://csrc.nist.gov/pubs/fips/204/final
- NIST FIPS 205 SLH-DSA: https://csrc.nist.gov/pubs/fips/205/final
