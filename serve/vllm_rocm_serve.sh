#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "Usage: bash serve/vllm_rocm_serve.sh <merged-model-dir> [host] [port]"
  exit 1
fi

MODEL_DIR="$1"
HOST="${2:-0.0.0.0}"
PORT="${3:-8000}"

export HIP_VISIBLE_DEVICES="${HIP_VISIBLE_DEVICES:-0}"
export VLLM_WORKER_MULTIPROC_METHOD="${VLLM_WORKER_MULTIPROC_METHOD:-spawn}"

vllm serve "${MODEL_DIR}" \
  --host "${HOST}" \
  --port "${PORT}" \
  --dtype bfloat16 \
  --gpu-memory-utilization 0.92 \
  --max-model-len 4096 \
  --tensor-parallel-size 1
