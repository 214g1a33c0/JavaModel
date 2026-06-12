from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from java_security_assistant.eval_utils import aggregate_scores, score_prediction
from java_security_assistant.prompting import load_text


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Evaluate the served Java security assistant.")
    parser.add_argument("--eval-file", required=True, help="Held-out JSONL file.")
    parser.add_argument("--endpoint", required=True, help="OpenAI-compatible chat completions endpoint.")
    parser.add_argument("--model", required=True, help="Served model name or path.")
    parser.add_argument("--system-prompt", default="prompts/system_prompt.txt", help="System prompt path.")
    parser.add_argument("--max-examples", type=int, default=50, help="Maximum examples to score.")
    return parser.parse_args()


def load_examples(path: str, max_examples: int) -> list[dict]:
    rows: list[dict] = []
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            rows.append(json.loads(line))
            if len(rows) >= max_examples:
                break
    return rows


def infer(endpoint: str, model: str, system_prompt: str, prompt: str) -> str:
    payload = {
        "model": model,
        "temperature": 0.0,
        "max_tokens": 1400,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": prompt},
        ],
    }
    response = requests.post(endpoint, json=payload, timeout=180)
    response.raise_for_status()
    data = response.json()
    return data["choices"][0]["message"]["content"]


def main() -> None:
    args = parse_args()
    system_prompt = load_text(ROOT / args.system_prompt)
    examples = load_examples(args.eval_file, args.max_examples)
    scores: list[dict] = []
    details: list[dict] = []

    for row in examples:
        prediction = infer(args.endpoint, args.model, system_prompt, row["prompt"])
        score = score_prediction(row, prediction)
        scores.append(score)
        details.append(
            {
                "id": row["id"],
                "family": row["family"],
                "score": score,
                "prediction_preview": prediction[:400],
            }
        )

    summary = {
        "examples_scored": len(details),
        "aggregate": aggregate_scores(scores),
        "details": details,
    }
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()

