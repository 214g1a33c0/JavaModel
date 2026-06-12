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

from java_security_assistant.prompting import build_user_prompt, load_text


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Send a Java review request to a vLLM endpoint.")
    parser.add_argument("--endpoint", default="http://localhost:8000/v1/chat/completions")
    parser.add_argument("--model", required=True)
    parser.add_argument("--java-file", required=True)
    parser.add_argument("--system-prompt", default="prompts/system_prompt.txt")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    system_prompt = load_text(ROOT / args.system_prompt)
    java_code = Path(args.java_file).read_text(encoding="utf-8")
    payload = {
        "model": args.model,
        "temperature": 0.0,
        "max_tokens": 1400,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": build_user_prompt(java_code)},
        ],
    }
    response = requests.post(args.endpoint, json=payload, timeout=180)
    response.raise_for_status()
    print(json.dumps(response.json(), indent=2))


if __name__ == "__main__":
    main()

