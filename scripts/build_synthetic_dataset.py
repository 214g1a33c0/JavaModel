from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from java_security_assistant.dataset_builder import build_dataset, split_dataset, write_jsonl


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Build a synthetic Java security training dataset.")
    parser.add_argument("--output-dir", required=True, help="Directory for train/validation/test JSONL files.")
    parser.add_argument("--target-size", type=int, default=1400, help="Approximate total example count.")
    parser.add_argument("--seed", type=int, default=7, help="Random seed.")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    examples = build_dataset(target_size=args.target_size, seed=args.seed)
    train, validation, test = split_dataset(examples, seed=args.seed)

    write_jsonl(output_dir / "train.jsonl", train)
    write_jsonl(output_dir / "validation.jsonl", validation)
    write_jsonl(output_dir / "test.jsonl", test)

    manifest = {
        "total_examples": len(examples),
        "train_examples": len(train),
        "validation_examples": len(validation),
        "test_examples": len(test),
        "seed": args.seed,
        "target_size": args.target_size,
        "families": sorted({example.family for example in examples}),
    }
    (output_dir / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
