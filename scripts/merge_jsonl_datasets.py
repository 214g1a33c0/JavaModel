from __future__ import annotations

import argparse
import json
import random
from pathlib import Path


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Merge the synthetic dataset with an extra JSONL file and resplit it.")
    parser.add_argument("--base-dir", required=True, help="Directory with train.jsonl, validation.jsonl, and test.jsonl.")
    parser.add_argument("--extra-jsonl", required=True, help="Additional JSONL file to merge in.")
    parser.add_argument("--output-dir", required=True, help="Directory for the merged split files.")
    parser.add_argument("--seed", type=int, default=7, help="Shuffle seed.")
    return parser.parse_args()


def read_jsonl(path: Path) -> list[dict]:
    rows: list[dict] = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=True) + "\n")


def main() -> None:
    args = parse_args()
    base_dir = Path(args.base_dir)
    output_dir = Path(args.output_dir)
    rows = (
        read_jsonl(base_dir / "train.jsonl")
        + read_jsonl(base_dir / "validation.jsonl")
        + read_jsonl(base_dir / "test.jsonl")
        + read_jsonl(Path(args.extra_jsonl))
    )

    random.Random(args.seed).shuffle(rows)
    total = len(rows)
    train_end = int(total * 0.9)
    validation_end = int(total * 0.95)

    write_jsonl(output_dir / "train.jsonl", rows[:train_end])
    write_jsonl(output_dir / "validation.jsonl", rows[train_end:validation_end])
    write_jsonl(output_dir / "test.jsonl", rows[validation_end:])
    (output_dir / "manifest.json").write_text(
        json.dumps(
            {
                "total_examples": total,
                "train_examples": train_end,
                "validation_examples": validation_end - train_end,
                "test_examples": total - validation_end,
                "seed": args.seed,
                "source_base_dir": str(base_dir),
                "source_extra_jsonl": str(Path(args.extra_jsonl)),
            },
            indent=2,
        ),
        encoding="utf-8",
    )


if __name__ == "__main__":
    main()

