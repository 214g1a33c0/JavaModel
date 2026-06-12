from __future__ import annotations

import argparse
import json
from pathlib import Path


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Filter a CVEFixes-style JSONL file down to Java-only records.")
    parser.add_argument("--input-jsonl", required=True, help="Source JSONL file.")
    parser.add_argument("--output-jsonl", required=True, help="Destination JSONL file.")
    return parser.parse_args()


def is_java_record(record: dict) -> bool:
    language = str(record.get("language", "")).lower()
    if language == "java":
        return True
    file_path = str(record.get("file_path", "")).lower()
    return file_path.endswith(".java")


def normalize_record(index: int, record: dict) -> dict | None:
    if not is_java_record(record):
        return None
    vulnerable_code = record.get("vulnerable_code") or record.get("before") or record.get("source_before")
    fixed_code = record.get("fixed_code") or record.get("after") or record.get("source_after")
    if not vulnerable_code or not fixed_code:
        return None
    cwe = record.get("cwe_id") or record.get("cwe") or "CWE-Unknown"
    summary = record.get("summary") or record.get("description") or "Java vulnerability fix example from CVEFixes."
    return {
        "id": f"cvefixes-java-{index:05d}",
        "family": "cvefixes_java",
        "prompt": (
            "Review the following Java code as an enterprise application security reviewer.\n"
            "Identify the vulnerability, explain it, assign a CWE and severity, and provide secure remediation.\n\n"
            "Java code:\n"
            f"```java\n{vulnerable_code.rstrip()}\n```"
        ),
        "completion": json.dumps(
            {
                "summary": summary,
                "vulnerabilities": [
                    {
                        "title": "Known Java vulnerability",
                        "cwe": cwe,
                        "severity": record.get("severity", "High"),
                        "explanation": summary,
                        "evidence": ["Derived from CVEFixes vulnerable revision."],
                        "weak_crypto": [],
                    }
                ],
                "secure_remediation": {
                    "strategy": "Apply the fixed revision and preserve its input validation and security controls.",
                    "fixed_code": fixed_code,
                },
                "pqc_readiness": {
                    "status": "Monitor",
                    "findings": ["PQC impact is unknown from the source metadata and should be assessed separately if asymmetric cryptography is involved."],
                },
                "pqc_migration_guidance": [
                    "Inventory whether the affected component uses RSA, EC, or certificate-based trust flows.",
                    "Keep algorithm and key handling behind an abstraction layer before larger PQC migration work.",
                ],
                "references": ["CVEFixes", "MITRE CWE"],
            },
            ensure_ascii=True,
        ),
        "expected_cwes": [cwe],
        "expected_severities": [record.get("severity", "High")],
        "expected_pqc_status": "Monitor",
        "expected_weak_crypto": [],
    }


def main() -> None:
    args = parse_args()
    input_path = Path(args.input_jsonl)
    output_path = Path(args.output_jsonl)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    kept = 0
    with input_path.open("r", encoding="utf-8") as source, output_path.open("w", encoding="utf-8") as target:
        for index, line in enumerate(source, start=1):
            if not line.strip():
                continue
            record = json.loads(line)
            normalized = normalize_record(index, record)
            if normalized is None:
                continue
            target.write(json.dumps(normalized, ensure_ascii=True) + "\n")
            kept += 1

    print(json.dumps({"output_jsonl": str(output_path), "kept_records": kept}, indent=2))


if __name__ == "__main__":
    main()
