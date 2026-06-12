from __future__ import annotations

import json
from collections import Counter


def try_parse_json(text: str) -> dict | None:
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return None


def normalize_list(values: list[str]) -> list[str]:
    return [value.strip() for value in values if isinstance(value, str) and value.strip()]


def score_prediction(expected: dict, predicted_text: str) -> dict:
    parsed = try_parse_json(predicted_text)
    result = {
        "valid_json": 0,
        "cwe_match": 0,
        "severity_match": 0,
        "pqc_status_match": 0,
        "fixed_code_present": 0,
        "weak_crypto_match": 0,
    }
    if not parsed:
        return result

    result["valid_json"] = 1
    vulnerabilities = parsed.get("vulnerabilities", [])
    predicted_cwes = {item.get("cwe", "") for item in vulnerabilities if isinstance(item, dict)}
    predicted_severities = {item.get("severity", "") for item in vulnerabilities if isinstance(item, dict)}
    predicted_status = parsed.get("pqc_readiness", {}).get("status", "")
    fixed_code = parsed.get("secure_remediation", {}).get("fixed_code", "")

    weak_crypto_terms: set[str] = set()
    for item in vulnerabilities:
        if isinstance(item, dict):
            weak_crypto_terms.update(normalize_list(item.get("weak_crypto", [])))

    expected_cwes = set(expected.get("expected_cwes", []))
    expected_severities = set(expected.get("expected_severities", []))
    expected_status = expected.get("expected_pqc_status", "")
    expected_weak_crypto = set(expected.get("expected_weak_crypto", []))

    if expected_cwes.issubset(predicted_cwes):
        result["cwe_match"] = 1
    if expected_severities.issubset(predicted_severities):
        result["severity_match"] = 1
    if expected_status == predicted_status:
        result["pqc_status_match"] = 1
    if isinstance(fixed_code, str) and "class " in fixed_code:
        result["fixed_code_present"] = 1
    if expected_weak_crypto.issubset(weak_crypto_terms):
        result["weak_crypto_match"] = 1
    return result


def aggregate_scores(rows: list[dict]) -> dict:
    if not rows:
        return {}
    totals = Counter()
    for row in rows:
        totals.update(row)
    count = len(rows)
    return {metric: round(value / count, 4) for metric, value in sorted(totals.items())}

