from __future__ import annotations

from pathlib import Path


def load_text(path: str | Path) -> str:
    return Path(path).read_text(encoding="utf-8").strip()


def build_user_prompt(java_code: str) -> str:
    return (
        "Review the following Java code as an enterprise application security reviewer.\n"
        "Identify vulnerabilities, weak cryptography, and post-quantum migration concerns.\n"
        "Return only the required JSON structure.\n\n"
        "Java code:\n"
        "```java\n"
        f"{java_code.rstrip()}\n"
        "```"
    )

