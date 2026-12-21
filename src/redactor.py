from __future__ import annotations

import hashlib
from typing import Iterable

from src.policy import GovernancePolicy


def _hash_value(value: str, salt: str) -> str:
    digest = hashlib.sha256(f"{salt}:{value}".encode("utf-8")).hexdigest()
    return f"sha256:{digest[:12]}"


def _mask_value(value: str) -> str:
    if "@" in value:
        local, domain = value.split("@", 1)
        prefix = local[:1] if local else "*"
        return f"{prefix}***@{domain}"
    if len(value) <= 4:
        return "*" * len(value)
    return f"{'*' * (len(value) - 4)}{value[-4:]}"


def redact_rows(
    rows: Iterable[dict[str, str]],
    policy: GovernancePolicy,
    salt: str = "governance-default-salt",
) -> tuple[list[dict[str, str]], dict[str, int]]:
    redacted_rows: list[dict[str, str]] = []
    action_counts = {"keep": 0, "mask": 0, "hash": 0, "drop": 0}

    for row in rows:
        out_row: dict[str, str] = {}
        for col, raw_val in row.items():
            val = raw_val or ""
            rule = policy.rule_for(col)
            if rule.action == "drop":
                action_counts["drop"] += 1
                continue
            if not val:
                out_row[col] = val
                action_counts["keep"] += 1
                continue
            if rule.action == "mask":
                out_row[col] = _mask_value(val)
                action_counts["mask"] += 1
            elif rule.action == "hash":
                out_row[col] = _hash_value(val, salt)
                action_counts["hash"] += 1
            else:
                out_row[col] = val
                action_counts["keep"] += 1
        redacted_rows.append(out_row)

    return redacted_rows, action_counts