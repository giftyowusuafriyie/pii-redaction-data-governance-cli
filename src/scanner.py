from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable

PATTERNS: dict[str, re.Pattern[str]] = {
    "email": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    "phone": re.compile(r"(?:\+?\d{1,3}[\s-]?)?\(?\d{2,3}\)?[\s-]?\d{3}[\s-]?\d{4}\b"),
    "national_id": re.compile(r"\bGHA-\d{9}-\d\b|\b\d{3}-\d{2}-\d{4}\b"),
    "card_number": re.compile(r"\b(?:\d[ -]*?){13,16}\b"),
}


@dataclass(frozen=True)
class Finding:
    row_index: int
    column: str
    category: str
    match_count: int


def scan_rows(rows: Iterable[dict[str, str]]) -> list[Finding]:
    findings: list[Finding] = []
    for row_idx, row in enumerate(rows):
        for col, raw_val in row.items():
            val = (raw_val or "").strip()
            if not val:
                continue
            col_lower = col.lower()
            matched = False
            for category, pattern in PATTERNS.items():
                matches = pattern.findall(val)
                if matches:
                    findings.append(Finding(row_idx, col, category, len(matches)))
                    matched = True
            if not matched and any(k in col_lower for k in ("name", "email", "phone", "ssn", "ghana_card", "card")):
                findings.append(Finding(row_idx, col, "column_heuristic", 1))
    return findings
