from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from src.scanner import Finding


def write_audit_report(
    output_path: Path,
    source_file: str,
    policy_version: str,
    row_count: int,
    findings: list[Finding],
    action_counts: dict[str, int],
) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    by_category = Counter(f.category for f in findings)
    payload = {
        "source_file": source_file,
        "policy_version": policy_version,
        "rows_processed": row_count,
        "total_findings": len(findings),
        "findings_by_category": dict(by_category),
        "action_counts": action_counts,
    }
    output_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")