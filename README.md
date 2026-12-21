<<<<<<< HEAD
# pii-redaction-data-governance-cli
=======
# PII Redaction & Data Governance CLI

A policy-driven Python CLI for scanning CSV datasets for PII, applying deterministic redaction (`drop`, `hash`, `mask`, `keep`), generating JSON audit reports, and gating CI/CD runs on high- or critical-risk findings.

## Features
- Pattern and column-heuristic PII scanning (`email`, `phone`, `national_id` including Ghana Card format, `card_number`).
- JSON-configurable governance policies (`policies/default_policy.json`).
- Salted SHA-256 pseudonymization and reversible-style masking (`src/redactor.py`).
- Audit summary export (`reports/audit.json`) and non-zero exit gate (`exit code 2`) on high/critical risk detections.

## Quickstart
```powershell
python -m unittest discover -s tests -v
python -m src.cli --input sample_data\customers.csv --policy policies\default_policy.json --output-csv reports\redacted.csv --report-json reports\audit.json
>>>>>>> 9155989 (Build PII redaction and data governance CLI with audit reporting and tests)
