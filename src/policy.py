from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class FieldRule:
    action: str  # "keep" | "mask" | "hash" | "drop"
    risk: str = "low"


@dataclass(frozen=True)
class GovernancePolicy:
    version: str
    fail_on_high_risk: bool
    fields: dict[str, FieldRule]

    @classmethod
    def load(cls, path: Path) -> "GovernancePolicy":
        data = json.loads(path.read_text(encoding="utf-8"))
        rules = {
            col: FieldRule(action=cfg["action"], risk=cfg.get("risk", "medium"))
            for col, cfg in data.get("fields", {}).items()
        }
        return cls(
            version=str(data.get("version", "1.0")),
            fail_on_high_risk=bool(data.get("fail_on_high_risk", False)),
            fields=rules,
        )

    def rule_for(self, column: str) -> FieldRule:
        return self.fields.get(column.lower(), FieldRule(action="keep", risk="low"))