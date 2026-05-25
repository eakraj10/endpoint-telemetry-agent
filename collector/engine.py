"""
Detection engine. Loads YAML rules and matches events against them.

A rule matches when:
  - the event's `type` matches the rule's `event_type`
  - every condition in the rule's `match` block is satisfied

Match conditions support:
  - exact value:           name: bash
  - list (any of):         parent_name: [Microsoft Word, Microsoft Excel]
  - regex:                 path: {regex: "Library/LaunchAgents/.*\\.plist$"}
  - substring:             cmdline: {contains: "curl"}

This is a deliberately small subset of what Sigma or Splunk's SPL support,
but it's enough to express the rules that catch the most common ATT&CK
techniques relevant to endpoint detection.
"""
import re
import time
import yaml
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Optional


@dataclass
class Rule:
    id: str
    description: str
    event_type: str
    match: dict
    severity: str
    mitre_attack: str = ""

    def matches(self, event: dict) -> bool:
        if event.get("type") != self.event_type:
            return False
        for field, condition in self.match.items():
            value = event.get(field)
            if not _condition_matches(value, condition):
                return False
        return True


def _condition_matches(value, condition) -> bool:
    """Test one field against one condition."""
    if value is None:
        return False
    if isinstance(condition, list):
        return value in condition
    if isinstance(condition, dict):
        if "regex" in condition:
            return bool(re.search(condition["regex"], str(value)))
        if "contains" in condition:
            return condition["contains"] in str(value)
        if "endswith" in condition:
            return str(value).endswith(condition["endswith"])
        if "startswith" in condition:
            return str(value).startswith(condition["startswith"])
    # exact match
    return value == condition


@dataclass
class Alert:
    ts: float
    rule_id: str
    description: str
    severity: str
    mitre_attack: str
    event: dict

    def to_dict(self) -> dict:
        return asdict(self)


class RuleEngine:
    def __init__(self, rules: list[Rule]):
        self.rules = rules

    @classmethod
    def from_dir(cls, rules_dir: Path) -> "RuleEngine":
        """Load every .yml file in the rules directory."""
        rules = []
        for path in sorted(rules_dir.glob("*.yml")):
            with path.open() as f:
                data = yaml.safe_load(f)
            # Each file can contain a single rule or a list
            if isinstance(data, dict):
                data = [data]
            for r in data:
                rules.append(Rule(
                    id=r["id"],
                    description=r["description"],
                    event_type=r["event_type"],
                    match=r["match"],
                    severity=r.get("severity", "medium"),
                    mitre_attack=r.get("mitre_attack", ""),
                ))
        return cls(rules)

    def evaluate(self, event: dict) -> list[Alert]:
        out = []
        for rule in self.rules:
            if rule.matches(event):
                out.append(Alert(
                    ts=time.time(),
                    rule_id=rule.id,
                    description=rule.description,
                    severity=rule.severity,
                    mitre_attack=rule.mitre_attack,
                    event=event,
                ))
        return out
