"""Regulatory mapping: record types, decision-pathway rules and regulatory requirements (config/regulatory_map.toml).

The mapping is validated when it is loaded: every requirement must name a known framework, evidence type, rule and
check, so a typo fails at start-up instead of silently reporting an obligation as met.
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from datetime import datetime
from functools import lru_cache
from pathlib import Path

from aiqf.scenarios import ROOT

MAP_FILE = ROOT / "config" / "regulatory_map.toml"
CHECKS = {"chain_integrity": "every envelope hash, link, commitment and operator signature verifies",
          "anchored": "the control plane has countersigned the operation's current head"}


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    record_type: str
    field: str | None
    equals: object
    ref_type: str | None = None
    direction: str = "outbound"
    within_days: float | None = None
    from_field: str | None = None
    to_field: str | None = None

    def applies(self, record_type: str, fields: dict) -> bool | None:
        """True / False, or None when the condition field is absent from the record."""
        if record_type != self.record_type:
            return False
        if self.field is None:
            return True
        if self.field not in fields:
            return None
        return fields[self.field] == self.equals

    def holds(self, fields: dict, outbound_types: list[str], inbound_types: list[str]) -> tuple[bool, str]:
        if self.ref_type:
            pool = outbound_types if self.direction == "outbound" else inbound_types
            ok = self.ref_type in pool
            verb = "cites" if self.direction == "outbound" else "is cited by"
            return ok, (f"{verb} a {self.ref_type} record" if ok else f"no linked {self.ref_type} record ({self.direction})")
        a, b = fields.get(self.from_field), fields.get(self.to_field)
        if a is None or b is None:
            return False, f"{self.to_field} not recorded"
        days = (datetime.fromisoformat(b) - datetime.fromisoformat(a)).total_seconds() / 86400
        ok = days <= self.within_days
        return ok, f"{self.from_field} -> {self.to_field}: {days:.1f} days (limit {self.within_days:g})"


@dataclass(frozen=True)
class Requirement:
    id: str
    framework: str
    ref: str
    title: str
    evidence: tuple[str, ...]
    rules: tuple[str, ...] = ()
    checks: tuple[str, ...] = ()


@dataclass
class Mapping:
    record_types: dict[str, dict]
    rules: dict[str, Rule]
    frameworks: dict[str, dict]
    requirements: list[Requirement] = field(default_factory=list)

    def fields_of(self, record_type: str) -> list[str]:
        return list(self.record_types[record_type]["fields"])

    def public(self) -> dict:
        return {"record_types": self.record_types,
                "pathway_rules": [r.__dict__ for r in self.rules.values()],
                "checks": CHECKS,
                "frameworks": self.frameworks,
                "requirements": [r.__dict__ for r in self.requirements],
                "disclaimer": "Illustrative engineering interpretations of the cited provisions, not legal advice."}


def parse(doc: dict) -> Mapping:
    types = doc["record_types"]
    for k, t in types.items():
        unknown = set(t.get("personal_data", [])) - set(t["fields"])
        if unknown:
            raise ValueError(f"record type {k}: personal_data names unknown fields {sorted(unknown)}")
    rules = {}
    for r in doc.get("pathway_rules", []):
        a, q = r["applies_to"], r["requires"]
        if a["record_type"] not in types or (q.get("ref_type") and q["ref_type"] not in types):
            raise ValueError(f"pathway rule {r['id']} names an unknown record type")
        if a.get("field") and a["field"] not in types[a["record_type"]]["fields"]:
            raise ValueError(f"pathway rule {r['id']} conditions on unknown field {a['field']}")
        if not q.get("ref_type") and not (q.get("within_days") and q.get("from_field") and q.get("to_field")):
            raise ValueError(f"pathway rule {r['id']} must require a ref_type or a within_days interval")
        if q.get("direction", "outbound") not in ("outbound", "inbound"):
            raise ValueError(f"pathway rule {r['id']}: direction must be outbound or inbound")
        rules[r["id"]] = Rule(r["id"], r["title"], a["record_type"], a.get("field"), a.get("equals"),
                              q.get("ref_type"), q.get("direction", "outbound"), q.get("within_days"),
                              q.get("from_field"), q.get("to_field"))
    frameworks = doc["frameworks"]
    reqs = []
    for r in doc.get("requirements", []):
        req = Requirement(r["id"], r["framework"], r["ref"], r["title"], tuple(r.get("evidence", [])),
                          tuple(r.get("rules", [])), tuple(r.get("checks", [])))
        if req.framework not in frameworks:
            raise ValueError(f"requirement {req.id}: unknown framework {req.framework}")
        bad = [e for e in req.evidence if e not in types] + [x for x in req.rules if x not in rules] + \
              [c for c in req.checks if c not in CHECKS]
        if bad:
            raise ValueError(f"requirement {req.id} refers to unknown evidence/rules/checks {bad}")
        if not (req.evidence or req.rules or req.checks):
            raise ValueError(f"requirement {req.id} is supported by nothing")
        reqs.append(req)
    if len({r.id for r in reqs}) != len(reqs):
        raise ValueError("duplicate requirement ids")
    return Mapping(types, rules, frameworks, reqs)


@lru_cache(maxsize=4)
def load(path: str | Path = MAP_FILE) -> Mapping:
    return parse(tomllib.loads(Path(path).read_text()))
