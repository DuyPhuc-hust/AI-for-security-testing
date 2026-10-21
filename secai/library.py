"""The policy library: a large catalog of templates from which a scan selects a subset."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

import yaml

from .models import Policy

POLICY_DIR = Path(__file__).resolve().parent.parent / "policies"
CATALOG = POLICY_DIR / "catalog.yaml"
PRESETS = POLICY_DIR / "presets.yaml"


def load_catalog(path: Path = CATALOG) -> list[Policy]:
    return [Policy(**p) for p in yaml.safe_load(path.read_text(encoding="utf-8"))["policies"]]


def load_presets(path: Path = PRESETS) -> list[dict]:
    return yaml.safe_load(path.read_text(encoding="utf-8"))["presets"]


def resolve_preset(preset: dict, policies: list[Policy]) -> list[str]:
    """Policy ids selected by a preset, in catalog order."""
    if preset.get("all"):
        return [p.id for p in policies]
    ids, cats, tags = set(preset.get("ids", [])), set(preset.get("categories", [])), set(preset.get("tags", []))
    return [p.id for p in policies if p.id in ids or p.category in cats or tags & set(p.tags)]


def select_by_preset(preset_id: str, policies: list[Policy] | None = None) -> list[Policy]:
    policies = policies if policies is not None else load_catalog()
    for preset in load_presets():
        if preset["id"] == preset_id:
            wanted = set(resolve_preset(preset, policies))
            return [p for p in policies if p.id in wanted]
    raise ValueError(f"unknown preset {preset_id!r}")


def filter_policies(policies: list[Policy], category: str | None = None, tag: str | None = None,
                    severity: str | None = None, applies_to: str | None = None, q: str | None = None) -> list[Policy]:
    q = (q or "").lower()
    return [p for p in policies
            if (not category or p.category == category) and (not tag or tag in p.tags)
            and (not severity or p.severity == severity) and (not applies_to or applies_to in p.applies_to)
            and (not q or q in f"{p.id} {p.title} {p.requirement} {' '.join(p.tags)}".lower())]


def facets(policies: list[Policy]) -> dict:
    return {"categories": dict(sorted(Counter(p.category for p in policies).items())),
            "tags": dict(sorted(Counter(t for p in policies for t in p.tags).items())),
            "severities": dict(Counter(p.severity for p in policies))}
