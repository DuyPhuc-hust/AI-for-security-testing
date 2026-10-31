#!/usr/bin/env python3
"""Regenerate third_party/mitre/ids.json: the identifiers (and names) of CWE weaknesses/categories, CAPEC attack patterns
and MITRE ATLAS techniques, so that the `references` of a threat can be checked offline ("does this id exist?").

    python scripts/import_mitre_ids.py CWE_XML CAPEC_XML ATLAS_YAML

The three inputs are downloaded from MITRE (see third_party/mitre/NOTICE.txt for the sources and the licence terms,
which require MITRE's copyright and licence to be reproduced with any copy). Only ids, names and the CAPEC status are kept.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from xml.etree import ElementTree

import yaml

OUT = Path(__file__).resolve().parent.parent / "third_party" / "mitre" / "ids.json"


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def xml_ids(path: Path, kinds: set[str]) -> dict[str, dict]:
    out = {}
    for _, el in ElementTree.iterparse(path):
        if _local(el.tag) in kinds and el.get("ID"):
            out[el.get("ID")] = {"name": el.get("Name", ""), "status": el.get("Status", "")}
            el.clear()
    return out


def main(cwe: Path, capec: Path, atlas: Path) -> None:
    atlas_doc = yaml.safe_load(atlas.read_text(encoding="utf-8"))
    techniques = {t["id"]: t["name"] for m in atlas_doc["matrices"] for t in m.get("techniques", [])}
    data = {"cwe": xml_ids(cwe, {"Weakness", "Category"}), "capec": xml_ids(capec, {"Attack_Pattern"}),
            "atlas": techniques, "atlas_version": str(atlas_doc.get("version", ""))}
    OUT.write_text(json.dumps(data, indent=0, ensure_ascii=False, sort_keys=True), encoding="utf-8")
    print(f"{len(data['cwe'])} CWE, {len(data['capec'])} CAPEC, {len(techniques)} ATLAS techniques -> {OUT}")


if __name__ == "__main__":
    main(*(Path(a) for a in sys.argv[1:4]))
