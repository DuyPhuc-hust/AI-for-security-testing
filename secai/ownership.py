"""Which package a file belongs to: the nearest enclosing directory (below the project root) that holds a package manifest.

Found on a Laravel CMS (5562 code files): 351 findings, 166 in the CMS's own modules (`platform/core`, `platform/plugins`, each with its own composer.json), 160 in translation files and
1 in the project's own code. A reader needs to see that split first. The label comes from the STRUCTURE of the tree (a directory that declares itself a package), not from a list of
folder names: no `vendor`, `platform`, `lang` or `node_modules` is written anywhere here.

It is a label, never a filter. A flaw in a bundled package is still a flaw, and a monorepo's own packages are packages too, so nothing is hidden or demoted because of it; the report only
groups. The one registry is the set of manifest file names, which is what each ecosystem calls "this directory is a package" (an ecosystem not listed gives no label, never a wrong one).
A JSON manifest counts only when it declares a `name`: a bare `{"type": "module"}` in a subfolder is configuration, not a package. Any other JSON file that declares both a `name` and a `version`
counts too (content, not file name).
"""

from __future__ import annotations

import json
from pathlib import Path

# manifest file -> whether it must declare a "name" to count
MANIFESTS = {"composer.json": True, "package.json": True, "go.mod": False, "pom.xml": False, "build.gradle": False, "build.gradle.kts": False, "Cargo.toml": False,
             "pyproject.toml": False, "setup.py": False, "setup.cfg": False, "Gemfile": False, "mix.exs": False, "pubspec.yaml": False, "Package.swift": False}


MAX_IDENTITY_BYTES = 200_000


def _json_identity(directory: Path) -> bool:
    """A JSON file directly in the directory that gives a `name` and a `version`, whatever the file is called: that is how a package says what it is (found on a CMS whose plugins
    declare themselves in `plugin.json`, a name no registry would list)."""
    try:
        candidates = sorted(p for p in directory.iterdir() if p.suffix == ".json" and p.is_file() and p.stat().st_size <= MAX_IDENTITY_BYTES)[:20]
    except OSError:
        return False
    for path in candidates:
        try:
            data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            continue
        if isinstance(data, dict) and all(isinstance(data.get(k), str) and data[k].strip() for k in ("name", "version")):
            return True
    return False


def _declares_package(directory: Path) -> bool:
    for name, needs_name in MANIFESTS.items():
        path = directory / name
        if not path.is_file():
            continue
        if not needs_name:
            return True
        try:
            if path.stat().st_size > MAX_IDENTITY_BYTES:
                continue
            data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            continue
        if isinstance(data, dict) and isinstance(data.get("name"), str) and data["name"].strip():
            return True
    return _json_identity(directory)


def package_of(rel_file: str, root: Path, cache: dict[str, bool] | None = None) -> str:
    """The relative directory of the nearest package below `root` that contains the file, or '' when the file belongs to the project root itself."""
    cache = {} if cache is None else cache
    parent = Path(rel_file).parent
    while str(parent) not in ("", "."):
        key = str(parent)
        if key not in cache:
            cache[key] = _declares_package(root / parent)
        if cache[key]:
            return key
        parent = parent.parent
    return ""


def label_packages(findings: list, root: Path) -> dict[str, int]:
    """Set `Finding.package` in place; returns {package directory: number of findings} for the nested packages."""
    cache: dict[str, bool] = {}
    counts: dict[str, int] = {}
    for f in findings:
        f.package = package_of(f.file, root, cache)
        if f.package:
            counts[f.package] = counts.get(f.package, 0) + 1
    return counts
