#!/usr/bin/env python3
"""Build the wheel, unpack it somewhere with NO repository around, and check that secai works from there.

    python scripts/check_wheel.py

A source checkout hides packaging mistakes (the data folders sit beside the package, so every path resolves). This
removes the checkout: if a policy file, rule set, Docker template or web asset did not make it into the wheel, the
import below fails. Needs network access for pip's isolated build (it fetches setuptools).
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CHECK = r'''
import os, pathlib
import secai.paths as p
site = pathlib.Path(os.environ["SITE"]).resolve()      # resolve: /var is /private/var on macOS
assert p.DATA_ROOT == site / "secai" / "_data", p.DATA_ROOT
assert not (p._CHECKOUT / "policies").exists(), "a repository checkout is visible: the check proves nothing"
from secai.library import load_catalog, load_asvs, select_by_preset
from secai.secrets import load_rules
from secai.threatlib import load_catalog as threats
from secai.threat_checks import _tables
from secai.guides import attack_class_text, core_discipline
from secai.code_scan import LOCAL_RULES, CANDIDATE_RULES
from secai.security_test import DOCKERFILE
from secai.http_target import TARGET_DOCKERFILE_TEMPLATE
from secai.dynamic_scan import load_category_hints
import secai.web, secai.cli
checks = {
    "policies": len(load_catalog()) == 61, "asvs": len(load_asvs()) == 345,
    "baseline preset": len(select_by_preset("baseline")) == 15, "gitleaks rules": len(load_rules().rules) >= 220,
    "pytm threats": len(threats()) >= 100, "mitre ids": len(_tables()["cwe"]) > 900 and len(_tables()["atlas"]) > 100, "attack-class guide": len(attack_class_text("injection")) > 100,
    "domain guide": len(core_discipline("web-auth")) > 100, "default semgrep rules": any(LOCAL_RULES.glob("*.yaml")),
    "candidate semgrep rules": any(CANDIDATE_RULES.glob("*.yaml")), "runner Dockerfile": DOCKERFILE.is_file(),
    "target Dockerfile template": TARGET_DOCKERFILE_TEMPLATE.is_file(), "scan categories": len(load_category_hints()) == 12,
    "web assets": (p._PACKAGE / "static" / "app.js").is_file() and (p._PACKAGE / "static" / "index.html").is_file(),
}
failed = [k for k, ok in checks.items() if not ok]
print("installed copy:", "FAILED " + ", ".join(failed) if failed else f"all {len(checks)} checks passed")
raise SystemExit(1 if failed else 0)
'''


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        proc = subprocess.run([sys.executable, "-m", "pip", "wheel", str(ROOT), "--no-deps", "-w", str(tmp / "dist"), "-q"],
                              capture_output=True, text=True)
        wheels = list((tmp / "dist").glob("*.whl")) if (tmp / "dist").exists() else []
        if proc.returncode != 0 or len(wheels) != 1:
            print("could not build the wheel:\n" + (proc.stderr or proc.stdout)[-1500:])
            return 2
        site, cwd = tmp / "site", tmp / "cwd"
        site.mkdir(), cwd.mkdir()
        with zipfile.ZipFile(wheels[0]) as z:
            z.extractall(site)
            entry = next(n for n in z.namelist() if n.endswith("entry_points.txt"))
            assert "secai = secai.cli:main" in z.read(entry).decode(), "console script missing"
        print(f"wheel {wheels[0].name}: {len(list(site.rglob('*')))} entries, console script `secai` present")
        run = subprocess.run([sys.executable, "-c", CHECK], cwd=cwd, capture_output=True, text=True,
                             env={**__import__("os").environ, "PYTHONPATH": str(site), "SITE": str(site)})
        print(run.stdout.strip() or run.stderr.strip()[-1500:])
        return run.returncode


if __name__ == "__main__":
    sys.exit(main())
