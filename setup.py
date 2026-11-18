"""Build hook: put secai's data folders inside the wheel (see secai/paths.py).

The policies, Semgrep rules, third-party catalogs and Docker templates live at the repository root so that they are easy
to read and edit; `pip install .` would otherwise leave them behind. This copies them to `secai/_data/` of the BUILD, so
an installed secai finds them at the same relative paths a source checkout does.
"""

import shutil
from pathlib import Path

from setuptools import setup
from setuptools.command.build_py import build_py

ROOT = Path(__file__).resolve().parent
DATA_DIRS = ["policies", "rules", "rules-candidates", "docker", "third_party"]
SKIP = shutil.ignore_patterns("__pycache__", "*.pyc", ".secai_target.Dockerfile*")


class BuildPy(build_py):
    def run(self):
        super().run()
        target = Path(self.build_lib) / "secai" / "_data"
        for name in DATA_DIRS:
            dest = target / name
            if dest.exists():
                shutil.rmtree(dest)
            shutil.copytree(ROOT / name, dest, ignore=SKIP)


setup(cmdclass={"build_py": BuildPy})
