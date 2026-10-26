"""Where secai's data lives (policies, Semgrep rules, third-party catalogs, Docker templates).

From a source checkout the data sits next to the package, at the repository root. In an installed wheel the build step
(setup.py) copies the same folders to `secai/_data/`, so the same relative paths work in both places.
"""

from __future__ import annotations

from pathlib import Path

_PACKAGE = Path(__file__).resolve().parent
_CHECKOUT = _PACKAGE.parent

# a source checkout has `policies/` beside the package; an installed copy carries it in `_data/`
DATA_ROOT = _CHECKOUT if (_CHECKOUT / "policies" / "catalog.yaml").is_file() else _PACKAGE / "_data"

# folders the wheel must carry (the keys are repo-relative; `third_party` is filtered to what the code reads)
DATA_DIRS = ["policies", "rules", "rules-candidates", "docker", "third_party"]
