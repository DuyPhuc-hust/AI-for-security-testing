"""Packaging: the data secai reads is found in a checkout and ships in the wheel."""

import ast
import re
try:
    import tomllib
except ModuleNotFoundError:   # Python 3.10
    import tomli as tomllib
from pathlib import Path

import secai.paths as paths

ROOT = Path(__file__).resolve().parent.parent
PYPROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def _names(specs):
    return {re.split(r"[<>=!~\[;\s]", s, maxsplit=1)[0].lower() for s in specs}


def test_in_a_checkout_the_data_root_is_the_repository():
    assert paths.DATA_ROOT == ROOT
    assert all((ROOT / d).is_dir() for d in paths.DATA_DIRS)


def test_every_data_path_the_code_reads_exists():
    """`DATA_ROOT / "a" / "b"` literals in secai/*.py: a typo here would only show up in a wheel or a rarely used module."""
    seen = 0
    for py in (ROOT / "secai").glob("*.py"):
        for m in re.finditer(r'DATA_ROOT((?:\s*/\s*"[^"]+")+)', py.read_text(encoding="utf-8")):
            parts = re.findall(r'"([^"]+)"', m.group(1))
            seen += 1
            assert (ROOT.joinpath(*parts)).exists(), f"{py.name}: DATA_ROOT / {'/'.join(parts)} does not exist"
            assert parts[0] in paths.DATA_DIRS, f"{py.name}: {parts[0]} is not copied into the wheel"
    assert seen >= 9


def test_the_build_hook_copies_the_same_folders_the_resolver_expects():
    tree = ast.parse((ROOT / "setup.py").read_text(encoding="utf-8"))
    listed = next(ast.literal_eval(n.value) for n in tree.body if isinstance(n, ast.Assign)
                  and any(getattr(t, "id", "") == "DATA_DIRS" for t in n.targets))
    assert listed == paths.DATA_DIRS


def test_pyproject_declares_the_console_script_and_the_runtime_dependencies():
    project = PYPROJECT["project"]
    assert project["scripts"] == {"secai": "secai.cli:main"} and project["requires-python"] == ">=3.10"
    runtime = _names(project["dependencies"])
    wanted = _names((ROOT / "requirements.txt").read_text(encoding="utf-8").split()) - {"pytest", "flask"}
    assert wanted <= runtime, f"in requirements.txt but not in pyproject: {sorted(wanted - runtime)}"
    assert {"pytest", "flask"} <= _names(project["optional-dependencies"]["dev"])
    assert "static/*" in PYPROJECT["tool"]["setuptools"]["package-data"]["secai"]


def test_the_web_assets_the_server_serves_are_in_the_package():
    for name in ("index.html", "app.js", "app.css"):
        assert (ROOT / "secai" / "static" / name).is_file()
