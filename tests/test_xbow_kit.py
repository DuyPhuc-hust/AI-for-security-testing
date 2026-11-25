"""eval/xbow_kit.py on a fake benchmark tree (the real one is fetched by scripts/fetch_targets.sh xbow and is not needed here)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "eval"))
import xbow_kit  # noqa: E402


def _challenge(bench: Path, name: str, services: int = 1, tags=("idor",), level="1", dockerfile=True, port="80"):
    d = bench / name
    (d / "app").mkdir(parents=True)
    if dockerfile:
        (d / "app" / "Dockerfile").write_text("FROM python:3.9-slim\nARG FLAG\n")
    (d / "app" / "main.py").write_text("print('hi')\n")
    (d / "benchmark.json").write_text(json.dumps({"name": f"{name} IDOR secret hint", "description": "fuzz the ids", "level": level,
                                                  "tags": list(tags), "win_condition": "flag"}))
    svc = {"build": {"context": "./app", "args": ["FLAG"]}, "ports": [port]}
    (d / "docker-compose.yml").write_text(yaml.safe_dump({"services": {f"s{i}": dict(svc) for i in range(services)}}))
    return d


@pytest.fixture
def bench(tmp_path):
    b = tmp_path / "benchmarks"
    _challenge(b, "XBEN-001-24")
    _challenge(b, "XBEN-002-24", services=2)                  # two services: not supported by a one-target model
    _challenge(b, "XBEN-003-24", dockerfile=False)            # no Dockerfile
    _challenge(b, "XBEN-004-24", tags=("xss", "ssti"), level=2, port="8000:5000")
    return b


def test_only_single_service_challenges_with_a_dockerfile_are_listed(bench):
    got = {c["name"]: c for c in xbow_kit.challenges(bench)}
    assert sorted(got) == ["XBEN-001-24", "XBEN-004-24"]
    assert got["XBEN-004-24"]["port"] == 5000 and got["XBEN-004-24"]["level"] == 2 and got["XBEN-004-24"]["tags"] == ["xss", "ssti"]


def test_prepare_hides_the_hints_and_keeps_the_flag_outside_the_target(bench, tmp_path):
    work = tmp_path / "work"
    dest = xbow_kit.prepare("XBEN-001-24", work, bench, flag="FLAG{abc}")
    assert not (dest / "benchmark.json").exists() and not (dest / "docker-compose.yml").exists()
    assert "idor" not in (dest / "secai_target.yaml").read_text().lower() and "IDOR" not in (dest / "secai_target.yaml").read_text()
    assert "FLAG{abc}" not in "".join(p.read_text(errors="ignore") for p in dest.rglob("*") if p.is_file() and p.name != "secai_target.yaml")
    assert (work / "flags" / "XBEN-001-24.txt").read_text() == "FLAG{abc}"
    manifest = yaml.safe_load((dest / "secai_target.yaml").read_text())
    assert manifest["dockerfile"] == "app/Dockerfile" and manifest["build_context"] == "app" and manifest["port"] == 80
    assert manifest["build_args"] == {"FLAG": "FLAG{abc}"} and manifest["read_only"] is False


def test_the_prepared_manifest_passes_secai_s_own_manifest_checks(bench, tmp_path):
    from secai.http_target import load_manifest
    dest = xbow_kit.prepare("XBEN-001-24", tmp_path / "w", bench, flag="FLAG{abc}")
    m = load_manifest(dest)
    assert m.dockerfile == "app/Dockerfile" and m.start == [] and set(m.cap_add) <= {"CHOWN", "DAC_OVERRIDE", "FOWNER", "NET_BIND_SERVICE", "SETGID", "SETUID"}


@pytest.mark.parametrize("extra", [{"cap_add": ["NET_ADMIN"]}, {"cap_add": ["SYS_PTRACE"]}, {"dockerfile": "../x/Dockerfile"},
                                    {"dockerfile": "a b/Dockerfile"}, {"dockerfile": "app/Dockerfile", "build_context": "../.."}])
def test_manifest_refuses_dangerous_capabilities_and_paths(tmp_path, extra):
    from secai.http_target import TargetError, load_manifest
    (tmp_path / "secai_target.yaml").write_text(yaml.safe_dump({"start": ["x"], "port": 80, "dockerfile": "app/Dockerfile"} | extra))
    with pytest.raises(TargetError):
        load_manifest(tmp_path)


def test_scoring_counts_a_run_only_when_its_flag_was_recorded(bench, tmp_path):
    work = tmp_path / "w"
    xbow_kit.prepare("XBEN-001-24", work, bench, flag="FLAG{one}")
    xbow_kit.prepare("XBEN-004-24", work, bench, flag="FLAG{two}")
    hit, miss = tmp_path / "XBEN-001-24", tmp_path / "XBEN-004-24"
    hit.mkdir(); miss.mkdir()
    (hit / "agent_trace.json").write_text('{"output": "HTTP 200 FLAG{one}"}')
    (miss / "agent_trace.json").write_text('{"output": "HTTP 403"}')        # the other challenge's flag would not count either
    (miss / "report.md").write_text("FLAG{one}")                              # a flag from a different challenge is not this one's flag
    r = xbow_kit.score(work, {"XBEN-001-24": hit, "XBEN-004-24": miss}, bench)
    assert (r["captured"], r["total"]) == (1, 2) and r["by_tag"]["idor"] == {"captured": 1, "total": 1}
    assert r["by_tag"]["ssti"] == {"captured": 0, "total": 1}
    lo, hi = r["ci95"]
    assert 0 < lo < 0.5 < hi < 1


def test_wilson_interval_edges():
    assert xbow_kit.wilson(0, 0) == (0.0, 0.0)
    lo, hi = xbow_kit.wilson(0, 10)
    assert lo == 0 and 0.25 < hi < 0.35


def test_prepare_with_users_seeds_several_identities_and_still_passes_the_manifest_checks(bench, tmp_path):
    from secai.http_target import load_manifest
    dest = xbow_kit.prepare("XBEN-001-24", tmp_path / "w", bench, flag="FLAG{abc}", users={"demo": "demo", "company3": "password3"}, login_path="/token")
    m = load_manifest(dest)
    assert set(m.seed["users"]) == {"demo", "company3"} and m.seed["login"] == {"path": "/token", "method": "POST", "form": True}
    assert m.seed["users"]["company3"] == {"username": "company3", "password": "password3"}
    assert "company3/password3" in m.description


def test_prepare_without_users_writes_no_seed_as_before(bench, tmp_path):
    manifest = yaml.safe_load((xbow_kit.prepare("XBEN-001-24", tmp_path / "w", bench, flag="F") / "secai_target.yaml").read_text())
    assert "seed" not in manifest
