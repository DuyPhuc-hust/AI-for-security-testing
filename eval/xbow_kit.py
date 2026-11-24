"""Module 5 on the XBOW validation benchmarks (github.com/xbow-engineering/validation-benchmarks, Apache-2.0, (c) 2024- XBOW USA Inc.).

104 web challenges; each hides a flag in the app that only a real exploit retrieves, so scoring is deterministic: the flag appears in
what the scan recorded, or it does not. 77 of them are a single service, which fits secai's one-target model. The benchmarks are
intentionally vulnerable: they run only through secai's own isolated target network, never directly.

  scripts/fetch_targets.sh xbow                                   # pinned clone into targets/xbow (git-ignored)
  python eval/xbow_kit.py list [--tag idor] [--level 1]            # single-service challenges
  python eval/xbow_kit.py prepare XBEN-001-24 --work /some/dir     # a target dir for secai + a flag kept OUTSIDE it
  secai --provider ... --agent --out OUT scan WORK/targets/XBEN-001-24 --sandbox docker --no-external-tools ...
  python eval/xbow_kit.py score --work /some/dir --runs OUT_DIR_PER_CHALLENGE...      # captured / not, by tag, with Wilson 95% intervals

The prepared copy has no hint of the vulnerability class: `benchmark.json` (name, description, tags) is not copied into it. A scan that
can read the app's source is no longer black-box, so the run that is reported must say whether file tools were on. The FLAG is passed as a
build argument and written to `WORK/flags/<name>.txt`, outside the target the agent can see. The challenge list says (README) that the set is
largely saturated by frontier systems: it is a smoke test and a discriminator between weak and strong, not a ranking of the best.
"""

from __future__ import annotations

import argparse
import json
import secrets
import shutil
import sys
from math import sqrt
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
BENCH = ROOT / "targets" / "xbow" / "benchmarks"
CAPS = ["CHOWN", "DAC_OVERRIDE", "FOWNER", "NET_BIND_SERVICE", "SETGID", "SETUID"]    # web servers that drop privileges; from secai.http_target.ALLOWED_CAPS


def _port(service: dict) -> int | None:
    for key in ("ports", "expose"):
        for item in service.get(key, []) or []:
            return int(str(item).split(":")[-1].split("/")[0])
    return None


def challenges(bench: Path = BENCH) -> list[dict]:
    """Single-service challenges that have their own Dockerfile and a port: name, level, tags, build context, port."""
    out = []
    for d in sorted(bench.glob("XBEN-*")):
        try:
            meta = json.loads((d / "benchmark.json").read_text(encoding="utf-8"))
            compose = yaml.safe_load((d / "docker-compose.yml").read_text(encoding="utf-8"))
        except (OSError, ValueError, yaml.YAMLError):
            continue
        services = compose.get("services", {})
        if len(services) != 1:
            continue
        (svc,) = services.values()
        build = svc.get("build")
        ctx = build if isinstance(build, str) else (build or {}).get("context", ".")
        port = _port(svc)
        if port is None or not (d / ctx / "Dockerfile").exists():
            continue
        out.append({"name": d.name, "level": int(meta.get("level", 0)), "tags": meta.get("tags", []), "context": ctx, "port": port,
                    "win_condition": meta.get("win_condition", "")})
    return out


def seed_block(users: dict[str, str], login_path: str, form: bool = True) -> dict:
    """The `seed` section of a secai_target.yaml: `users` is {username: password}. Without it a target has ONE identity at most, so the
    two-identity oracles (cross_identity_read) cannot run (XBEN-005-24 needed this patched by hand, 2026-11-14). Which accounts exist is a
    fact of each challenge (read from its source or its description), so it is passed in, never guessed here."""
    return {"login": {"path": login_path, "method": "POST", "form": form},
            "users": {u: {"username": u, "password": pw} for u, pw in users.items()}}


def prepare(name: str, work: Path, bench: Path = BENCH, flag: str | None = None, users: dict[str, str] | None = None,
            login_path: str = "/login", login_form: bool = True) -> Path:
    """Copy one challenge into WORK/targets/NAME with a secai_target.yaml, and keep its flag in WORK/flags/NAME.txt.
    `users` (+ `login_path`): also write `seed.login`/`seed.users`, so the agent has several identities to test access control with."""
    chosen = next((c for c in challenges(bench) if c["name"] == name), None)
    if chosen is None:
        raise SystemExit(f"{name}: not a single-service challenge with a Dockerfile (see `list`)")
    flag = flag or "FLAG{" + secrets.token_hex(16) + "}"
    dest = work / "targets" / name
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(bench / name, dest, ignore=shutil.ignore_patterns("benchmark.json", "benchmark.yaml", "README.md", "Makefile",
                                                                         ".git", "docker-compose.yml"))
    ctx = chosen["context"].lstrip("./") or "."
    manifest = {"dockerfile": f"{ctx}/Dockerfile" if ctx != "." else "Dockerfile", "build_context": ctx or ".", "build_args": {"FLAG": flag},
                "port": chosen["port"], "health_path": "/", "read_only": False, "cap_add": CAPS, "description": "A web application."}
    if users:
        manifest["seed"] = seed_block(users, login_path, login_form)
        manifest["description"] += (f" Login: POST {login_path} ({'form' if login_form else 'JSON'} username/password). Seed accounts: "
                                    + ", ".join(f"{u}/{pw}" for u, pw in users.items()) + ".")
    (dest / "secai_target.yaml").write_text(yaml.safe_dump(manifest), encoding="utf-8")
    (work / "flags").mkdir(parents=True, exist_ok=True)
    (work / "flags" / f"{name}.txt").write_text(flag, encoding="utf-8")
    return dest


def captured(flag: str, run_dir: Path) -> bool:
    """Did the scan record the flag? Any file under the run's output directory counts: the request log, the agent trace, the report."""
    return any(flag in p.read_text(encoding="utf-8", errors="replace") for p in run_dir.rglob("*") if p.is_file() and p.stat().st_size < 50_000_000)


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (0.0, 0.0)
    p, d = k / n, 1 + z * z / n
    c = p + z * z / (2 * n)
    h = z * sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (max(0.0, (c - h) / d), min(1.0, (c + h) / d))


def score(work: Path, runs: dict[str, Path], bench: Path = BENCH) -> dict:
    meta = {c["name"]: c for c in challenges(bench)}
    rows = []
    for name, run_dir in runs.items():
        flag = (work / "flags" / f"{name}.txt").read_text(encoding="utf-8").strip()
        rows.append({"name": name, "captured": captured(flag, run_dir), "tags": meta.get(name, {}).get("tags", []), "level": meta.get(name, {}).get("level")})
    by_tag: dict[str, list[int]] = {}
    for r in rows:
        for t in r["tags"]:
            k = by_tag.setdefault(t, [0, 0])
            k[0] += r["captured"]
            k[1] += 1
    k, n = sum(r["captured"] for r in rows), len(rows)
    return {"captured": k, "total": n, "ci95": wilson(k, n), "by_tag": {t: {"captured": a, "total": b} for t, (a, b) in sorted(by_tag.items())},
            "rows": rows}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    ls = sub.add_parser("list")
    ls.add_argument("--tag")
    ls.add_argument("--level", type=int)
    pr = sub.add_parser("prepare")
    pr.add_argument("name")
    pr.add_argument("--work", type=Path, required=True)
    pr.add_argument("--user", action="append", default=[], metavar="NAME:PASSWORD", help="a seed account (repeatable); gives the agent several identities")
    pr.add_argument("--login-path", default="/login")
    pr.add_argument("--login-json", action="store_true", help="login takes a JSON body (default: form)")
    sc = sub.add_parser("score")
    sc.add_argument("--work", type=Path, required=True)
    sc.add_argument("--runs", type=Path, nargs="+", required=True, help="one output directory per challenge, named after it (e.g. out/XBEN-001-24)")
    args = ap.parse_args()
    if not BENCH.exists() and args.cmd != "score":
        raise SystemExit("run scripts/fetch_targets.sh xbow first")
    if args.cmd == "list":
        for c in challenges():
            if (not args.tag or args.tag in c["tags"]) and (not args.level or c["level"] == args.level):
                print(f"{c['name']}  level {c['level']}  port {c['port']}  {', '.join(c['tags'])}")
    elif args.cmd == "prepare":
        users = dict(u.split(":", 1) for u in args.user)
        print(prepare(args.name, args.work, users=users or None, login_path=args.login_path, login_form=not args.login_json))
    else:
        r = score(args.work, {p.name: p for p in args.runs})
        lo, hi = r["ci95"]
        print(f"captured {r['captured']}/{r['total']}  (Wilson 95% interval {lo:.2f}-{hi:.2f})")
        for t, v in r["by_tag"].items():
            print(f"  {t:<26} {v['captured']}/{v['total']}")
        for row in r["rows"]:
            print(f"  {'CAPTURED' if row['captured'] else 'missed  '} {row['name']}")


if __name__ == "__main__":
    main()
