"""Measure the oracles of module 5 on OWASP VulnerableApp (sasanlabs, Apache-2.0), a second application they were not written against.

    docker run -d --rm -p 127.0.0.1:19090:9090 sasanlabs/owasp-vulnerableapp
    python eval/oracle_vulnerableapp.py [--port 19090] [--json out.json]

The app lists its own endpoints at /VulnerableApp/scanner/ with a variant per level (UNSECURE or SECURE) and the weakness class, so the ground truth comes from the application, not from me. Probes are run on every
level of three classes with an oracle (path traversal, SQL injection of any kind, open redirect). UNSECURE levels get progressively stronger filters; a miss there means the oracle's generic payloads do not
get through that filter, not that the oracle gave a wrong answer; SECURE levels must confirm nothing. The query parameter of each class is the one the app's page uses (a fixed table below, taken from the app).
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).parent))
from evaluate import wilson  # noqa: E402

from secai import oracles  # noqa: E402
from secai.oracles import Resp  # noqa: E402


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


OPENER = urllib.request.build_opener(_NoRedirect)


def get(url: str) -> Resp:
    try:
        with OPENER.open(urllib.request.Request(url), timeout=15) as r:
            return Resp(r.status, r.read().decode("utf-8", "replace"), {k.lower(): v for k, v in r.headers.items()})
    except urllib.error.HTTPError as e:
        return Resp(e.code, e.read().decode("utf-8", "replace"), {k.lower(): v for k, v in e.headers.items()})
    except OSError as e:
        return Resp(0, str(e), {})


# class of the app -> (query parameter, baseline value, oracle)
CLASSES = {
    "PATH_TRAVERSAL": ("fileName", "UserInfo.json", lambda send, base: oracles.path_traversal(send)),
    "ERROR_BASED_SQL_INJECTION": ("id", "1", oracles.sql_boolean),
    "UNION_BASED_SQL_INJECTION": ("id", "1", oracles.sql_boolean),
    "BLIND_SQL_INJECTION": ("id", "1", oracles.sql_boolean),
    "OPEN_REDIRECT_3XX_STATUS_CODE": ("returnTo", "/", lambda send, base: oracles.open_redirect(send)),
}


# endpoints of the app that carry a listed class but take other parameters than the one table above (a login form): not applicable to this probe, said here instead of counted as a miss
OTHER_PARAMETERS = ("AuthenticationVulnerability/",)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", type=int, default=19090)
    ap.add_argument("--json", type=Path)
    a = ap.parse_args()
    base_url = f"http://127.0.0.1:{a.port}/VulnerableApp"
    listing = json.loads(get(base_url + "/scanner/").text)
    rows = []
    for e in listing:
        if e["method"] != "GET" or len(e["vulnerabilityTypes"]) != 1 or e["vulnerabilityTypes"][0] not in CLASSES:
            continue
        cls = e["vulnerabilityTypes"][0]
        param, base, oracle = CLASSES[cls]
        url = e["url"].replace("http://127.0.0.1:19090", f"http://127.0.0.1:{a.port}")
        if get(f"{url}?{param}=" + urllib.parse.quote(base, safe="")).status == 0:
            continue
        if url.split("VulnerableApp/")[1].startswith(OTHER_PARAMETERS):
            continue
        r = oracle(lambda v, url=url, param=param: get(f"{url}?{param}=" + urllib.parse.quote(v, safe="")), base)
        rows.append({"endpoint": url.split("VulnerableApp/")[1], "variant": e["variant"], "class": cls, "verdict": r.verdict, "kind": r.kind})
    by = defaultdict(lambda: [0, 0])
    for r in rows:
        if r["variant"] == "UNSECURE":
            by[r["class"]][1] += 1
            by[r["class"]][0] += r["verdict"] == "confirmed"
    sec = [r for r in rows if r["variant"] == "SECURE"]
    false = [r for r in sec if r["verdict"] == "confirmed"]
    for r in rows:
        print(f"{r['variant']:9s} {r['verdict']:14s} {r['endpoint']}")
    tot_hit, tot = sum(v[0] for v in by.values()), sum(v[1] for v in by.values())
    s = {"recall_by_class": {k: f"{v[0]}/{v[1]}" for k, v in by.items()}, "recall": f"{tot_hit}/{tot}", "recall_wilson95": [round(x, 2) for x in wilson(tot_hit, tot)],
         "false_confirmations_on_secure": f"{len(false)}/{len(sec)}", "secure_levels": [r["endpoint"] for r in sec]}
    print(json.dumps(s, indent=2))
    if a.json:
        a.json.write_text(json.dumps({"rows": rows, "summary": s}, indent=2))


if __name__ == "__main__":
    main()
