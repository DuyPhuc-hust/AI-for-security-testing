"""Module 2 against independent labels: 17 microservice applications x 25 architectural security rules (microSecEnD, Apache-2.0, third_party/microsecend).

Each application has a manually made, security-annotated dataflow diagram and, for each of 25 rules ("All entry points should perform authentication"), the dataset
authors' verdict: adhered or violated. Here the diagram is rendered as a prose design document, the rules become requirements, and the verdicts are labels that neither this
project's author nor any model wrote (the other labelled sets here were written by the thesis author).

    python eval/microsecend.py baseline                      # no model: what a constant answer scores
    python eval/microsecend.py export OUT_DIR                # OUT_DIR/designs/<app>.md and OUT_DIR/rules.yaml, to inspect or run `secai design` by hand
    python eval/microsecend.py run --out run.json [--repeat N] [llm options]
    python eval/microsecend.py score run.json                # agreement, false-pass rate (said pass when violated), share sent to review

Mapping: adhered -> compliant, violated -> non_compliant. A rule that does not apply to an application is not a separate label in the dataset (it is "violated" or "adhered"
by the rule's own wording), so `not_applicable` and `needs_review` answers count as wrong here and are reported separately.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).parent))
DATA = ROOT / "third_party" / "microsecend"


def _load(path: Path) -> dict:
    return json.loads(re.sub(r",(\s*[\]}])", r"\1", path.read_text(encoding="utf-8")))      # the dataset's rule files carry trailing commas


def apps() -> list[str]:
    return sorted(p.name.removesuffix("_rules_model_items.json") for p in DATA.glob("*_rules_model_items.json"))


def rules() -> dict[str, str]:
    """{"R01": rule text}; the 25 rules are the same in every application."""
    out: dict[str, str] = {}
    for a in apps():
        for rid, r in _load(DATA / f"{a}_rules_model_items.json")["rules"].items():
            out.setdefault(rid, r["rule_text"])
    return dict(sorted(out.items()))


def labels() -> dict[tuple[str, str], str]:
    return {(a, rid): ("compliant" if r["verdict"] is True else "non_compliant")
            for a in apps() for rid, r in _load(DATA / f"{a}_rules_model_items.json")["rules"].items()}


def _words(s: str) -> str:
    return s.replace("_", " ")


def _props(tags: dict) -> str:
    return "; ".join(f"{_words(str(k))}: {v}" for k, v in tags.items())


def render(app: str) -> str:
    """The diagram as a design document: one line per service, external entity and information flow, stereotypes as plain words. Nothing of the verdicts is in it."""
    m = _load(DATA / f"{app}.json")
    out = [f"# Design of {app.split('_', 1)[-1]}", "", "A microservice application. The services, external entities and information flows are:", "", "## Services"]
    for s in m["services"]:
        out.append(f"- Service `{s['name']}`: {', '.join(_words(x) for x in s['stereotypes']) or 'no particular role'}." + (f" ({_props(s['tagged_values'])})" if s["tagged_values"] else ""))
    if m["external_entities"]:
        out += ["", "## External entities"]
        for e in m["external_entities"]:
            out.append(f"- External entity `{e['name']}`: {', '.join(_words(x) for x in e['stereotypes'])}." + (f" ({_props(e['tagged_values'])})" if e["tagged_values"] else ""))
    out += ["", "## Information flows"]
    for f in m["information_flows"]:
        out.append(f"- `{f['sender']}` sends to `{f['receiver']}`: {', '.join(_words(x) for x in f['stereotypes']) or 'no particular property'}." + (f" ({_props(f['tagged_values'])})" if f["tagged_values"] else ""))
    return "\n".join(out) + "\n"


def criteria(rule_text: str) -> str:
    """The judge works from criteria written as `Compliant if ...` / `Non-compliant if ...` / `Insufficient evidence if ...`. They are made from the rule's own wording and nothing else: no label and no
    knowledge of any application goes in, so the same three lines serve every rule."""
    core = rule_text.rstrip(". ")
    return (f"Compliant if the design shows that this holds: {core}.\n"
            "Non-compliant if the design shows the opposite, or shows a service, entry point or connection to which it does not apply.\n"
            "Insufficient evidence if the design says too little to tell.")


def requirement_policies() -> list[dict]:
    return [{"id": f"MSE-{rid}", "title": text.rstrip("."), "requirement": text, "applies_to": ["design"], "severity": "medium", "category": "architecture",
             "references": ["microSecEnD architectural security rule " + rid], "cwe": [], "tags": ["microsecend"], "compliance_criteria": criteria(text)} for rid, text in rules().items()]


def constant_baseline() -> dict:
    gold = labels()
    n = len(gold)
    non = sum(v == "non_compliant" for v in gold.values())
    per_rule = {rid: round(sum(gold[(a, rid)] == "non_compliant" for a in apps()) / len(apps()), 2) for rid in rules()}
    return {"cells": n, "apps": len(apps()), "rules": len(rules()), "violated": non, "adhered": n - non,
            "always_fail_agreement": round(non / n, 3), "always_pass_agreement": round((n - non) / n, 3), "violated_share_per_rule": per_rule}


def cmd_export(args) -> None:
    (args.out_dir / "designs").mkdir(parents=True, exist_ok=True)
    for a in apps():
        (args.out_dir / "designs" / f"{a}.md").write_text(render(a), encoding="utf-8")
    (args.out_dir / "rules.yaml").write_text(yaml.safe_dump({"policies": requirement_policies()}, sort_keys=False, allow_unicode=True), encoding="utf-8")
    print(f"[export] {len(apps())} designs and {len(rules())} requirements in {args.out_dir}")


def cmd_run(args) -> None:
    from secai.design_review import review_design
    from secai.llm import LLMError
    from secai.models import Policy
    from secai.settings import Settings
    policies = [Policy(**p) for p in requirement_policies()]
    s = Settings(env_key_on_custom_endpoint=True)
    s.update(provider=args.provider, model=args.model, base_url=args.base_url)
    llm = s.make_llm()
    tmp = args.out.parent / (args.out.stem + "_designs")
    tmp.mkdir(parents=True, exist_ok=True)
    results: dict = json.loads(args.out.read_text(encoding="utf-8")) if args.out.exists() and args.resume else {}
    stopped = ""
    for a in apps()[: args.limit]:
        done = results.get(a, {})
        if done and all(len(v) >= args.repeat for v in done.values()) and len(done) == len(policies):
            continue                                                      # resumable: an application finished in an earlier run is not asked again
        path = tmp / f"{a}.md"
        path.write_text(render(a), encoding="utf-8")
        got_all: dict[str, list[str]] = {p.id.removeprefix("MSE-"): [] for p in policies}
        try:
            for _ in range(args.repeat):
                got = {r.policy_id: r.status for r in review_design(path, llm, policies).checklist}
                for p in policies:
                    got_all[p.id.removeprefix("MSE-")].append(got.get(p.id, "needs_review"))
        except LLMError as e:
            stopped = f"stopped at {a}: {str(e)[:200]}"
            break
        results[a] = got_all
        args.out.write_text(json.dumps(results, indent=2), encoding="utf-8")      # after every application, so a quota error loses at most one
        print(f"[run] {a}: done, usage so far {llm.usage}", flush=True)
    args.out.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"[run] {args.out}: {len(results)} application(s), usage {llm.usage}" + (f"; {stopped}" if stopped else ""))


def cmd_score(args) -> None:
    from criteria_eval import score_method
    gold = labels()
    res = json.loads(args.run.read_text(encoding="utf-8"))
    scored = score_method(res, gold)
    scored.pop("_correct")
    answered = [(a, r) for (a, r) in gold if res.get(a, {}).get(r)]
    kinds = Counter(res[a][r][0] for a, r in answered)
    print(json.dumps({**scored, "answers": dict(kinds)}, indent=2))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("baseline")
    e = sub.add_parser("export")
    e.add_argument("out_dir", type=Path)
    r = sub.add_parser("run")
    r.add_argument("--out", type=Path, required=True)
    r.add_argument("--repeat", type=int, default=1)
    r.add_argument("--limit", type=int, default=100, help="only the first N applications")
    r.add_argument("--resume", action="store_true", help="keep the applications already in --out and ask only for the rest")
    r.add_argument("--provider", default="anthropic")
    r.add_argument("--model", default=None)
    r.add_argument("--base-url", default=None)
    sc = sub.add_parser("score")
    sc.add_argument("run", type=Path)
    args = ap.parse_args()
    if args.cmd == "baseline":
        print(json.dumps(constant_baseline(), indent=2))
    else:
        {"export": cmd_export, "run": cmd_run, "score": cmd_score}[args.cmd](args)


if __name__ == "__main__":
    main()
