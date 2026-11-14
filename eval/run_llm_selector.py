"""Measure module 1's LLM policy selector (secai.requirements.recommend_policies) against the gold standard
eval/selection_kit.py already built: eval/labelling/selection_labels_A.csv (one human annotator, 10 projects,
WITHOUT looking at secai's own output). The deterministic stage alone was measured before (F2 0.868); this runs
the LLM on top of it - the policies left "uncertain" after the deterministic pass - and scores the combined
result the same way, so the two numbers are directly comparable.

    python eval/run_llm_selector.py --out eval/results/2026-11-14-llm_selector.json \\
        --provider openai --model gemini-3.5-flash-lite --base-url https://generativelanguage.googleapis.com/v1beta/openai

Needs targets/selection/<project> already fetched (eval/selection_kit.py fetch) and OPENAI_API_KEY/ANTHROPIC_API_KEY
in the environment. project_summary() mirrors secai/service.py's project_summary() for a source-only project
(no design.md - none of these ten have one), so the LLM sees exactly what the web app would show it.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from secai.applicability import detect_profile  # noqa: E402
from secai.code_scan import iter_source_files  # noqa: E402
from secai.library import load_catalog  # noqa: E402
from secai.requirements import recommend_policies  # noqa: E402
from secai.settings import Settings  # noqa: E402

PROJECTS_FILE = ROOT / "eval" / "selection_projects.yaml"
SELECTION_ROOT = ROOT / "targets" / "selection"


def project_summary(source: Path, max_files: int = 200) -> str:
    """Same construction as secai/service.py's project_summary() for a project with no design.md (none of the
    ten selection projects have one) - the LLM sees exactly what the web app's recommend module would show it."""
    parts = []
    names = [str(p.relative_to(source)) for p in sorted(source.rglob("*")) if p.is_file()][:max_files]
    parts.append("## Source files\n" + "\n".join(names))
    for dep in ("requirements.txt", "package.json", "pom.xml", "go.mod", "Gemfile", "composer.json"):
        f = source / dep
        if f.exists():
            parts.append(f"## {dep}\n" + f.read_text(encoding="utf-8", errors="replace")[:3000])
    for p in iter_source_files(source)[:6]:
        parts.append(f"## {p.relative_to(source)} (excerpt)\n" + p.read_text(encoding="utf-8", errors="replace")[:2500])
    return "\n\n".join(parts)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--provider", default="anthropic")
    ap.add_argument("--model")
    ap.add_argument("--base-url")
    ap.add_argument("--only", help="comma-separated project names, for a cheap trial run")
    args = ap.parse_args()

    settings = Settings(env_key_on_custom_endpoint=True)
    settings.update(provider=args.provider, model=args.model, base_url=args.base_url)
    llm = settings.make_llm()

    policies = load_catalog()
    projects = yaml.safe_load(PROJECTS_FILE.read_text())["projects"]
    if args.only:
        wanted = set(args.only.split(","))
        projects = [p for p in projects if p["name"] in wanted]

    out: dict[str, list[str]] = {}
    for proj in projects:
        name = proj["name"]
        source = SELECTION_ROOT / name
        if not source.is_dir():
            print(f"[skip] {name}: not fetched (run eval/selection_kit.py fetch)", file=sys.stderr)
            continue
        print(f"[{name}] building summary + profile...")
        summary = project_summary(source)
        profile = detect_profile(None, source)
        selected = recommend_policies(summary, policies, llm, profile=profile)
        out[name] = [s.policy_id for s in selected]
        print(f"[{name}] {len(selected)} policies selected (calls so far: {llm.usage['calls']}, "
              f"tokens in {llm.usage['input_tokens']})")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(f"-> {args.out}  ({llm.usage['calls']} calls, {llm.usage['input_tokens']} in / {llm.usage['output_tokens']} out tokens)")


if __name__ == "__main__":
    main()
