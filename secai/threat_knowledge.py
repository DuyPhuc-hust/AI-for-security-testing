"""Threat-modeling knowledge copied from two AWS projects (Apache-2.0), read from third_party/ at run time and handed to the model.

* awslabs/threat-designer `prompts.py`: its `<quality_guidance>` block (assumptions are guardrails and not attack surface; internet-facing components default to
  high likelihood; a target is ONE named component; mitigations are specific; attack chains name the enabling threat; shared responsibility) and the THREAT SOURCES,
  TRUST BOUNDARIES and DATA FLOWS paragraphs of `<methodology>`. The file is copied unmodified; only text is read from it, the module is never imported.
* awslabs/threat-composer: `threatStatementExamples.json` (40 example threat statements, each tagged with its STRIDE letter) as examples of wording and level of
  detail, and the reference GenAI chatbot threat pack (37 threats tagged with the OWASP LLM Top 10) for a design that uses a language model.

The text is background for the model. A threat still needs a sentence copied verbatim from the design (checked by code), so nothing here can add a threat the design
does not support. `knowledge=False` on `threat_model` / `agent_threats` (CLI `--no-knowledge`) leaves it out, which is how its effect is measured.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache

from .paths import DATA_ROOT

DESIGNER = DATA_ROOT / "third_party" / "threat-designer" / "prompts.py"
COMPOSER = DATA_ROOT / "third_party" / "threat-composer"
_LLM_WORDS = re.compile(r"\b(?:llms?|language models?|gpt|chatbots?|generative ai|genai|embeddings?|rag|retrieval[- ]augmented|prompt(?:s|ing)?|openai|anthropic|claude|gemini|bedrock)\b", re.I)
EXAMPLES_PER_LETTER = 2
MAX_EXAMPLE_CHARS = 260


@lru_cache(maxsize=1)
def _prompts() -> str:
    return DESIGNER.read_text(encoding="utf-8") if DESIGNER.is_file() else ""


def _block(tag: str) -> str:
    m = re.search(rf"<{tag}>\n(.*?)\n</{tag}>", _prompts(), re.S)
    return m.group(1).strip() if m else ""


def quality_guidance() -> str:
    """The calibration principles, without the last paragraph (it refers to the tool schema of the project they were written for)."""
    text = _block("quality_guidance")
    return text.split("\n\nExact value matching", 1)[0].strip()


def methodology_paragraphs() -> str:
    """The THREAT SOURCES and TRUST BOUNDARIES paragraphs of the methodology block (which flows, boundaries and actors to look for)."""
    text = _block("methodology")
    out = []
    for head in ("DATA FLOWS:", "TRUST BOUNDARIES:", "THREAT SOURCES:"):
        m = re.search(rf"^{re.escape(head)}\n(.*?)(?=\n\n[A-Z][A-Z ]+:\n|\Z)", text, re.S | re.M)
        if m:
            out.append(f"{head}\n{m.group(1).strip()}")
    return "\n\n".join(out)


def system_addition() -> str:
    """Text added to the system prompt of a threat-model call ('' when the copied file is missing)."""
    g, m = quality_guidance(), methodology_paragraphs()
    if not g:
        return ""
    return ("\n\nCalibration guidance (from awslabs/threat-designer; use judgment, but deviate only with reasoning grounded in this design):\n" + g
            + ("\n\nWhere to look (from the same source):\n" + m if m else ""))


def _statement(e: dict) -> str:
    parts = [f"A {e['threatSource']}", e.get("prerequisites", ""), f"can {e['threatAction']}".replace("can can ", "can ")]
    s = " ".join(p for p in parts if p).strip()
    if e.get("threatImpact"):
        s += f", which leads to {e['threatImpact']}"
    if e.get("impactedAssets"):
        s += f", negatively impacting {', '.join(e['impactedAssets'])}"
    return re.sub(r"\s+", " ", s)


@lru_cache(maxsize=1)
def _examples() -> dict[str, list[str]]:
    path = COMPOSER / "threatStatementExamples.json"
    if not path.is_file():
        return {}
    by: dict[str, list[str]] = {}
    for e in json.loads(path.read_text(encoding="utf-8")):
        letter = next((m["value"][0] for m in e.get("metadata", []) if m.get("key") == "STRIDE" and m.get("value")), "")
        s = _statement(e)
        if letter and len(s) <= MAX_EXAMPLE_CHARS:
            by.setdefault(letter, []).append(s)
    return by


def example_statements(per_letter: int = EXAMPLES_PER_LETTER) -> str:
    """A few example threat statements per STRIDE letter, as a block for the user prompt ('' when the data is missing)."""
    ex = _examples()
    names = {"S": "Spoofing", "T": "Tampering", "R": "Repudiation", "I": "Information disclosure", "D": "Denial of service", "E": "Elevation of privilege"}
    lines = [f"- {names[k]}: {s}" for k in "STRIDE" for s in ex.get(k, [])[:per_letter]]
    return ("# Examples of how a threat statement is worded (awslabs/threat-composer; generic, about other systems: copy the SHAPE, "
            "never the content; report a threat only if THIS design supports it)\n" + "\n".join(lines) + "\n\n") if lines else ""


@lru_cache(maxsize=1)
def _genai_pack() -> list[dict]:
    path = COMPOSER / "GenAIChatbot.threatpack.json"
    return json.loads(path.read_text(encoding="utf-8")).get("threats", []) if path.is_file() else []


def uses_language_model(text: str) -> bool:
    return len(_LLM_WORDS.findall(text)) >= 2


def genai_reference(text: str) -> str:
    """The reference GenAI chatbot threats, only when the design talks about a language model ('' otherwise)."""
    if not uses_language_model(text):
        return ""
    lines = []
    for t in _genai_pack():
        letter = next((m["value"][0] for m in t.get("metadata", []) if m.get("key") == "STRIDE" and m.get("value")), "?")
        tag = (t.get("tags") or [""])[0]
        lines.append(f"- [{letter}] {tag}: {t.get('statement', '')[:300]}".replace("  ", " "))
    return ("# Reference threats of a GenAI chatbot (awslabs/threat-composer threat pack, tagged with the OWASP LLM Top 10). Consider each; report a "
            "threat ONLY if THIS design supports it, and set owasp_llm for it\n" + "\n".join(lines) + "\n\n") if lines else ""


def user_addition(design_text: str) -> str:
    return example_statements() + genai_reference(design_text)
