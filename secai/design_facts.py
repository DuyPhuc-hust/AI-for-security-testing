"""Facts about the system a design describes: recorded by the agent with a quote, checked and applied by code.

Why this exists. Whether a requirement applies to a system is not the compliance judge's call (XCCDF, Checkov, Threagile and
pytm all decide it with a selector over a model of the target; AWS Security Agent lets one LLM decide both, which is the weakness
secai measured: 85% of cells ended needs_review because a strict check rejected "It has no users, no login and no network access"
for the policies it obviously rules out). Here the agent states a few closed facts ("has_login: no") each with a sentence of the
design; the code checks the sentence and decides, from the policy's own `requires_any` and `system_types`, which requirements the
facts switch off. A fact that is missing or rejected switches nothing off: the requirement is judged as before.

Checks on a fact that says a thing is ABSENT (the one that can switch requirements off):
  1. the sentence is in the design word for word, is one plain statement (not a heading, table row, question, plan or condition);
  2. it holds a negation ("no", "not", "without");
  3. it is about the fact (a word of `ABSENCE_WORDS`, or for a direct feature fact the applicability lexicon);
  4. the rest of the design does not mention the thing: a keyword scan (negation aware) over the whole text must find nothing, and
     when it finds something the lines are handed back to the agent, which may then reconsider.
A fact that says a thing is PRESENT only needs a verbatim sentence: it can only add work, never remove it.

The two tables `ENABLED_BY` and `ABSENCE_WORDS` were drafted by an AI (Claude, 2026-11-02) for review; they are data, change them
freely. Nothing here has been adopted by the thesis author yet.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .criteria_judge import _HYPOTHETICAL, _claim_sentence, _exact_claim, _negations, _norm, _stems, mark_sentences
from .models import Evidence, Policy

# Closed set of base facts: what the agent is asked about (name -> question).
BASE_FACTS: dict[str, str] = {
    "has_users": "Do people (customers, staff, administrators, operators) use the system?",
    "has_login": "Does the system identify who is calling: logins, accounts, sessions, tokens or API keys?",
    "has_network": "Does the system send or receive anything over a network (HTTP, APIs, queues, remote databases, other services)?",
    "has_web_ui": "Does the system serve web pages or a browser application?",
    "has_persistent_data": "Does the system keep data between runs (a database, stored files, a cache)?",
    "uses_llm": "Does the system call a language model or use AI-generated content?",
}

# A feature a requirement asks for (`Policy.requires_any`) is possible only if one of these base facts is not known to be false.
# A feature missing from this table cannot be switched off by a base fact; the agent may record it directly.
ENABLED_BY: dict[str, list[str]] = {
    "login": ["has_login"], "passwords": ["has_login"], "password_reset": ["has_login"], "sessions": ["has_login"],
    "jwt": ["has_login", "has_network"], "tokens": ["has_login", "has_network"],
    "cookies": ["has_web_ui"], "html_output": ["has_web_ui"], "web_forms": ["has_web_ui"],
    "cors": ["has_web_ui", "has_network"],
    "admin": ["has_users"], "file_upload": ["has_users", "has_network"],
    # Not here on purpose: business_logic and payments (a batch tool that processes order files has business rules without
    # users), pii, crypto, secrets, logging, container, os_commands. They are judged, or recorded directly with their own sentence.
    "database": ["has_persistent_data"], "backup": ["has_persistent_data"],
    "http_client": ["has_network"], "webhooks": ["has_network"], "microservices": ["has_network"],
    "llm": ["uses_llm"],
}

# `Policy.system_types` -> the base facts that must hold for such a system; a type missing here (mobile) is never ruled out.
TYPE_NEEDS: dict[str, list[str]] = {"web": ["has_web_ui"], "api": ["has_network"]}

# Words that make a sentence "about" a base fact when it says the thing is absent.
ABSENCE_WORDS: dict[str, set[str]] = {
    "has_users": {"user", "customer", "staff", "people", "person", "operator", "administrator", "admin", "employee", "human"},
    "has_login": {"login", "sign", "authentication", "authenticate", "credential", "password", "session", "token"},
    "has_network": {"network", "internet", "connection", "inbound", "outbound", "online", "offline", "http", "remote"},
    "has_web_ui": {"web", "browser", "page", "interface", "frontend", "website", "html", "ui"},
    "has_persistent_data": {"persist", "persistent", "stateless", "storage"},
    "uses_llm": {"llm", "ai", "gpt", "assistant", "chatbot", "language"},
}
# A sentence is about a fact only through words of its own row: "no database" is not "no persistent data" (files are data),
# "no users" is not "no login" (services authenticate too), "no users and no network" is not "no web interface".


# "A command-line tool, run by cron, ..." says what kind of system it is. That rules out a web interface, but only while the rest of
# the design shows none of what a served application has (the guard `applicability._serves_clients` applies to the type words).
CLI_FACT = "is_command_line_tool"
SERVES_CLIENTS = ("login", "sessions", "cookies", "cors", "html_output", "web_forms", "jwt")
DERIVED_ABSENT: dict[str, list[str]] = {"has_web_ui": [CLI_FACT]}


class FactError(ValueError):
    """A fact was not accepted; the message says why and is returned to the agent so it can correct itself."""


@dataclass(frozen=True)
class Fact:
    name: str
    present: bool
    quote: str


def fact_names() -> list[str]:
    from .applicability import FEATURES
    return [*BASE_FACTS, CLI_FACT, *sorted(f for f in FEATURES if f not in BASE_FACTS)]


def question(name: str) -> str:
    if name == CLI_FACT:
        return "Does the design say the system is a command-line tool, a batch job or a scheduled job (and not a served application)?"
    return BASE_FACTS.get(name) or f"Does the design show that the system has or uses '{name.replace('_', ' ')}'?"


def mentions(document: str, feature: str) -> list[tuple[int, str]]:
    """Lines of the design that mention the feature, a negated mention ("no login") not counted: the keyword scan of the
    applicability engine, which is how the agent's claim of absence is checked against the whole text."""
    from .applicability import PROSE_FEATURES, _negated
    rx = re.compile(PROSE_FEATURES[feature], re.IGNORECASE)
    out = []
    for number, line in enumerate(document.splitlines(), 1):
        if any(not _negated(line, m.start()) for m in rx.finditer(line)):
            out.append((number, line.strip()[:160]))
    return out


def _scanned_features(name: str) -> list[str]:
    """What must not be mentioned elsewhere for `name` to be absent: for a base fact, the features that only it enables."""
    if name in BASE_FACTS:
        return [f for f, enablers in ENABLED_BY.items() if enablers == [name]]
    return [name]


class FactStore:
    """The facts recorded so far for one design document."""

    def __init__(self, document: str):
        self.document = document
        self.facts: dict[str, Fact] = {}

    # ------------------------------------------------------------------ recording
    def record(self, name: str, present: bool, quote: str) -> str:
        from .applicability import PROSE_FEATURES
        if name not in BASE_FACTS and name not in PROSE_FEATURES and name != CLI_FACT:
            raise FactError(f"unknown fact {name!r}; the facts are: {', '.join(fact_names())}")
        quoted = _norm(quote).rstrip(".;:!? ")
        doc = _norm(mark_sentences(self.document)[0])
        if len(quoted) < 8 or quoted not in doc or not _exact_claim(doc, quoted):
            raise FactError(f"the quote is not a sentence of the design word for word ({quote[:80]!r}). Copy one sentence exactly "
                            "from read_document or search_document.")
        if name == CLI_FACT:
            return self._record_cli(present, quote)
        if present:
            self.facts[name] = Fact(name, True, quote.strip())
            return f"recorded: {name} = yes"
        sentence = _claim_sentence(self.document, quote)
        if sentence is None:
            raise FactError("the quote must be ONE sentence of the design, not a heading, a table row or two sentences. "
                            "Choose a single sentence that says the thing is absent.")
        if _HYPOTHETICAL.search(sentence):
            raise FactError("that sentence is a plan, a condition or a question (if, when, will, may, ...), so it does not say the "
                            "thing is absent today. Quote a plain statement.")
        if not _negations(sentence):
            raise FactError("that sentence does not say anything is absent (no 'no', 'not', 'without', 'never'). "
                            "To claim absence, quote a sentence that states it.")
        if not self._about(name, sentence):
            raise FactError(f"that sentence is not about '{name}'. It must name the thing, or something it depends on "
                            f"({', '.join(sorted(ABSENCE_WORDS.get(name, [])))}).")
        found = [(n, text) for f in _scanned_features(name) for n, text in mentions(self.document, f)]
        if found:
            lines = "; ".join(f"line {n}: {text}" for n, text in sorted(set(found))[:5])
            raise FactError(f"the design also mentions it elsewhere, so absence is not shown: {lines}. If those lines are about "
                            "something else, record the fact as present or leave it unrecorded.")
        self.facts[name] = Fact(name, False, quote.strip())
        return f"recorded: {name} = no"

    def _record_cli(self, present: bool, quote: str) -> str:
        from .applicability import _PROSE_TYPES
        if not present:
            raise FactError(f"record {CLI_FACT} only as yes, with the sentence that says what kind of tool it is.")
        if re.search(_PROSE_TYPES["cli"], quote, re.IGNORECASE) is None:
            raise FactError("that sentence does not say the system is a command-line tool, a batch job or a scheduled job.")
        found = [(n, text) for f in SERVES_CLIENTS for n, text in mentions(self.document, f)]
        if found:
            lines = "; ".join(f"line {n}: {text}" for n, text in sorted(set(found))[:5])
            raise FactError(f"the design also describes what a served application has, so it is not only a command-line tool: {lines}.")
        self.facts[CLI_FACT] = Fact(CLI_FACT, True, quote.strip())
        return f"recorded: {CLI_FACT} = yes (no web interface follows from it)"

    @staticmethod
    def _about(name: str, sentence: str) -> bool:
        if name in ABSENCE_WORDS:
            return bool(_stems(sentence) & _stems(" ".join(ABSENCE_WORDS[name])))
        from .applicability import PROSE_FEATURES
        return re.search(PROSE_FEATURES[name], sentence, re.IGNORECASE) is not None

    # ------------------------------------------------------------------ reading
    def absent(self, name: str) -> Fact | None:
        fact = self.facts.get(name)
        if fact is not None and not fact.present:
            return fact
        for source in DERIVED_ABSENT.get(name, []):
            if source in self.facts:                     # e.g. a command-line tool has no web interface
                return Fact(name, False, self.facts[source].quote)
        return None

    def feature_absent(self, feature: str) -> list[Fact] | None:
        """The facts that show the feature is absent, or None when it is possible (unknown, or an enabling fact is not false)."""
        direct = self.absent(feature)
        if direct is not None:
            return [direct]
        enablers = ENABLED_BY.get(feature)
        if not enablers:
            return None
        facts = [self.absent(e) for e in enablers]
        return facts if all(f is not None for f in facts) else None

    def decide(self, policy: Policy) -> tuple[str, str, list[Evidence]]:
        """("not_applicable", reason, evidence) when the recorded facts switch the requirement off, else ("judge", "", [])."""
        if policy.requires_any:
            shown: list[Fact] = []
            for feature in policy.requires_any:
                facts = self.feature_absent(feature)
                if facts is None:
                    break
                shown += facts
            else:
                return self._verdict(policy, shown, f"it asks for {' or '.join(policy.requires_any)}, which the design does not have")
        if policy.system_types and all(t in TYPE_NEEDS for t in policy.system_types):
            shown = []
            for t in policy.system_types:
                got = [self.absent(b) for b in TYPE_NEEDS[t]]
                if not all(got):
                    break
                shown += got
            else:
                return self._verdict(policy, shown, f"it is for {'/'.join(policy.system_types)} systems, which this is not")
        return "judge", "", []

    @staticmethod
    def _verdict(policy: Policy, facts: list[Fact], why: str) -> tuple[str, str, list[Evidence]]:
        unique = list({(f.name, f.quote): f for f in facts}.values())
        reason = (f"Not applicable: {why}. Facts, each with a sentence of the design: "
                  + "; ".join(f'{f.name} = no ("{f.quote}")' for f in unique) + ".")
        return "not_applicable", reason, [Evidence(location="design", detail=f.quote) for f in unique][:5]

    def summary(self) -> str:
        if not self.facts:
            return "no facts recorded yet"
        return "\n".join(f"{f.name} = {'yes' if f.present else 'no'}: \"{f.quote}\"" for f in self.facts.values())
