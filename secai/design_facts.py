"""Facts about the system a design describes: recorded by the agent with a quote, checked and applied by code.

Why this exists. Whether a requirement applies to a system is not the compliance judge's call (XCCDF, Checkov, Threagile and
pytm all decide it with a selector over a model of the target; AWS Security Agent lets one LLM decide both, which is the weakness
secai measured: 85% of cells ended needs_review because a strict check rejected "It has no users, no login and no network access"
for the policies it obviously rules out). Here the agent states a few closed facts ("has_login: no") each with a sentence of the
design; the code checks the sentence and decides, from the policy's own `requires_any` and `system_types`, which requirements the
facts switch off. A fact that is missing or rejected switches nothing off: the requirement is judged as before.

Checks on a fact that says a thing is ABSENT (the one that can switch requirements off), all of them, in this order:
  1. the sentence is in the design word for word, is one plain statement (not a heading, table row, code block, quotation,
     question, plan or condition) and is not in a section about the future or an alternative;
  2. its subject is the system as a whole ("It", "The tool", "There are") and not one component or environment
     ("The cache does not persist data", "The test environment has no network access");
  3. it says plainly that the system lacks the thing: "no/without X" or "does not have/use/support/... X", X being the thing itself
     (`NOUNS`), not a neighbour ("tokens do not expire" is not "no login", "does not log failed logins" is not "no login");
  4. it is not about an old, test, staging or example setup;
  5. the rest of the design does not mention the thing: a negation-aware scan of the whole text (`SCAN`) must find nothing, and when it
     finds something the lines are handed back to the agent, which may then reconsider.
A fact that says a thing is PRESENT only needs a verbatim sentence: it can only add work, never remove it, and it is final: a later
claim of absence for the same name is refused. Before a requirement is switched off, the design is also scanned for each feature the
requirement asks for.

The tables `ENABLED_BY` and `NOUNS` were drafted by an AI (Claude, 2026-11-02) and adopted by the thesis author (DuyPhuc-hust) on
2026-11-03 after one change: `cookies` needs a web UI OR a network (an API without a web UI can still use cookie sessions), so a "no web
pages" fact no longer switches the cookie requirements off. This is adoption of an AI draft, not independent authorship; they are data,
change them freely.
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
    "cookies": ["has_web_ui", "has_network"], "html_output": ["has_web_ui"], "web_forms": ["has_web_ui"],
    "cors": ["has_web_ui", "has_network"],
    "admin": ["has_users"], "file_upload": ["has_users", "has_network"],
    # Not here on purpose: business_logic and payments (a batch tool that processes order files has business rules without
    # users), pii, crypto, secrets, logging, container, os_commands. They are judged, or recorded directly with their own sentence.
    "database": ["has_persistent_data"], "backup": ["has_persistent_data"],
    "http_client": ["has_network"], "webhooks": ["has_network"], "microservices": ["has_network"],
    "llm": ["uses_llm"],
}

# `Policy.system_types` -> the base facts that must ALL be absent for a system of that type to be ruled out; a type missing here (mobile)
# is never ruled out. A web policy needs no web interface AND no network: a JSON service has no web interface and still serves HTTP.
TYPE_NEEDS: dict[str, list[str]] = {"web": ["has_web_ui", "has_network"], "api": ["has_network"]}

# What a sentence must say for the fact to be absent: the thing itself, not a neighbour. A "no ... X" or "does not <verb of existing> X".
NOUNS: dict[str, str] = {
    "has_users": r"(?:users?(?!\s+interface)|customers?|staff|people|operators?|administrators?|employees?|humans?)",
    "has_login": r"(?:log[- ]?ins?|sign[- ]?ins?|authentication|accounts?)",
    "has_network": r"(?:network(?:\s+access|\s+connections?)?|internet|inbound|outbound)",
    "has_web_ui": r"(?:web\s+(?:interface|ui|application|app|front-?end|pages?|sites?)|browsers?|front-?end|websites?|html|gui)",
    "has_persistent_data": r"(?:persistent\s+(?:data|storage|state)|persistence|data\s+storage)",
    "uses_llm": r"(?:llms?|language\s+models?|ai\s+models?|gpt|chatbots?|machine\s+learning)",
    # direct features: the only ones whose absence may be recorded directly (the keyword is the thing)
    "database": r"(?:databases?|sql|data\s?stores?)", "cookies": r"cookies?", "jwt": r"(?:jwts?|json\s+web\s+tokens?)",
    "llm": r"(?:llms?|language\s+models?)", "webhooks": r"webhooks?", "cors": r"(?:cors|cross-origin)",
    "file_upload": r"(?:file\s+)?uploads?", "backup": r"backups?", "html_output": r"(?:html|web\s+pages?)", "web_forms": r"forms?",
}
DIRECT_ABSENCE = {"database", "cookies", "jwt", "llm", "webhooks", "cors", "file_upload", "backup", "html_output", "web_forms"}

# What must NOT be mentioned (outside a negation) anywhere else in the design for the thing to be absent.
SCAN: dict[str, str] = {
    "has_users": r"\b(?:users?|customers?|staff|operators?|administrators?|employees?|clients?|visitors?)\b",
    "has_login": r"\b(?:log[- ]?ins?|sign[- ]?ins?|single sign[- ]on|sso|oauth2?|openid|oidc|saml|okta|authenticat\w*|credentials?|passwords?|"
                 r"sessions?|tokens?|jwts?|bearer|api[- ]?keys?)\b",
    "has_network": r"\b(?:https?|apis?|endpoints?|grpc|sockets?|tcp|udp|kafka|rabbitmq|webhooks?|smtp|ftp|ssh|remote|internet|requests?|network)\b",
    "has_web_ui": r"\b(?:web|browsers?|html|front-?end|websites?|portals?|dashboards?|gui|pages?|ui|interface)\b",
    "has_persistent_data": r"\b(?:databases?|sql|storage|persist\w*|cache|redis|s3|disk)\b",
    "uses_llm": r"\b(?:llms?|language models?|gpt|openai|anthropic|chatbots?|embeddings?|ai)\b",
}
# The subject of an absence statement must be the system as a whole.
SUBJECT = re.compile(r"^(?:it|this|we|there\s+(?:is|are)|no|(?:the|this|our)\s+(?:[\w-]+\s+){0,3}?(?:system|tool|service|application|app|job|"
                     r"program|script|product|software|platform|converter|api|pipeline|utility))\b", re.IGNORECASE)
# A sentence about some other setup says nothing about the system.
OTHER_SETUP = re.compile(r"\b(?:test|tests|testing|staging|development|dev|sandbox|mock|demo|example|legacy|previous|former|old|"
                         r"prototype|local\s+machine)\b", re.IGNORECASE)
EXISTENCE = (r"(?:has|have|use|uses|support|supports|offer|offers|expose|exposes|provide|provides|require|requires|include|includes|"
             r"need|needs|implement|implements|contain|contains|serve|serves|send|sends|receive|receives|call|calls|make|makes|"
             r"open|opens|keep|keeps|store|stores|persist|persists|run|runs|rely\s+on|relies\s+on)")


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


def _lines(document: str, regex: str) -> list[tuple[int, str]]:
    """Lines of the design that mention the thing outside a negation (a negation that a contrast word, 'no longer' or a double negative
    undoes does not count): the keyword scan used to check a claim of absence against the whole text."""
    from .applicability import _negated
    rx = re.compile(regex, re.IGNORECASE)
    return [(n, line.strip()[:160]) for n, line in enumerate(document.splitlines(), 1)
            if any(not _negated(line, m.start()) for m in rx.finditer(line))]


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
        earlier = self.facts.get(name)
        if earlier is not None and earlier.present and not present:
            raise FactError(f"{name} is already recorded as present ({earlier.quote[:80]!r}); a fact of presence is final. "
                            "Do not claim the opposite.")
        if name == CLI_FACT:
            return self._record_cli(present, quote)
        if present:
            self.facts[name] = Fact(name, True, quote.strip())
            return f"recorded: {name} = yes"
        if name not in BASE_FACTS and name not in DIRECT_ABSENCE:
            raise FactError(f"'{name}' cannot be claimed absent directly: no keyword says reliably that a system lacks it. Leave it "
                            "unrecorded (the requirement is then judged), or record the base fact that rules it out "
                            f"({', '.join(BASE_FACTS)}).")
        sentence = self._plain_sentence(quote)
        if not _negations(sentence):
            raise FactError("that sentence does not say anything is absent (no 'no', 'not', 'without', 'never'). "
                            "To claim absence, quote a sentence that states it.")
        if not SUBJECT.match(sentence.strip()):
            raise FactError("the subject of that sentence is not the system as a whole (It / The tool / There is no ...). A sentence about "
                            "one component or one environment does not show the system lacks the thing.")
        if OTHER_SETUP.search(sentence):
            raise FactError("that sentence is about a test, staging, example, old or other setup, not the system as it is.")
        nouns = NOUNS[name]
        pattern = (rf"\b(?:no|without|zero)\s+(?:[\w-]+\s+){{0,2}}?{nouns}\b|"
                   rf"\b(?:does\s+not|do\s+not|doesn't|don't|never|will\s+not|is\s+not|are\s+not|has\s+no|have\s+no)\s+{EXISTENCE}\b"
                   rf"[^.;:]{{0,50}}?\b{nouns}\b")
        if re.search(pattern, sentence, re.IGNORECASE) is None:
            raise FactError(f"that sentence does not say plainly that the system has no {name.replace('has_', '').replace('_', ' ')}: "
                            "it must say 'no X', 'without X' or 'does not have/use/support/... X' with X the thing itself. A sentence "
                            "about something nearby (tokens not expiring, failed logins not logged) shows nothing.")
        found = _lines(self.document, SCAN[name] if name in SCAN else PROSE_FEATURES[name])
        found += [(n, text) for f in _scanned_features(name) for n, text in mentions(self.document, f)]
        if found:
            lines = "; ".join(f"line {n}: \u00ab{text}\u00bb" for n, text in sorted(set(found))[:5])
            raise FactError(f"the design also mentions it elsewhere, so absence is not shown: {lines}. If those lines are about "
                            "something else, record the fact as present or leave it unrecorded.")
        self.facts[name] = Fact(name, False, quote.strip())
        return f"recorded: {name} = no"

    def _plain_sentence(self, quote: str) -> str:
        sentence = _claim_sentence(self.document, quote)
        if sentence is None:
            raise FactError("the quote must be ONE plain sentence of the design: not a heading, a table row, a code block, a quotation, "
                            "a sentence about the future or an alternative, or two sentences.")
        if _HYPOTHETICAL.search(sentence):
            raise FactError("that sentence is a plan, a condition or a question (if, when, will, may, ...), so it does not say the "
                            "thing is absent today. Quote a plain statement.")
        from .applicability import _CONTRAST
        if _CONTRAST.search(sentence) or re.search(r"\bconsidered\b", sentence, re.IGNORECASE):
            raise FactError("that sentence goes on to an exception or something else (but, except, instead, considered, ...), so it does "
                            "not state the fact plainly. Quote a sentence that says only that.")
        return sentence

    def _record_cli(self, present: bool, quote: str) -> str:
        from .applicability import _PROSE_TYPES
        if not present:
            raise FactError(f"record {CLI_FACT} only as yes, with the sentence that says what kind of tool it is.")
        sentence = self._plain_sentence(quote)
        if _negations(sentence):
            raise FactError("that sentence denies something; quote the sentence that says the system IS a command-line tool or batch job.")
        if re.search(_PROSE_TYPES["cli"], quote, re.IGNORECASE) is None:
            raise FactError("that sentence does not say the system is a command-line tool, a batch job or a scheduled job.")
        found = [(n, text) for f in SERVES_CLIENTS for n, text in mentions(self.document, f)]
        found += _lines(self.document, SCAN["has_web_ui"])
        if found:
            lines = "; ".join(f"line {n}: \u00ab{text}\u00bb" for n, text in sorted(set(found))[:5])
            raise FactError(f"the design also describes what a served application has, so it is not only a command-line tool: {lines}.")
        self.facts[CLI_FACT] = Fact(CLI_FACT, True, quote.strip())
        return f"recorded: {CLI_FACT} = yes (no web interface follows from it)"

    # ------------------------------------------------------------------ reading
    def absent(self, name: str) -> Fact | None:
        fact = self.facts.get(name)
        if fact is not None:
            return None if fact.present else fact          # what was recorded directly decides; a derivation never overrides it
        for source in DERIVED_ABSENT.get(name, []):
            if source in self.facts:                        # e.g. a command-line tool has no web interface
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
        from .applicability import PROSE_FEATURES
        if policy.requires_any:
            if any(f in PROSE_FEATURES and mentions(self.document, f) for f in policy.requires_any):
                return "judge", "", []                      # the design shows a feature the requirement asks for: never switched off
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
