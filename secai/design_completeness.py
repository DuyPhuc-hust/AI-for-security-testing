"""Is the design document complete enough to be reviewed? A deterministic check, no model.

The four questions are those of the OpenSSF Security Baseline family OSPS-SA (Apache-2.0, third_party/ossf-security-baseline/OSPS-SA.yaml; policies/ossf_osps_baseline.yaml): the design
shows all actors and actions (OSPS-SA-01.01), describes its external interfaces (OSPS-SA-02.01), and records a security assessment and threat modeling (OSPS-SA-03.01 and 03.02); a
fifth question, which network zones or trust boundaries exist, is the one a STRIDE review needs most. Measured: the design review answers "insufficient evidence" for many requirements; this
names WHICH of these basics the document does not show, so a reader can fix the document instead of reading a vague verdict.

A question is `shown` when the document holds a sentence with the words that answer it (the first such sentence is quoted, verbatim from the document, as evidence). A regex reads
words, not meaning: "shown" means the document says something about it, not that what it says is adequate, and "not shown" means no sentence uses the words, not that the design is bad.
"""

from __future__ import annotations

import re

ACTORS = re.compile(r"\b(users?|customers?|admins?|administrators?|operators?|clients?|staff|employees?|developers?|reviewers?|attackers?|anonymous|guests?|third[- ]party|external (?:system|service|partner)s?|"
                    r"service accounts?|partners?|vendors?|browsers?|mobile app|batch (?:job|tool)|scheduler)\b", re.I)
SYSTEMS = re.compile(r"\b(apis?|services?|servers?|databases?|identity provider|idp|applications?|apps?|spa|front[- ]?end|back[- ]?end|workers?|gateway|queue|jobs?|tools?|cron|"
                     r"scheduler|broker|cache|storage|bucket|function|pipeline|runner)\b", re.I)
PARTIES = re.compile(f"(?:{ACTORS.pattern})|(?:{SYSTEMS.pattern})", re.I)      # people, external parties and the system's own parts: who can act
ACTIONS = re.compile(r"\b(submits?|uploads?|downloads?|reads?|writes?|calls?|sends?|receives?|logs? in|signs? in|approves?|creates?|updates?|deletes?|requests?|queries|queries|fetches|"
                     r"publishes|subscribes|authenticates?|exports?|imports?|runs?|triggers?|schedules?|pays?|orders?|browses?|searches)\b", re.I)
INTERFACES = re.compile(r"\b(api|apis|endpoints?|rest(?:ful)?|graphql|grpc|soap|webhooks?|websocket|https?|ports? \d+|cli|command[- ]line|queue|topic|sftp|ssh|smtp|oauth|openid|saml|"
                        r"web (?:ui|app|interface)|admin panel|login page|route|routes)\b|(?:^|\s)/[a-z][\w/-]*", re.I)
BOUNDARIES = re.compile(r"\b(internet|public network|dmz|internal network|private network|vpc|subnet|firewall|trust boundar(?:y|ies)|network zone|security zone|segregat\w+|segment\w+|air[- ]gapped|"
                        r"on[- ]prem(?:ises)?|cloud (?:provider|account|region|network|environment)|intranet|vpn|load balancer|reverse proxy|"
                        r"behind (?:an? |the )?(?:firewall|proxy|load balancer|gateway|vpn|nat))\b", re.I)
ASSESSMENT = re.compile(r"\b(threat model(?:l?ing)?|risk assessment|security (?:assessment|review|audit)|penetration test(?:ing)?|pen[- ]?test|stride|attack surface|abuse cases?|misuse cases?)\b", re.I)

QUESTIONS = [
    ("OSPS-SA-01.01", "actors and actions", "The design shows who or what interacts with the system and what each does."),
    ("OSPS-SA-02.01", "external interfaces", "The design describes the interfaces through which the system is reached or reaches others."),
    ("boundaries", "network zones and trust boundaries", "The design says which parts are exposed to the internet and which are internal."),
    ("OSPS-SA-03.01", "security assessment or threat model", "The design records a security assessment or threat model."),
]


# Measured on 49 real CNCF TAG-Security self-assessments (third_party/cncf-tag-security): the first version called 46 of 49 "shown" on every question, from a URL (`https://github.com/...` as an
# interface), a disclaimer ("It is not intended to provide a security audit"), the word "cloud" in a tagline (as a trust boundary) and the title of the document. Words are read in prose only,
# and a match that a negation just before it turns around does not count.
_URL = re.compile(r"https?://\S+|www\.\S+|<[^>]{1,200}>|\]\([^)]*\)")
_NEGATION = re.compile(r"\b(?:not|never|no|nor|without|n't|cannot)\b", re.I)


# An assessment that is planned, sought or aimed at has not been recorded ("Contour seeks graduation and is preparing for a security audit").
_NOT_YET = re.compile(r"\b(?:seeks?|seeking|preparing|prepares?|plans?|planned|planning|aims?|intends?|intended|will|would|should|if and when|upcoming|future|eligible|apply|applying|required for)\b", re.I)


def _prose(text: str) -> str:
    return _URL.sub(" ", text)


def _unnegated(sentence: str, *regexes: re.Pattern) -> bool:
    """Every regex matches somewhere in the sentence with no negation in the 40 characters before that match."""
    return all(any(not _NEGATION.search(sentence[max(0, m.start() - 40):m.start()]) for m in rx.finditer(sentence)) for rx in regexes)


def _sentences(text: str) -> list[str]:
    text = _prose(text)
    parts = re.split(r"(?<=[.!?])\s+|\n+", text)
    return [re.sub(r"\s+", " ", p).strip(" #*-\t|") for p in parts if len(p.strip()) >= 12]


def _first(sentences: list[str], *regexes: re.Pattern) -> str:
    return next((s for s in sentences if _unnegated(s, *regexes)), "")


def design_completeness(text: str) -> list[dict]:
    """[{"id", "what", "question", "shown", "evidence"}]: `evidence` is the first sentence of the document that answers the question ('' when none does)."""
    sents = _sentences(text)
    party_words = {m.group(0).lower() for m in PARTIES.finditer(_prose(text))}
    found = {
        "OSPS-SA-01.01": _first(sents, PARTIES, ACTIONS) if len(party_words) >= 2 else "",
        "OSPS-SA-02.01": _first(sents, INTERFACES),
        "boundaries": _first(sents, BOUNDARIES),
        "OSPS-SA-03.01": next((x for x in sents if _unnegated(x, ASSESSMENT) and not _NOT_YET.search(x)), ""),
    }
    return [{"id": i, "what": what, "question": q, "shown": bool(found[i]), "evidence": found[i]} for i, what, q in QUESTIONS]


def missing(rows: list[dict]) -> list[str]:
    return [r["what"] for r in rows if not r["shown"]]
