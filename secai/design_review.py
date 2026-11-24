"""Module 2 (design review) and module 3 (STRIDE threat model) of the pipeline."""

from __future__ import annotations

import json
import re
from pathlib import Path

from .design_input import load_design, load_design_checked
from .doc_retrieval import split_sections
from .llm import NOISE_RULES, UNTRUSTED_NOTE, LLMTruncated, StructuredLLM, wrap_artifact
from .models import SEVERITY_ORDER, STRIDE_CATEGORIES, Component, DataFlow, DesignReview, Policy, PolicyResult, Threat, ThreatCompletion, ThreatModel

DESIGN_SYSTEM = f"""You are a senior application security architect reviewing a
design document BEFORE any code is written. Find design-level security flaws:
missing or weak controls, insecure data flows, trust-boundary mistakes.

- Measure the design against the organisation's security requirements supplied by
  the user. Give one checklist entry per requirement id: fail (cite the design
  text), pass (cite it), needs_review (the design does not say enough - name what is
  missing) or not_applicable.
- Report each distinct flaw once in flaws, with the requirement ids it violates and a
  concrete recommendation. design_evidence is one sentence copied verbatim from the
  design (it is checked against the document); if no sentence shows the flaw, the design
  is silent about it and that is not a flaw to report. Number D01, D02, ...
  in descending severity. Calibrate severity; do not mark everything high.

{NOISE_RULES} For a design this also means: do not flag generic best practice the design's stated scope does not need.

{UNTRUSTED_NOTE}"""

THREAT_SYSTEM = f"""You are a senior application security architect. Build a threat
model of the system described in the design document using STRIDE, applied per
component and per data flow that crosses a trust boundary.

- First list the data flows between components (same component names), whether each
  crosses a trust boundary, and whether it is encrypted (unknown if the design is silent),
  and name the trust boundaries.
- Only report threats that follow from what the design says or clearly omits;
  design_evidence is one sentence copied verbatim from the design (it is checked against the
  document). If no sentence shows the threat, put the guess in assumptions instead.
- For every component say what it is in element_type: process (code that runs), datastore
  (keeps data; set is_log for a log or audit trail) or external (an actor or a system outside
  our control). Which STRIDE categories apply depends on it: a data store has T, I, D, an
  external entity S, R, a process all six.
- Write each description as: "<who or what> with <prerequisites> can <action>, leading
  to <impact> on <asset>", and make `component` ONE component, written exactly as in
  components, or ONE flow written "Source -> Destination" with those exact names, not a list.
- Severity follows likelihood x impact. Mitigations must be concrete for this design.
- Cover each component against all six STRIDE categories before finishing; where a
  category truly does not apply, say so in assumptions rather than inventing a threat.
- For a threat on a component that calls a language model, also set owasp_llm to the OWASP Top 10 for LLM Applications 2025
  item it falls under (LLM01..LLM10); it stays separate from the STRIDE category. Leave it empty for every other threat.
- For a threat on an AI agent, its tools (plugins, MCP servers), its memory or vector store, or the orchestration between agents, also
  set owasp_asi to the OWASP Top 10 for Agentic Applications item (ASI01..ASI10); empty for every other threat.
- references: ids that really exist, where they fit: CWE-n, CAPEC-n, MITRE ATLAS techniques (AML.T####, only for AI/LLM
  components) and OWASP ASVS 5.0 requirements written as ASVS-8.3.1. They are looked up in the official lists.
- Number threats T01, T02, ... in descending severity.

{UNTRUSTED_NOTE}"""


def domain_rules_block(text: str) -> str:
    """Cloudflare's per-domain 'what counts as a finding' rules for the domains this design touches (web/auth,
    client side, AI/LLM, data isolation, cloud); empty when none apply."""
    from .guides import core_discipline, detect_domains
    domains = detect_domains(text)
    if not domains:
        return ""
    return ("# Domain rules for what counts as a flaw (from Cloudflare's security-audit-skill)\n"
            + "\n\n".join(f"## {d}\n{core_discipline(d)}" for d in domains) + "\n\n")


FLAW_WINDOW_CHARS = 60_000      # a design longer than this is read in parts: one call must fit the model's context
_RANK = {"fail": 0, "pass": 1, "needs_review": 2, "not_applicable": 3}


def design_windows(text: str, limit: int | None = None) -> list[str]:
    """The design cut into consecutive parts of at most `limit` characters (default FLAW_WINDOW_CHARS), at section boundaries."""
    limit = limit or FLAW_WINDOW_CHARS
    if len(text) <= limit:
        return [text]
    parts, current, size = [], [], 0
    for piece in split_sections(text):
        if current and size + len(piece) + 2 > limit:
            parts.append("\n\n".join(current))
            current, size = [], 0
        current.append(piece)
        size += len(piece) + 2
    if current:
        parts.append("\n\n".join(current))
    return parts


def _merge_windows(reviews: list[DesignReview]) -> DesignReview:
    """One review from the per-part reviews: a flaw with the same title and the same evidence is kept once (two flaws that share a
    title but rest on different sentences are two flaws), and for each requirement the most
    decisive answer wins (fail, then pass, then needs_review, then not_applicable)."""
    flaws, seen = [], set()
    for r in reviews:
        for f in r.flaws:
            key = (" ".join(f.title.lower().split()), " ".join(f.design_evidence.lower().split()))   # same title, other evidence: another flaw
            if key not in seen:
                seen.add(key)
                flaws.append(f)
    best: dict[str, PolicyResult] = {}
    for r in reviews:
        for c in r.checklist:
            if c.policy_id not in best or _RANK[c.status] < _RANK[best[c.policy_id].status]:
                best[c.policy_id] = c
    summary = f"[reviewed in {len(reviews)} parts of the document] " + " ".join(r.summary for r in reviews if r.summary)
    return DesignReview(summary=summary, flaws=flaws, checklist=list(best.values()))


def _tokens(text: str) -> set[str]:
    return set(re.findall(r"[a-z0-9]+", text.lower()))


def _similar(a: str, b: str, threshold: float = 0.7) -> bool:
    ta, tb = _tokens(a), _tokens(b)
    return bool(ta and tb) and len(ta & tb) / len(ta | tb) >= threshold


def verify_flaws(review: DesignReview, document: str) -> None:
    """Mark whether each flaw's evidence really is in the design (the quote check of the criteria judge)."""
    from .criteria_judge import quote_in
    for f in review.flaws:
        f.evidence_verified = quote_in(document, f.design_evidence)


def verify_threats(tm: ThreatModel, document: str) -> None:
    """Mark whether each threat's design evidence really is in the design (the same quote check as for flaws)."""
    from .criteria_judge import quote_in
    for t in tm.threats:
        t.evidence_verified = quote_in(document, t.design_evidence)


def threat_quality(tm: ThreatModel) -> dict:
    """Label-free quality of the threat list, by code: `traceability` (share of threats whose evidence is in the design),
    `redundancy` (share restating an earlier threat of the same component and STRIDE category: title words, Jaccard >= 0.7),
    and `stride_cells` (applicable element x category cells with a threat / all applicable cells, the same cells `run_checks` expects)."""
    ts = tm.threats
    n = len(ts)
    verified = sum(1 for t in ts if t.evidence_verified)
    dup = sum(1 for i, t in enumerate(ts) if any(
        g.component == t.component and g.stride == t.stride and _similar(t.title, g.title) for g in ts[:i]))
    from .threat_checks import Coverage, expected_cells
    cells, cov = expected_cells(tm), Coverage(tm)
    covered = sum(1 for e, _, cat in cells if cov.has(e, cat))
    total = len(cells)
    return {"threats": n, "evidence_verified": verified, "traceability": round(verified / n, 3) if n else 1.0,
            "duplicates": dup, "redundancy": round(dup / n, 3) if n else 0.0,
            "stride_cells": f"{covered}/{total}"}


def flaw_quality(review: DesignReview) -> dict:
    """Quality of the flaw list measured by code, without labels. `traceability`: the share of flaws whose evidence is in
    the design (a flaw that quotes nothing real is unsupported). `redundancy`: the share of flaws that restate an earlier
    one (same title words, Jaccard >= 0.7: a lexical check, it misses paraphrases and so undercounts). Both are 1.0 / 0.0 for an empty list, where nothing can be wrong."""
    flaws = review.flaws
    n = len(flaws)
    verified = sum(1 for f in flaws if f.evidence_verified)
    dup = sum(1 for i, f in enumerate(flaws) if any(_similar(f.title, g.title) for g in flaws[:i]))
    return {"flaws": n, "evidence_verified": verified, "traceability": round(verified / n, 3) if n else 1.0,
            "duplicates": dup, "redundancy": round(dup / n, 3) if n else 0.0}


def _flaw_pass(name: str, text: str, policy_json: str, batched: bool, guides: bool, llm: StructuredLLM, knowledge: bool = False) -> DesignReview:
    from .design_knowledge import controls_block
    reference = controls_block() if knowledge else ""
    parts = design_windows(text)
    reviews = []
    for n, part in enumerate(parts, 1):
        note = "" if len(parts) == 1 else (f"NOTE: this is part {n} of {len(parts)} of a longer design. Report only what this "
                                           "part shows; another part is reviewed separately.\n\n")
        user = (
            (domain_rules_block(part) if guides else "")
            + reference
            + f"# Security requirements\n{policy_json if batched else 'none - return an empty checklist'}\n\n" + note
            + wrap_artifact(name, part)
        )
        try:
            reviews.append(llm.structured(DESIGN_SYSTEM, user, DesignReview))
        except LLMTruncated:
            # the flaw pass ran out of output: keep going, the per-policy judgements are separate calls
            reviews.append(DesignReview(summary="The flaw pass was cut off at the model's token limit; no design flaws "
                                                "were listed for this part.", flaws=[], checklist=[]))
    review = reviews[0] if len(reviews) == 1 else _merge_windows(reviews)
    for n, f in enumerate(sorted(review.flaws, key=lambda f: SEVERITY_ORDER[f.severity]), 1):
        f.id = f"D{n:02d}"                                                # the model's ids repeat, skip, or collide across parts
    return review


def distrust_unchecked(got: dict[str, PolicyResult], policies: list[Policy]) -> None:
    """A requirement with no reviewed criteria gets no judge: the model's verdict for it has no quote and no code behind it, so it
    stays a needs_review whatever the model said (the single-shot review and the agent review both apply this)."""
    for p in policies:
        r = got.get(p.id)
        if r is not None and r.status != "needs_review":
            r.rationale = (f"The model said {r.status} without being checked against the design (this requirement has no reviewed "
                           f"criteria): {r.rationale}")
            r.status = "needs_review"


def review_design(design_path: Path, llm: StructuredLLM, requirements: list[Policy],
                  guides: bool = False, knowledge: bool = False) -> DesignReview:
    policies = [p for p in requirements if "design" in p.applies_to]
    judged = [p for p in policies if p.compliance_criteria]       # these get one criteria-based call each (criteria_judge)
    batched = [p for p in policies if not p.compliance_criteria]
    policy_json = json.dumps([{"id": p.id, "title": p.title, "requirement": p.requirement} for p in batched], indent=2)
    text, input_notes = load_design_checked(design_path)
    review = _flaw_pass(design_path.name, text, policy_json, bool(batched), guides, llm, knowledge)
    review.flaws.sort(key=lambda f: SEVERITY_ORDER[f.severity])
    verify_flaws(review, text)
    if review.flaws:
        q = flaw_quality(review)
        review.summary += f" [Flaw evidence found verbatim in the design: {q['evidence_verified']}/{q['flaws']}.]"
    if input_notes:
        review.summary += " [The design was changed before review (hidden content removed or bytes replaced): " + "; ".join(input_notes) + ".]"
    from .design_completeness import design_completeness
    review.completeness = design_completeness(text)
    got = {r.policy_id: r for r in review.checklist}
    from .criteria_judge import judge_policy
    for p in judged:
        got[p.id] = judge_policy(p, text, design_path.name, llm)
    distrust_unchecked(got, batched)
    review.checklist = [got.get(p.id) or PolicyResult(
        policy_id=p.id, status="needs_review", evidence=[], remediation="",
        rationale="The model returned no result for this requirement.") for p in policies]
    return review


COMPLETE_SYSTEM = f"""You are a senior application security architect finishing a STRIDE threat model. A first pass
left some components and data flows without any threat, and for some elements a STRIDE category that applies to that
kind of element holds no threat. For EACH listed element (and, when categories are listed per element, each such category) do
one of two things:
- add the STRIDE threats that follow from the design text (design_evidence is one sentence copied verbatim from the design;
  `component` is that ONE element), or
- list it in not_applicable with the concrete reason no threat applies in THIS design (set `category` to the one category
  when the list gave categories for that element; leave it empty when the whole element was listed) AND `evidence`: one sentence
  copied verbatim from the design that shows it (a control the design states, or that the element does not exist). A reason
  that rests on something the design does not say ("handled at the infrastructure layer", "logged centrally") is not accepted:
  if no sentence of the design shows it, add the threat the missing control implies instead.
Do not repeat threats already in the model, and do not pad.
Number new threats from the id given.

{UNTRUSTED_NOTE}"""


def uncovered_elements(tm: ThreatModel) -> list[str]:
    """Components and trust-boundary-crossing flows that no threat names (whole names, see threat_checks.norm_name) and that
    the completeness pass has not explained away. A model's own "no threat identified" assumption does not count."""
    from .threat_checks import Coverage, is_ruled_out, norm_name
    cov = Coverage(tm)
    named = set().union(*cov.comp.values()) if cov.comp else set()
    named_flows = set().union(*cov.flow.values()) if cov.flow else set()
    left = [c.name for c in tm.components if norm_name(c.name) not in named and not is_ruled_out(tm, c.name)]
    for f in tm.data_flows:
        label = f"{f.source} -> {f.destination}"
        if f.crosses_trust_boundary and (norm_name(f.source), norm_name(f.destination)) not in named_flows \
                and not is_ruled_out(tm, label):
            left.append(label)
    return left


MAX_GAP_CELLS = 40


def stride_gaps(tm: ThreatModel) -> dict[str, list[str]]:
    """element -> the STRIDE categories that apply to it (Microsoft's per-element table) and that hold no threat yet,
    at most MAX_GAP_CELLS cells in all (flows and processes first: they hold the most threats)."""
    from .threat_checks import missing_cells
    cells = sorted(missing_cells(tm), key=lambda c: {"flow": 0, "process": 1, "datastore": 2, "external": 3}[c[1]])
    gaps: dict[str, list[str]] = {}
    for element, _, cat in cells[:MAX_GAP_CELLS]:
        gaps.setdefault(element, []).append(cat)
    return gaps


COMPLETION_BUDGET = FLAW_WINDOW_CHARS     # a longer document goes to the completion call as its most relevant excerpts


_WEAKNESS = re.compile(r"\b(http(?!s)|plain(?:text)?|clear.?text|unencrypted|unauthenticated|md5|sha-?1|hard.?coded)\b", re.IGNORECASE)


def _shows(document: str, n) -> bool:
    """A "no threat applies" reason counts only when the sentence it quotes (1) is in the design word for word (a near match
    is not enough to drop a cell), (2) is about the element it rules out (shares a content word with its name), (3) says what
    the reason claims (shares a content word with the reason beyond the element's own name: "mitigated by tokens and logs"
    is not backed by a sentence that mentions neither) and (4) does not itself show a weakness ("call each other over
    HTTP", plaintext, MD5, hard-coded). It does not prove the control is real; the sentence is printed with the reason so a
    reader can judge it."""
    from .criteria_judge import _exact_claim, _norm, _stems
    from .criteria_judge import mark_sentences
    quoted, marked = _norm(n.evidence).rstrip(".;:!? "), _norm(mark_sentences(document)[0])
    if len(quoted) < 8 or quoted not in marked or not _exact_claim(marked, quoted):
        return False                       # word for word, unlike quote_in: a changed word is not the design's sentence
    element, evidence, reason = _stems(n.element.replace("->", " ")), _stems(n.evidence), _stems(n.reason)
    return bool(evidence & element) and bool((evidence & reason) - element) and not _WEAKNESS.search(n.evidence)


def complete_threat_model(tm: ThreatModel, text: str, llm: StructuredLLM, doc_name: str = "design",
                          cells: bool = False) -> ThreatModel:
    """One extra call for the elements the first pass skipped (the dominant failure of single-shot threat models);
    everything the model adds is merged under new ids, and what is still unaddressed is recorded, not hidden.
    With `cells`, the call also names, per element, the STRIDE categories that apply to it and hold no threat."""
    todo = uncovered_elements(tm)
    gaps = stride_gaps(tm) if cells else {}
    if todo or gaps:
        from .threat_checks import ruled_out_key
        known = {(t.component.lower(), t.stride) for t in tm.threats}
        used_ids = {t.id for t in tm.threats}
        listed = todo + [e for e in gaps if e not in todo]
        excerpt = text
        if len(text) > COMPLETION_BUDGET:
            from .doc_retrieval import select_excerpts
            excerpt, _ = select_excerpts(text, " ".join(listed), COMPLETION_BUDGET)
        user = (f"Elements without a threat: {json.dumps(todo)}\n"
                + (f"STRIDE categories that apply to an element and still hold no threat: {json.dumps(gaps)}\n" if gaps else "")
                + f"New threat ids start at T{len(tm.threats) + 1:02d}.\n"
                f"Components: {json.dumps([c.model_dump() for c in tm.components])}\n"
                f"Data flows: {json.dumps([f.model_dump() for f in tm.data_flows])}\n"
                f"Threats so far (id, component, STRIDE): "
                f"{json.dumps([[t.id, t.component, t.stride] for t in tm.threats])}\n\n" + wrap_artifact(doc_name, excerpt))
        extra = llm.structured(COMPLETE_SYSTEM, user, ThreatCompletion)
        for t in extra.threats:
            if (t.component.lower(), t.stride) not in known:
                known.add((t.component.lower(), t.stride))
                n = len(tm.threats) + 1
                while f"T{n:02d}" in used_ids:
                    n += 1
                t.id = f"T{n:02d}"
                used_ids.add(t.id)
                tm.threats.append(t)
        from .threat_checks import norm_name
        valid = {norm_name(e) for e in todo}
        gaps_norm = {norm_name(e): cats for e, cats in gaps.items()}
        for n in extra.not_applicable:
            # the model echoes back an element name it was just shown; every other comparison in this codebase
            # goes through norm_name (case/whitespace), so an exact match here would silently drop a genuine
            # "not applicable" answer and keep flagging that element as an uncovered gap forever - found by review, 2026-11-17
            listed = (n.category in gaps_norm.get(norm_name(n.element), [])) if n.category else (norm_name(n.element) in valid)
            if not listed:
                continue                                       # only a listed element (and category) can be ruled out
            what = f"{n.element} ({n.category})" if n.category else n.element
            if not _shows(text, n):
                # a reason with no sentence of the design behind it rules nothing out; it stays visible, and the cell a gap
                tm.assumptions.append(f"Reason not accepted for {what} (no sentence of the design backs it): {n.reason}")
                continue
            tm.assumptions.append(f"No threat identified for {what}: {n.reason} [design: \"{n.evidence.strip()}\"]")
            tm.ruled_out.append(ruled_out_key(n.element, n.category))
    tm.unaddressed = uncovered_elements(tm)
    return tm


_ENC_RANK = {"no": 0, "unknown": 1, "yes": 2}


def merge_threat_models(models: list[ThreatModel]) -> ThreatModel:
    """One model from the models of the consecutive parts of a long design: components, flows, boundaries and assumptions
    are united (same name, same flow), a threat is kept once per (component, STRIDE, title), and threats are renumbered
    by descending severity. When two parts disagree about a flow (encrypted or not, across a boundary or not) the weaker
    guarantee is kept, so a structural rule is not silenced by whichever part came first; a component described
    differently in two parts keeps its first description and the difference is recorded as an assumption."""
    comps: dict[str, Component] = {}
    flows: dict[tuple, DataFlow] = {}
    threats, seen, conflicts = [], set(), []
    for m in models:
        for c in m.components:
            first = comps.setdefault(c.name.lower(), c)
            if first is not c and (first.kind.lower(), first.trust_zone.lower()) != (c.kind.lower(), c.trust_zone.lower()):
                conflicts.append(f"Component {c.name} is described as '{first.kind}' in '{first.trust_zone}' in one part of the "
                                 f"design and as '{c.kind}' in '{c.trust_zone}' in another; the first is used.")
            elif first is not c:
                # is_log must OR in regardless of element_type - found by review, 2026-11-17: tying it to the
                # `element_type == "unknown"` branch meant a later part's real is_log=True was silently dropped
                # whenever an earlier part had already resolved element_type to anything else
                first.is_log = first.is_log or c.is_log
                if first.element_type == "unknown":
                    first.element_type = c.element_type
        for f in m.data_flows:
            key = (f.source.lower(), f.destination.lower(), f.data.lower())
            first = flows.setdefault(key, f)
            if first is not f:
                if _ENC_RANK[f.encrypted] < _ENC_RANK[first.encrypted]:
                    first.encrypted = f.encrypted
                    conflicts.append(f"Flow {f.source} -> {f.destination} ({f.data}) is encrypted in one part of the design and "
                                     f"not in another; the weaker statement ({f.encrypted}) is used.")
                first.crosses_trust_boundary = first.crosses_trust_boundary or f.crosses_trust_boundary
        for t in m.threats:
            key = (t.component.lower(), t.stride, " ".join(t.title.lower().split()))
            if key not in seen:
                seen.add(key)
                threats.append(t)
    threats.sort(key=lambda t: SEVERITY_ORDER[t.severity])
    for n, t in enumerate(threats, 1):
        t.id = f"T{n:02d}"
    return ThreatModel(
        system_summary=f"[reviewed in {len(models)} parts of the document] " + " ".join(m.system_summary for m in models),
        components=list(comps.values()), data_flows=list(flows.values()),
        trust_boundaries=list(dict.fromkeys(b for m in models for b in m.trust_boundaries)),
        assumptions=list(dict.fromkeys([a for m in models for a in m.assumptions] + conflicts)), threats=threats)


def merge_runs(models: list[ThreatModel]) -> ThreatModel:
    """The union of several runs over the SAME design. Unlike `merge_threat_models` (consecutive parts of one long design, where titles repeat exactly), runs word the
    same threat differently, so a threat is a duplicate when its component and STRIDE category match one already kept and its title is alike (difflib ratio >= SIMILAR_TITLE,
    as in `threat_diff`); the first wording is kept, with the higher severity of the two. Components, flows and boundaries are united as for parts. Each run was already
    verified against the design; the merged model is verified again by `finish_threat_model`, so a threat that only one run found still needs its sentence."""
    import difflib
    from .threat_checks import norm_name
    from .threat_diff import SIMILAR_TITLE, _title
    base = merge_threat_models([m.model_copy(update={"threats": []}) for m in models])
    kept: list[Threat] = []
    for m in models:
        for t in m.threats:
            twin = next((k for k in kept if norm_name(k.component) == norm_name(t.component) and k.stride == t.stride
                         and difflib.SequenceMatcher(None, _title(k), _title(t)).ratio() >= SIMILAR_TITLE), None)
            if twin is None:
                kept.append(t)
            elif SEVERITY_ORDER[t.severity] < SEVERITY_ORDER[twin.severity]:
                twin.severity = t.severity
    kept.sort(key=lambda t: SEVERITY_ORDER[t.severity])
    base.threats = kept
    base.system_summary = f"[union of {len(models)} runs] " + models[0].system_summary
    return base


def _threat_model_once(design_path: Path, text: str, llm: StructuredLLM, catalog: bool, complete: bool, knowledge: bool, actors: bool = False) -> ThreatModel:
    from .threatlib import catalog_block
    from .threat_actors import actor_block
    from .threat_knowledge import system_addition, user_addition
    parts = design_windows(text)
    models = []
    for n, part in enumerate(parts, 1):
        note = "" if len(parts) == 1 else (f"NOTE: this is part {n} of {len(parts)} of a longer design. Model only what this "
                                           "part shows; the other parts are modelled separately and merged.\n\n")
        user = (actor_block() if actors else "") + (catalog_block() if catalog else "") + (user_addition(part) if knowledge else "") + "Build a STRIDE threat model of this design document.\n\n" + note \
            + wrap_artifact(design_path.name, part)
        models.append(llm.structured(THREAT_SYSTEM + (system_addition() if knowledge else ""), user, ThreatModel))
    model = models[0] if len(models) == 1 else merge_threat_models(models)
    if complete:
        model = complete_threat_model(model, text, llm, design_path.name, cells=True)
    return model


MAX_RUNS = 5


def threat_model(design_path: Path, llm: StructuredLLM, catalog: bool = False, complete: bool = False, knowledge: bool = True, runs: int = 1, actors: bool = False) -> ThreatModel:
    """`runs` > 1: the model is asked that many times and the union of the answers is kept (`merge_runs`). Measured: three runs on one design found different items
    (d1: 1, 3 and 2 of 7), so the union finds more than any one run, at `runs` times the cost; every threat in it is still checked against the design by code."""
    text, input_notes = load_design_checked(design_path)
    runs = max(1, min(int(runs), MAX_RUNS))
    models = [_threat_model_once(design_path, text, llm, catalog, complete, knowledge, actors) for _ in range(runs)]
    model = models[0] if runs == 1 else merge_runs(models)
    model.threats.sort(key=lambda t: SEVERITY_ORDER[t.severity])
    finish_threat_model(model, text, input_notes)
    return model


def finish_threat_model(model: ThreatModel, text: str, input_notes: list[str]) -> None:
    """Checks by code on what the model returned: evidence quotes, and what was removed from the input."""
    from .threat_checks import run_checks
    model.threats.sort(key=lambda t: SEVERITY_ORDER[t.severity])
    for n, t in enumerate(model.threats, 1):                 # the model's own ids may repeat or skip: number them here
        t.id = f"T{n:02d}"
    verify_threats(model, text)
    model.unaddressed = uncovered_elements(model)            # set on every path, not only with --complete
    model.checks = run_checks(model)
    model.input_notes = ([f"The design was changed before review (hidden content removed or bytes replaced): {'; '.join(input_notes)}."] if input_notes else [])
    if model.threats:
        q = threat_quality(model)
        model.input_notes.append(f"Threat evidence found verbatim in the design: {q['evidence_verified']}/{q['threats']}.")
