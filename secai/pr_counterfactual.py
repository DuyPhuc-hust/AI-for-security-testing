"""Counterfactual check of a PR review comment: does the weakness go away when the line the comment points at is removed?

A reviewer can attach a plausible story to a line that is not what makes the code unsafe. `--verify` asks a second model to disprove the
story by reading code. This asks a different, cheaper question that the first one cannot fake: edit the file, ask again, compare.

  targeted edit   the cited line is replaced by a marker. A real defect AT that line should be gone, so the answer is "no longer present".
  control edit    one unrelated line (far from every cited line of that file) is replaced by the same marker. A real defect should be
                  unaffected, so the answer is "still present".

The answerer is a fresh call that sees the claim (file, CWE, what was reported - not the line number) and the edited file, and is not told
which edit it got. Code, not the model, turns the two answers into a label:

  attributed      targeted: gone, control: present   the defect is the cited line and the judgement is stable
  not_attributed  targeted: still present            the weakness survives removing the line the comment cites: the comment is about
                                                      something else (or something wider), so it is not attributable to this line
  unstable        targeted: gone, control: gone       the answer also changes when an irrelevant line is removed: nothing can be concluded
  unchecked       no usable line / file, or the model refused

The idea is the intervention check of CIVER (arXiv:2610.36010: a genuine defect responds to a targeted repair and stays stable under an
unrelated change) and the attribution point of arXiv:2608.25730 (a block can come from an issue that is not the target defect). Both
papers train or build much more around it; only the check is taken, written here from scratch with no code or prompts from either, and
neither paper's results are reproduced here. Whether this label separates real defects from false alarms is MEASURED in eval/results,
not assumed.
"""

from __future__ import annotations

import json

from pydantic import BaseModel, Field

from .evidence import split_lines
from .llm import UNTRUSTED_NOTE, LLMRefusal, StructuredLLM, wrap_artifact
from .models import PRComment, PRReview

MARKER = "<<line removed>>"
MIN_CONTROL_DISTANCE = 6
_STRUCTURAL = ("def ", "async def ", "class ", "@", "import ", "from ", "if ", "elif ", "else", "for ", "while ", "try", "except",
               "finally", "with ", "return", "}", "{", "case ", "switch", "package ", "using ", "#include")
_COMMENT = ("#", "//", "/*", "*", "--")

CF_SYSTEM = f"""You are checking whether a security weakness exists in a source file.
A reviewer reported a weakness (file, CWE, description). Below is a version of that file in which some lines were removed; each removed line
is replaced by {MARKER}. Read the file as it is NOW and decide: does the reported weakness still exist in this version?
Answer still_present=true only if the code you can see still contains it. Answer still_present=false if what made it a weakness is no longer
there. Do not guess what the removed line contained; judge what is shown.

{UNTRUSTED_NOTE}"""


class CounterfactualAnswer(BaseModel):
    still_present: bool = Field(description="true if the reported weakness is still in the file as shown")
    reason: str = Field(description="one sentence naming the code that decides it")


def neutralise(text: str, line_numbers: set[int]) -> str:
    """The file with each 1-based line in `line_numbers` replaced by the marker (indentation kept, every other line where it was)."""
    out = []
    for n, line in enumerate(split_lines(text), 1):
        out.append(line[:len(line) - len(line.lstrip())] + MARKER if n in line_numbers else line)
    return "\n".join(out)


def pick_control(text: str, cited: set[int]) -> int | None:
    """An unrelated plain statement: not blank, not a comment, not a structural line (a removed `def`/`if` would orphan its body, an edit that
    is not 'unrelated'), at least MIN_CONTROL_DISTANCE lines from every cited line. The one nearest the middle of the file; None if there is none."""
    lines = split_lines(text)
    eligible = [n for n, line in enumerate(lines, 1)
                if line.strip() and not line.strip().startswith(_COMMENT) and not line.strip().startswith(_STRUCTURAL)
                and all(abs(n - c) >= MIN_CONTROL_DISTANCE for c in cited)]
    return min(eligible, key=lambda n: (abs(n - len(lines) / 2), n)) if eligible else None


def decide(targeted_present: bool, control_present: bool | None) -> str:
    """The label (see the module docstring). `control_present` is None when no control edit was possible."""
    if targeted_present:
        return "not_attributed"
    if control_present is False:
        return "unstable"
    return "attributed"


def _ask(c: PRComment, name: str, text: str, llm: StructuredLLM) -> bool | None:
    claim = {"file": c.file, "cwe": c.cwe, "reported_weakness": c.comment}
    numbered = "\n".join(f"{i:4d} | {line}" for i, line in enumerate(split_lines(text), 1))
    try:
        return llm.structured(CF_SYSTEM, f"# Reported weakness\n{json.dumps(claim, indent=2)}\n\n" + wrap_artifact(name, numbered),
                              CounterfactualAnswer).still_present
    except LLMRefusal:
        return None


def counterfactual_check(review: PRReview, files: dict[str, str], llm: StructuredLLM) -> dict[str, int]:
    """Label every comment of `review` in place (`PRComment.counterfactual`) and return the count per label. Two LLM calls per comment (one
    when no control line exists). Nothing is dropped here; `drop_unattributed` is a separate, explicit step."""
    counts = {"attributed": 0, "not_attributed": 0, "unstable": 0, "unchecked": 0}
    cited: dict[str, set[int]] = {}
    for c in review.comments:
        cited.setdefault(c.file, set()).add(c.line)
    for c in review.comments:
        text = files.get(c.file)
        lines = split_lines(text) if text is not None else []
        if text is None or not (1 <= c.line <= len(lines)):
            c.counterfactual = "unchecked"
        else:
            targeted = _ask(c, c.file, neutralise(text, {c.line}), llm)
            control_line = pick_control(text, cited[c.file])
            control = _ask(c, c.file, neutralise(text, {control_line}), llm) if control_line and targeted is not None else None
            c.counterfactual = "unchecked" if targeted is None else decide(targeted, control)
        counts[c.counterfactual] += 1
    return counts


def drop_unattributed(review: PRReview) -> int:
    """Move `not_attributed` comments to `dropped_comments` (listed, never silently lost), like a rejected `--verify` comment. `unstable` and
    `unchecked` stay: absence of a clean answer is not a reason to remove a finding (recall is the module's measured weakness)."""
    kept, dropped = [], []
    for c in review.comments:
        if c.counterfactual == "not_attributed":
            c.verification, c.verification_reason = "rejected", "counterfactual: the weakness is still there with the cited line removed"
            dropped.append(c)
        else:
            kept.append(c)
    review.comments = kept
    review.dropped_comments += dropped
    return len(dropped)
