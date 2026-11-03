# STRIDE ground truth for the four sample designs

Drafted by an AI (Claude) on 2026-11-02 for `eval/design_samples/d1..d4`. **Adopted unchanged by the thesis author (DuyPhuc-hust) on 2026-11-02**, after reading all 22 entries as a table; this is adoption, not independent labelling, so a score against it is a score against the AI's own list that a person agreed with. Each file has the
shape `eval/evaluate_design.py --truth` reads (`threats:` with `id`, `stride`, `keywords`), plus two fields for checking by hand:

- `evidence`: one sentence copied from the design that the threat follows from (checked by `tests/test_ground_truth_threats.py`), or
  empty when the threat is about something the design does NOT say (`kind: omission`).
- `confidence`: `high` when the design states the weakness outright, `medium` when it follows from what is stated, `low` for a
  threat a reviewer could reasonably leave out. `d2` and `d4` are nearly clean designs on purpose, so they hold few and weaker items.

How the scorer matches: a reported threat counts for an entry when its STRIDE category is the same and its title and description
contain every keyword (lower-cased); one reported threat credits one entry. Keywords are word stems, so a rewording can miss. This
measures recall only; a model threat that matches nothing may be a real one this list lacks, and needs reading by hand.
Change the keywords or the list freely: that is the point of a draft. No model had been run against these files when they were adopted.

A keyword may list synonyms with `|` (`"plain|unencrypted"`: any one counts). D1-T01 and D1-T02 were widened on 2026-11-03 after a reading of one model output showed `plain` missing `unencrypted`; see chapter 4 ("Bộ chấm module 3 chấm thấp một mục") for the check on runs that had not been looked at.
