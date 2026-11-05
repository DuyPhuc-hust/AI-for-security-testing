from secai.design_knowledge import DOMAINS, controls_block


def test_the_block_lists_the_controls_of_the_design_level_domains_only():
    b = controls_block()
    ids = [line[2:].split(" ", 1)[0] for line in b.splitlines() if line.startswith("- ")]
    assert ids and all(i.split("-")[0].lower() in DOMAINS for i in ids)
    assert {"NS-1", "PA-1", "DP-4"} <= set(ids) and not any(i.startswith(("DS-", "BR-", "GS-")) for i in ids)       # the controls the design review missed are in
    assert "CC BY 4.0" in b and "sentence of the design shows the component" in b and all(len(line) < 400 for line in b.splitlines() if line.startswith("- "))


def test_the_flaw_pass_receives_the_reference_controls_only_when_switched_on(tmp_path):
    from secai.design_review import review_design
    from secai.models import DesignReview

    class LLM:
        def __init__(self): self.users = []

        def structured(self, system, user, schema):
            self.users.append(user)
            return DesignReview(summary="s", flaws=[], checklist=[])
    design = tmp_path / "d.md"
    design.write_text("# Shop\nThe admin panel is served from the same host as the public shop. Customer records are kept in one database.\n")
    on, off = LLM(), LLM()
    review_design(design, on, [], knowledge=True)
    review_design(design, off, [])                      # off by default: its effect is not measured yet
    assert "Reference controls (Microsoft cloud security benchmark" in on.users[0] and "DP-4" in on.users[0]
    assert "Reference controls" not in off.users[0]
