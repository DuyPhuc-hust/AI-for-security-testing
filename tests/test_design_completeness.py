from pathlib import Path

from secai.design_completeness import design_completeness, missing
from secai.design_review import review_design
from secai.models import DesignReview
from secai.report import design_markdown

ROOT = Path(__file__).resolve().parent.parent


def test_a_document_with_no_content_shows_none_of_the_four_basics():
    assert missing(design_completeness("This is a project. It is good. We like it a lot.")) == [
        "actors and actions", "external interfaces", "network zones and trust boundaries", "security assessment or threat model"]


def test_evidence_is_a_sentence_of_the_document_and_the_question_is_answered_by_its_words():
    doc = ("Customers browse products and place orders through the web app. The REST API is served at /api/orders and is public, behind the load balancer. "
           "A threat model was reviewed in March.")
    rows = {r["id"]: r for r in design_completeness(doc)}
    assert all(r["shown"] for r in rows.values())
    for r in rows.values():
        assert r["evidence"] and r["evidence"] in doc.replace("\n", " ")


def test_one_actor_alone_is_not_enough_but_a_system_and_a_person_are():
    assert design_completeness("Staff read reports through the API.")[0]["shown"]
    assert not design_completeness("Reports are boring and very long documents indeed.")[0]["shown"]


def test_the_sample_designs_are_all_missing_a_security_assessment_and_one_lacks_network_zones():
    got = {f: missing(design_completeness((ROOT / f).read_text())) for f in ("eval/design_samples/d1_shop_monolith.md", "eval/design_samples/d3_api_service.md")}
    assert all("security assessment or threat model" in m for m in got.values())
    assert got["eval/design_samples/d3_api_service.md"] == ["network zones and trust boundaries", "security assessment or threat model"]


def test_the_review_carries_the_completeness_and_the_report_names_what_is_not_shown(tmp_path):
    class LLM:
        def structured(self, system, user, schema):
            return DesignReview(summary="s", flaws=[], checklist=[])
    design = tmp_path / "d.md"
    design.write_text("# D\nCustomers use the web app. The REST API reads the database.\n")
    review = review_design(design, LLM(), [])
    assert [r["id"] for r in review.completeness] == ["OSPS-SA-01.01", "OSPS-SA-02.01", "boundaries", "OSPS-SA-03.01"]
    md = design_markdown(review, "d.md", [])
    assert "## Design completeness" in md and "Not shown:" in md and "security assessment or threat model" in md


def test_urls_disclaimers_and_plans_are_not_answers():
    """Found on real CNCF self-assessments: a GitHub URL is not an interface, 'cloud' in a tagline is not a trust boundary, a disclaimer or a planned audit is not an assessment."""
    doc = ("Author: Jane. Software | https://github.com/example/project\n"
           "It is not intended to provide a security audit of Example, or function as an independent assessment.\n"
           "Example seeks graduation and is preparing for a security audit.\n"
           "A cloud native tool for storage.\n")
    rows = {r["id"]: r for r in design_completeness(doc)}
    assert not rows["OSPS-SA-02.01"]["shown"] and not rows["boundaries"]["shown"] and not rows["OSPS-SA-03.01"]["shown"]
    real = {r["id"]: r for r in design_completeness("Keycloak received an external penetration test from Cure53 in 2019. Clients reach the API over HTTPS behind a load balancer.")}
    assert real["OSPS-SA-03.01"]["shown"] and real["OSPS-SA-02.01"]["shown"] and real["boundaries"]["shown"]
