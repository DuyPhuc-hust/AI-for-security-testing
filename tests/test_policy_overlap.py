from secai.models import Policy
from secai.policy_overlap import keys, overlap, overlap_markdown, source_of


def pol(i, refs=(), cwe=()):
    return Policy(id=i, title=f"title {i}", requirement="Requirement text long enough.", applies_to=["design"], references=list(refs), cwe=list(cwe))


def test_keys_fold_revisions_and_enhancements_into_the_base_nist_control():
    assert keys(pol("A-1", ["NIST SP 800-53 r4 AC-4", "NIST SP 800-53 Rev 5.2.0 AC-04(21)", "OpenCRE 486-813", "ASVS 5.0.0 6.4.3"], ["CWE-89"])) == {
        "nist800-53:AC-4", "opencre:486-813", "asvs-5.0.0:6.4.3", "cwe:CWE-89"}
    assert keys(pol("A-2", ["NIST SP 800-53 SA-1, SA-8, SA-15"])) == {"nist800-53:SA-1", "nist800-53:SA-8", "nist800-53:SA-15"}
    assert keys(pol("A-3", ["something else entirely"])) == set()


def test_two_catalogues_citing_the_same_control_are_linked_and_one_catalogue_alone_is_not():
    pols = [pol("MCSB-NS-1", ["NIST SP 800-53 r4 AC-4"]), pol("NIST-AC-04", ["NIST SP 800-53 Rev 5.2.0 AC-04"]), pol("OSPS-X-1", ["NIST SSDF PO.1.1"]),
            pol("SSDF-PO.1.1", ["NIST SP 800-53 SA-8"]), pol("NIST-SA-08", ["NIST SP 800-53 Rev 5.2.0 SA-8"]), pol("NIST-SA-09", ["NIST SP 800-53 Rev 5.2.0 SA-8"])]
    r = overlap(pols)
    ids = [c["policies"] for c in r["clusters"]]
    assert ["MCSB-NS-1", "NIST-AC-04"] in ids and ["NIST-SA-08", "NIST-SA-09", "SSDF-PO.1.1"] in ids      # NIST-SA-08 and -09 are the same catalogue: linked only through SSDF
    assert r["linked"] == 5 and r["total"] == 6 and r["unique_controls"] == 3        # 6 requirements, 2 clusters, 1 alone
    assert {"from": "MCSB", "to": "NIST", "policies": 1, "of": 1} in r["pairs"]
    md = overlap_markdown(r, "test")
    assert "At most **3** distinct controls" in md and "Nothing is merged or dropped by code" in md


def test_source_is_the_id_prefix():
    assert [source_of(i) for i in ("ASVS-1.1.1", "NIST-AC-02", "MCSB-NS-1", "OSPS-AC-01.01", "SSDF-PO.1.1", "POL-12")] == ["ASVS", "NIST", "MCSB", "OSPS", "SSDF", "POL"]
