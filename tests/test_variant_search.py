"""Module 4: once a finding is confirmed, search the repo for the same pattern elsewhere (idea: Lazarus-AI/clearwing,
MIT - see docs/related_work.md §22 and secai/variant_search.py's module docstring)."""

from secai.models import Finding
from secai.variant_search import VariantPattern, find_variants, generate_pattern, search_variants


def _finding(file="a.py", line=3, cwe="CWE-78", rule="r1", message="shell injection"):
    return Finding(id="F1", source="llm", rule_id=rule, file=file, line=line, severity="high", message=message,
                   cwe=cwe, snippet="os.system(cmd)")


class FakeLLM:
    def __init__(self, pattern=None, raises=False):
        self.pattern = pattern
        self.raises = raises
        self.calls = []

    def structured(self, system, user, schema):
        self.calls.append((system, user, schema))
        if self.raises:
            raise RuntimeError("boom")
        assert schema is VariantPattern
        return self.pattern


def test_generate_pattern_asks_the_llm_with_the_finding_and_returns_its_pattern():
    llm = FakeLLM(VariantPattern(grep_regex=r"os\.system\(", semantic_description="shell exec"))
    pattern = generate_pattern(_finding(), llm)
    assert pattern.grep_regex == r"os\.system\("
    assert "a.py" in llm.calls[0][1] and "os.system(cmd)" in llm.calls[0][1]


def test_generate_pattern_returns_none_on_llm_error_instead_of_raising():
    assert generate_pattern(_finding(), FakeLLM(raises=True)) is None


def test_generate_pattern_returns_none_for_an_empty_pattern():
    assert generate_pattern(_finding(), FakeLLM(VariantPattern(grep_regex="", semantic_description="x"))) is None


def test_search_variants_finds_matches_elsewhere_but_skips_the_source_line(tmp_path):
    (tmp_path / "a.py").write_text("def f():\n    os.system(cmd)\n")      # the confirmed finding's own file
    (tmp_path / "b.py").write_text("def g():\n    os.system(other)\n    print('fine')\n")
    pattern = VariantPattern(grep_regex=r"os\.system\(", semantic_description="shell exec")
    hits = search_variants(tmp_path, pattern, exclude_file="a.py", exclude_line=2)
    assert hits == [("b.py", 2, "os.system(other)")]


def test_search_variants_rejects_an_invalid_regex_without_raising(tmp_path):
    (tmp_path / "a.py").write_text("os.system(x)\n")
    pattern = VariantPattern(grep_regex="os.system(", semantic_description="broken")   # unbalanced paren
    assert search_variants(tmp_path, pattern, "", 0) == []


def test_search_variants_caps_at_max_matches(tmp_path, monkeypatch):
    import secai.variant_search as vs
    monkeypatch.setattr(vs, "MAX_MATCHES", 2)
    (tmp_path / "a.py").write_text("\n".join(["os.system(x)"] * 5) + "\n")
    pattern = VariantPattern(grep_regex=r"os\.system\(", semantic_description="shell exec")
    assert len(search_variants(tmp_path, pattern, "", 0)) == 2


def test_find_variants_returns_new_unverified_findings_for_each_match(tmp_path):
    (tmp_path / "a.py").write_text("def f():\n    os.system(cmd)\n")
    (tmp_path / "b.py").write_text("def g():\n    os.system(other)\n")
    llm = FakeLLM(VariantPattern(grep_regex=r"os\.system\(", semantic_description="shell exec via os.system"))
    variants = find_variants(tmp_path, _finding(file="a.py", line=2), llm)
    assert len(variants) == 1
    v = variants[0]
    assert v.file == "b.py" and v.line == 2 and v.id == "F1-variant-1" and v.source == "variant-search"
    assert v.cwe == "CWE-78" and v.verdict is None                         # a hypothesis, not a verdict
    assert "a.py:2" in v.message and "shell exec via os.system" in v.message


def test_find_variants_returns_nothing_when_the_llm_gives_no_usable_pattern(tmp_path):
    (tmp_path / "a.py").write_text("os.system(cmd)\n")
    assert find_variants(tmp_path, _finding(), FakeLLM(raises=True)) == []
