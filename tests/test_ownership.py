import json

import secai.ownership as ownership
from secai.models import Finding
from secai.ownership import label_packages, package_of


def _f(path):
    return Finding(id="F1", source="x", rule_id="r", file=path, line=1, severity="low", message="m", cwe=None, snippet="s")


def test_a_file_belongs_to_the_nearest_directory_that_declares_a_package(tmp_path):
    (tmp_path / "composer.json").write_text(json.dumps({"name": "acme/site"}))
    for d in ("mods/core/src", "mods/plugin/src", "app/Http"):
        (tmp_path / d).mkdir(parents=True)
    (tmp_path / "mods/core/composer.json").write_text(json.dumps({"name": "vendor/core"}))
    (tmp_path / "mods/plugin/package.json").write_text(json.dumps({"name": "vendor-plugin"}))
    assert package_of("mods/core/src/A.php", tmp_path) == "mods/core"
    assert package_of("mods/plugin/src/b.js", tmp_path) == "mods/plugin"
    assert package_of("app/Http/C.php", tmp_path) == "" and package_of("index.php", tmp_path) == ""      # the project's own files


def test_an_oversized_manifest_is_skipped_like_the_other_json_identity_candidates_instead_of_read_in_full(tmp_path, monkeypatch):
    """Found by review, 2026-11-18: _json_identity() already caps JSON files at MAX_IDENTITY_BYTES, but _declares_package()
    read composer.json/package.json in full regardless of size, an inconsistent size discipline within the same module."""
    monkeypatch.setattr(ownership, "MAX_IDENTITY_BYTES", 10)
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg/package.json").write_text(json.dumps({"name": "vendor/x"}))      # well over 10 bytes
    assert package_of("pkg/a.js", tmp_path) == ""


def test_the_names_of_folders_decide_nothing_and_a_nameless_manifest_is_not_a_package(tmp_path):
    for d in ("vendor/x", "lang/ja", "platform/z", "src/esm"):
        (tmp_path / d).mkdir(parents=True)
    (tmp_path / "src/esm/package.json").write_text('{"type": "module"}')            # configuration, not a package
    assert [package_of(p, tmp_path) for p in ("vendor/x/a.php", "lang/ja/auth.php", "platform/z/b.php", "src/esm/c.js")] == ["", "", "", ""]
    (tmp_path / "platform/z/go.mod").write_text("module example.com/z\n")
    assert package_of("platform/z/b.php", tmp_path) == "platform/z"


def test_labelling_changes_nothing_but_the_label(tmp_path):
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg/Cargo.toml").write_text("[package]\nname='p'\n")
    fs = [_f("pkg/a.rs"), _f("top.rs")]
    assert label_packages(fs, tmp_path) == {"pkg": 1}
    assert [f.package for f in fs] == ["pkg", ""] and all(f.reported for f in fs)


def test_the_report_says_where_the_findings_are(tmp_path):
    from secai.code_scan import ScanResult
    from secai.report import code_markdown
    a, b = _f("pkg/a.rs"), _f("top.rs")
    a.package = "pkg"
    md = code_markdown(ScanResult(str(tmp_path), [a, b], ["pkg/a.rs", "top.rs"]))
    assert "1 in the project's own files, 1 in 1 nested packages" in md and "`pkg` 1" in md


def test_a_package_that_declares_itself_in_an_unlisted_file_is_still_found_by_what_the_file_says(tmp_path):
    (tmp_path / "ext/backup/src").mkdir(parents=True)
    (tmp_path / "ext/backup/plugin.json").write_text(json.dumps({"id": "acme/backup", "name": "Backup", "version": "2.0.9"}))
    (tmp_path / "ext/data").mkdir(parents=True)
    (tmp_path / "ext/data/settings.json").write_text(json.dumps({"name": "only a name"}))           # no version: not an identity
    assert package_of("ext/backup/src/X.php", tmp_path) == "ext/backup"
    assert package_of("ext/data/y.php", tmp_path) == ""


def test_a_finding_message_is_never_cut_in_the_middle_of_a_word(tmp_path):
    """The Issue column used to hard-cut at 120 characters: '... (generic pattern, not a proved fl'. Short enough text is shown whole; long text is clipped at a word with an ellipsis."""
    from secai.code_scan import ScanResult
    from secai.report import _clip, code_markdown
    msg = "File function called with a variable path - path traversal if request data reaches it. (generic pattern, not a proved flow)"
    assert len(msg) > 120
    f = _f("a.php")
    f.message = msg
    md = code_markdown(ScanResult(str(tmp_path), [f], ["a.php"]))
    assert "not a proved flow)" in md and "proved fl " not in md and "proved fl|" not in md
    long = " ".join(["word"] * 200)
    out = _clip(long, 100)
    assert out.endswith("…") and len(out) <= 101 and not out[:-1].endswith("wor") and _clip("short text", 100) == "short text"


def test_code_spans_keep_their_characters_and_the_text_around_them_is_still_escaped():
    """`$this->getRealPath()` printed as `$this-&gt;getRealPath()` because the text was escaped twice (server and web renderer). A code span is literal in markdown; text outside it stays escaped."""
    from secai.report import _md
    assert _md("`file_get_contents($this->path)`: reads <b>x</b> [link](u)") == "`file_get_contents($this->path)`: reads &lt;b&gt;x&lt;/b&gt; \\[link\\](u)"
    assert _md("<img src=x onerror=alert(1)>") == "&lt;img src=x onerror=alert(1)&gt;"
    assert _md("a ` b <i> ` c") == "a ` b <i> ` c" or "&lt;i&gt;" in _md("a ` b <i> ` c")
    assert _md("unbalanced ` <i>") == "unbalanced ` &lt;i&gt;"


def test_issues_are_listed_by_kind_with_the_places_under_each(tmp_path):
    """Forty rows that differ only in the file hide that it is one kind of weakness. One block per kind, most serious first; a model-written issue is never merged with another."""
    from secai.code_scan import ScanResult
    from secai.report import code_markdown
    def mk(i, rule, path, sev, msg, detail="", source="pattern"):
        f = _f(path)
        f.id, f.rule_id, f.severity, f.message, f.detail, f.source = i, rule, sev, msg, detail, source
        return f
    fs = [mk("F1", "p.path", "a.php", "low", "File function with a variable path.", "`fopen($a)`"), mk("F2", "p.path", "b.php", "high", "File function with a variable path.", "`fopen($b)`"),
          mk("F3", "p.path", "c.php", "low", "File function with a variable path.", "`unlink($c)`"), mk("F4", "p.hash", "d.php", "medium", "Weak hash.", "`md5($x)`"),
          mk("F5", "llm", "e.php", "low", "Missing ownership check", source="llm"), mk("F6", "llm", "f.php", "low", "Missing ownership check", source="llm")]
    md = code_markdown(ScanResult(str(tmp_path), fs, ["a.php"]))
    assert "6 finding(s) in 4 kind(s) of issue" in md                           # 2 pattern kinds + 2 separate model issues
    assert md.count("### File function with a variable path.") == 1 and "3 place(s): 1 high, 2 low" in md
    assert md.index("### File function") < md.index("### Weak hash.")           # high before medium
    block = md[md.index("### File function"):md.index("### Weak hash.")]
    assert block.index("`b.php:1`") < block.index("`a.php:1`") and "`fopen($b)`" in block and block.count("File function with a variable path.") == 1
    assert md.count("### Missing ownership check") == 2
