"""Gitleaks-rule secret scanner (secai/secrets.py). Secret-shaped strings are assembled at run time so this file
does not itself trip secret scanners."""

import re

from secai.code_scan import scan_code
from secai.secrets import _go_to_py, iter_scannable, load_rules, redact, scan_secrets, scan_text, shannon_entropy

RS = load_rules()
RANDOM = "x7Qp2Lm9" + "ZkR4tV8w" + "B3nY6cJ1"          # high-entropy, no stop-word inside
AWS = "AKIA" + "Z7Q2K5XW4M3P6LTB"      # AWS ids use only A-Z and 2-7 after the prefix
SLACK = "xoxb-" + "123456789012-1234567890123-" + "AbCdEfGhIjKlMnOpQrStUvWx"


def test_every_upstream_rule_is_usable_in_python():
    assert len(RS.rules) >= 220 and RS.skipped == []


def test_go_regex_conversion():
    assert _go_to_py(r"a\z") == r"a\Z"
    assert _go_to_py(r"(?i)abc") == r"(?i)abc"                                   # at the start: untouched
    assert _go_to_py(r"x(?i)y(z|w)") == r"x(?i:y(z|w))"                          # mid-pattern flag -> scoped group
    assert _go_to_py(r"(a(?i)b)c") == r"(a(?i:b))c"                              # closes where its group closes
    assert _go_to_py(r"[(?i)]x(?i)y") == r"[(?i)]x(?i:y)"                        # a class is not syntax
    assert _go_to_py(r"\(?i\)x") == r"\(?i\)x"                                   # escaped parens are not a flag group
    for p in (r"x(?i)y(z|w)", r"(a(?i)b)c", r"(?i)ab(?-i:C)d"):
        re.compile(_go_to_py(p))


def test_detects_real_format_secrets_and_redacts_them():
    text = f'cfg = {{"id": "{AWS}", "bot": "{SLACK}"}}\napi_key = "{RANDOM}"\n'
    hits = scan_text("app/conf.py", text, RS)
    assert {h.rule_id for h in hits} >= {"aws-access-token", "slack-bot-token", "generic-api-key"}
    assert next(h for h in hits if h.rule_id == "aws-access-token").line == 1
    assert next(h for h in hits if h.rule_id == "generic-api-key").line == 2
    for h in hits:
        assert RANDOM not in h.redacted and AWS not in h.redacted and SLACK not in h.redacted


def test_upstream_allowlists_keep_noise_out():
    assert scan_text("a.py", 'key = "AKIAIOSFODNN7EXAMPLE"\n', RS) == []         # documentation key (stop-word)
    assert scan_text("a.py", 'password = "${DB_PASSWORD}"\n', RS) == []           # placeholder
    assert scan_text("a.py", 'password = os.environ["DB_PASSWORD"]\n', RS) == []   # no literal
    assert scan_text("a.py", 'api_key = "aaaaaaaaaaaaaaaa"\n', RS) == []           # below the entropy floor
    assert scan_text("package-lock.json", f'"token": "{RANDOM}"\n', RS) == []      # globally allowlisted path


def test_shannon_entropy_and_redact():
    assert shannon_entropy("aaaa") == 0 and shannon_entropy("abcd") == 2.0
    assert redact("abcdefghijkl") == "abcd***" and redact("short") == "***"


def test_project_scan_covers_config_files_and_skips_vendored_dirs(tmp_path):
    (tmp_path / ".env").write_text(f'API_KEY="{RANDOM}"\n')
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text(f'var k = "{AWS}";\n')
    (tmp_path / "logo.png").write_bytes(b"\x89PNG")
    assert [p.name for p in iter_scannable(tmp_path)] == [".env"]
    findings, notes = scan_secrets(tmp_path)
    assert [(f.source, f.file, f.cwe) for f in findings] == [("gitleaks-rules", ".env", "CWE-798")]
    assert RANDOM not in findings[0].message and notes == []


def test_scan_code_includes_secret_findings_and_can_turn_them_off(tmp_path):
    (tmp_path / "app.py").write_text(f'API_KEY = "{RANDOM}"\n')
    on = scan_code(tmp_path, use_semgrep=False, use_bandit=False)
    off = scan_code(tmp_path, use_semgrep=False, use_bandit=False, use_secrets=False)
    assert [f.source for f in on.findings] == ["gitleaks-rules"] and off.findings == []


def test_a_translated_label_is_not_a_credential_but_ascii_tokens_still_are():
    """Found on a CMS with 36 interface languages: 'password' => 'パスワード' was reported as a Generic API Key. The decision is a Unicode property of the value, not a folder or language list."""
    from secai.secrets import looks_like_text, scan_text
    labels = "\n".join(["<?php return [", "'password' => 'パスワードを入力してください',", "'current_password' => 'Järjestelmänvalvojan salasanan',", "'secret_key' => 'Сервисный секретный ключ пользователя',", "];"])
    assert scan_text("any/place/x.php", labels) == []                      # the path plays no part: the same text under another name gives the same answer
    assert scan_text("any/place/x.php", labels, shape_gate=False), "the rule alone does match these, which is why the gate exists"
    token = "AIza" + "SyB2u-DFpHoT48SrLpTueWrgJ-C1XDsGeDc"
    assert any(h.rule_id == "gcp-api-key" for h in scan_text("notify.txt", f'apiKey: "{token}",'))
    assert any(h.rule_id == "generic-api-key" for h in scan_text("core.json", '"marketplaceToken": "4213b8a25ff8450801de60824a281c13db631d20",'))
    assert looks_like_text("パスワード") and looks_like_text("Löschen123456") and not looks_like_text("AIzaSyB2u-DFpHoT48SrLpTueWrgJ") and not looks_like_text("4213b8a25ff8450801de60824a281c13")


def test_a_firebase_web_key_is_a_public_identifier_not_a_leaked_secret(tmp_path):
    """Found on a real project: `apiKey: "AIza..."` in a Firebase web config was reported as a leaked GCP key. The decision reads the configuration object around the key."""
    from secai.secrets import is_firebase_web_config, scan_secrets
    key = "AIza" + "SyB2u-DFpHoT48SrLpTueWrgJ-C1XDsGeDc"
    (tmp_path / "web.txt").write_text("const firebaseConfig = {\n  apiKey: \"" + key + "\",\n  authDomain: \"demo-app.firebaseapp.com\",\n  projectId: \"demo-app\",\n};\n")
    (tmp_path / "server.txt").write_text("GOOGLE_MAPS_SERVER_KEY = \"" + key + "\"\n")
    got = {f.file: f.severity for f in scan_secrets(tmp_path)[0]}
    assert got == {"web.txt": "low", "server.txt": "high"}
    assert is_firebase_web_config("x\nauthDomain: 'a.firebaseapp.com'\n", 1) and not is_firebase_web_config("x = 'AIza'\n", 1)


def test_a_path_only_rule_still_respects_its_own_and_the_global_allowlist():
    """Found by review, 2026-11-17: a path-only rule (regex absent, only `path`) appended its hit and `continue`d
    before either allowlist was ever consulted - unlike every regex-based rule just below it in the same loop,
    which already checks both. A future custom/path-only rule meant to exempt fixture files had no way to."""
    from secai.secrets import Allow, RuleSet, SecretRule
    rule = SecretRule(id="test-path-only", description="d", regex=None, keywords=[], entropy=0, secret_group=None,
                      path=re.compile(r"\.p12$"), allows=[Allow(paths=[re.compile(r"^fixtures/")])])
    rs = RuleSet(rules=[rule], global_allow=Allow(), skipped=[])
    assert [h.rule_id for h in scan_text("secrets/real.p12", "", rs)] == ["test-path-only"]   # not exempt: still fires
    assert scan_text("fixtures/example.p12", "", rs) == []                                   # exempt per the rule's own allowlist
