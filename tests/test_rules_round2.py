"""Rules added in the module 4 research round (2026-11-06): each has a vulnerable and a safe look-alike, and the expectation is by line, never by file or folder name."""

import json
import shutil
import subprocess

import pytest

from secai.code_scan import LOCAL_RULES

needs_semgrep = pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep not installed")


def _run(source: str, name: str, tmp_path):
    (tmp_path / name).write_text(source)
    proc = subprocess.run(["semgrep", "scan", "--config", str(LOCAL_RULES), "--no-git-ignore", "--json", "--quiet", "--metrics=off", str(tmp_path)], capture_output=True, text=True)
    return sorted((r["check_id"].split(".")[-1], r["start"]["line"]) for r in json.loads(proc.stdout)["results"])


@needs_semgrep
def test_python_rules(tmp_path):
    src = (
        "import yaml, marshal, jsonpickle, ssl, tarfile, requests\n"                           # 1
        "a = yaml.load(data)\n"                                                                  # 2  yaml-load-without-safe-loader
        "b = yaml.load(data, Loader=yaml.SafeLoader)\n"                                          # 3  safe
        "c = yaml.safe_load(data)\n"                                                             # 4  safe
        "d = marshal.loads(blob)\n"                                                              # 5  object-deserialisers
        "e = jsonpickle.decode(blob)\n"                                                          # 6  object-deserialisers
        "r = requests.get(url, verify=False)\n"                                                  # 7  tls-verification-disabled
        "r2 = requests.get(url, verify=True)\n"                                                  # 8  safe
        "ctx = ssl._create_unverified_context()\n"                                               # 9  tls-verification-disabled
        "from django.views.decorators.csrf import csrf_exempt\n"                                 # 10
        "@csrf_exempt\n"                                                                         # 11
        "def hook(request):\n"                                                                   # 12 django-csrf-exempt (reported at the decorator line)
        "    return 1\n"                                                                         # 13
        "from django.utils.safestring import mark_safe\n"                                        # 14
        "x = mark_safe(user_html)\n"                                                             # 15 marked-safe-non-literal
        "y = mark_safe('<b>fixed</b>')\n"                                                        # 16 safe
        "class F:\n"                                                                             # 17
        "    class Meta:\n"                                                                      # 18
        "        model = 1\n"                                                                    # 19
        "        fields = '__all__'\n"                                                           # 20 model-form-exposes-every-field (from class Meta)
        "class G:\n"                                                                             # 21
        "    class Meta:\n"                                                                      # 22
        "        fields = ['name']\n"                                                            # 23 safe
        "tarfile.open(p).extractall(dest)\n"                                                     # 24 tar-extractall-without-filter
        "tarfile.open(p).extractall(dest, filter='data')\n"                                      # 25 safe
    )
    got = _run(src, "app.py", tmp_path)
    ids = {i for i, _ in got}
    assert {"yaml-load-without-safe-loader", "object-deserialisers-other-than-pickle", "tls-verification-disabled", "django-csrf-exempt", "marked-safe-non-literal",
            "model-form-exposes-every-field", "tar-extractall-without-filter"} <= ids
    flagged = {(i, n) for i, n in got}
    assert ("yaml-load-without-safe-loader", 2) in flagged and not any(n in (3, 4) for _, n in got)
    assert ("tls-verification-disabled", 7) in flagged and not any(n == 8 for _, n in got)
    assert ("marked-safe-non-literal", 15) in flagged and not any(n == 16 for _, n in got)
    assert ("tar-extractall-without-filter", 24) in flagged and not any(n == 25 for _, n in got)
    assert not any(i == "model-form-exposes-every-field" and n >= 21 for i, n in got)


@needs_semgrep
def test_javascript_rules(tmp_path):
    src = (
        "const https = require('https');\n"                                                      # 1
        "const a = new https.Agent({ rejectUnauthorized: false });\n"                            # 2  js-tls-verification-disabled
        "const b = new https.Agent({ rejectUnauthorized: true });\n"                             # 3  safe
        "jwt.verify(t, key, { algorithms: ['none'] });\n"                                        # 4  js-jwt-none-algorithm
        "jwt.verify(t, key, { algorithms: ['HS256'] });\n"                                       # 5  safe
        "app.post('/u', (req, res) => { User.create(req.body); });\n"                            # 6  js-request-body-into-model
        "app.post('/v', (req, res) => { User.create({ name: req.body.name }); });\n"             # 7  safe
        "_.merge(config, req.body);\n"                                                           # 8  js-merge-request-data-into-object
        "_.merge(config, defaults);\n"                                                           # 9  safe
        "el.innerHTML = userInput;\n"                                                            # 10 js-dom-html-sink-non-literal
        "el.innerHTML = '<b>fixed</b>';\n"                                                       # 11 safe
        "el.innerHTML = DOMPurify.sanitize(userInput);\n"                                        # 12 safe
        "app.use(cors({ origin: true, credentials: true }));\n"                                  # 13 js-cors-any-origin-with-credentials
        "app.use(cors({ origin: 'https://a.example', credentials: true }));\n"                   # 14 safe
    )
    got = _run(src, "app.js", tmp_path)
    assert got == [("js-tls-verification-disabled", 2), ("js-jwt-none-algorithm", 4), ("js-request-body-into-model", 6), ("js-merge-request-data-into-object", 8),
                   ("js-dom-html-sink-non-literal", 10), ("js-cors-any-origin-with-credentials", 13)] or sorted(got) == sorted([
                   ("js-tls-verification-disabled", 2), ("js-jwt-none-algorithm", 4), ("js-request-body-into-model", 6), ("js-merge-request-data-into-object", 8),
                   ("js-dom-html-sink-non-literal", 10), ("js-cors-any-origin-with-credentials", 13)])


@needs_semgrep
def test_java_rules(tmp_path):
    src = (
        "class App {\n"                                                                          # 1
        "  void a(java.io.InputStream in, HttpSecurity http) throws Exception {\n"              # 2
        "    Object o = new ObjectInputStream(in).readObject();\n"                              # 3  java-object-deserialisation
        "    http.csrf().disable();\n"                                                          # 4  java-csrf-protection-disabled
        "    http.csrf(AbstractHttpConfigurer::disable);\n"                                     # 5  java-csrf-protection-disabled
        "    http.headers();\n"                                                                 # 6  safe
        "    registry.addMapping(\"/**\").allowedOrigins(\"*\");\n"                             # 7  java-cors-any-origin
        "    registry.addMapping(\"/**\").allowedOrigins(\"https://a.example\");\n"             # 8  safe
        "  }\n"                                                                                 # 9
        "  public void checkServerTrusted(java.security.cert.X509Certificate[] c, String a) {\n"# 10 java-tls-validation-off
        "  }\n"                                                                                 # 11
        "  public void checkClientTrusted(java.security.cert.X509Certificate[] c, String a) {\n"# 12 safe (different method)
        "  }\n"                                                                                 # 13
        "}\n")
    got = {(i, n) for i, n in _run(src, "App.java", tmp_path)}
    assert ("java-object-deserialisation", 3) in got and ("java-csrf-protection-disabled", 4) in got and ("java-csrf-protection-disabled", 5) in got
    assert ("java-cors-any-origin", 7) in got and ("java-tls-validation-off", 10) in got
    assert not any(n in (6, 8, 12) for _, n in got)


@needs_semgrep


def _own(tmp_path, n):
    """A fresh directory per fixture, so one fixture's file is not scanned with the next."""
    d = tmp_path / f"case{n}"
    d.mkdir()
    return d


@needs_semgrep
def test_exec_is_command_injection_only_when_it_is_the_one_from_child_process(tmp_path):
    """Found on a bundled editor library: every `.exec(x)` it reported was RegExp.prototype.exec. The call counts only if the file imports child_process, and only on what was imported."""
    cp = ("const cp = require('child_process');\n"                                                  # 1
          "function a(cmd) { cp.exec(cmd); }\n"                                                      # 2  flagged
          "function b(re, text) { return re.exec(text); }\n"                                         # 3  a regex: not flagged
          "function c(text) { return /a(b)/.exec(text); }\n"                                         # 4  a regex literal: not flagged
          "function d() { cp.exec('ls -l'); }\n")                                                    # 5  constant: not flagged
    assert [(i, n) for i, n in _run(cp, "a.js", _own(tmp_path, 1)) if i == "js-command-injection"] == [("js-command-injection", 2)]
    destructured = ("const { exec } = require('child_process');\n"                                   # 1
                    "function a(cmd) { exec(cmd); }\n"                                               # 2  flagged
                    "function b(re, text) { return re.exec(text); }\n")                              # 3  not flagged
    assert [n for i, n in _run(destructured, "b.js", _own(tmp_path, 2)) if i == "js-command-injection"] == [2]
    es = ("import { exec } from 'child_process';\nexec(userCommand);\n")
    assert [n for i, n in _run(es, "c.mjs", _own(tmp_path, 3)) if i == "js-command-injection"] == [2]
    prop = "const exec = require('child_process').exec;\nfunction a(addr) { exec('ping -c 2 ' + addr, cb); }\nfunction b(re, t) { return re.exec(t); }\n"      # the form DVNA uses
    assert [n for i, n in _run(prop, "e.js", _own(tmp_path, 5)) if i == "js-command-injection"] == [2]
    browser = ("var m = re.exec(text);\nwhile (m = re.exec(text)) { f(m); }\nvar u = /Trident\\/(\\d+)/.exec(userAgent);\n")      # no child_process in the file
    assert [i for i, _ in _run(browser, "d.js", _own(tmp_path, 4)) if i == "js-command-injection"] == []
