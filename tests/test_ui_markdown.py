"""The report renderer in the web UI escapes untrusted HTML (reports quote attacker-controlled code) and wraps
tables. Runs the real function from app.js in Node; skipped when Node is not installed."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

APP_JS = Path(__file__).resolve().parent.parent / "secai" / "static" / "app.js"

SCRIPT = r"""
const fs = require("fs");
const src = fs.readFileSync(process.argv[1], "utf8");
const mod = new Function(src.slice(src.indexOf("const esc ="), src.indexOf("// ---------------- load / project")) + "; return {renderMarkdown};")();
let input = ""; process.stdin.on("data", (c) => (input += c)).on("end", () => console.log(JSON.stringify(mod.renderMarkdown(JSON.parse(input)))));
"""


def render(md: str) -> str:
    out = subprocess.run(["node", "-e", SCRIPT, str(APP_JS)], input=json.dumps(md), capture_output=True, text=True, timeout=20)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")


def test_untrusted_html_is_escaped_everywhere():
    evil = "\n".join(["# <img src=x onerror=alert(1)>", "| a |", "|---|", "| `<script>alert(2)</script>` |",
                      "```", "</code></pre><script>alert(3)</script>", "```", "- <svg onload=alert(4)>",
                      "> <iframe src=javascript:alert(5)>", "text <b onclick=x>"])
    html = render(evil)
    assert "<script" not in html and "<img" not in html and "<svg" not in html and "<iframe" not in html
    assert "&lt;script&gt;" in html and "&lt;img" in html


def test_tables_are_wrapped_for_scrolling_and_cells_keep_code_and_pipes():
    html = render("| ID | Location |\n|---|---|\n| F001 | `app.py:33` |\n| F002 | a \\| b |\n")
    assert html.startswith('<div class="table-wrap"><table>') and html.endswith("</table></div>")
    assert "<code>app.py:33</code>" in html and "a | b" in html


MOUNT_SCRIPT = r"""
const fs = require("fs");
const src = fs.readFileSync(process.argv[1], "utf8");
const start = src.indexOf("function mount(");
const mod = new Function(src.slice(start, src.indexOf("\n", start)) + "; return {mount};")();
const calls = [];
const root = { replaceChildren: (...a) => calls.push(a) };
mod.mount(root, null, "a", [ "b", null, false ], false, undefined, "c");
console.log(JSON.stringify(calls));
"""


def test_mount_drops_null_children_and_does_not_recurse():
    """Regression: replaceChildren() renders null as the text "null", and a bad refactor once made mount() call itself."""
    out = subprocess.run(["node", "-e", MOUNT_SCRIPT, str(APP_JS)], capture_output=True, text=True, timeout=20)
    assert out.returncode == 0, out.stderr[-300:]
    assert json.loads(out.stdout) == [["a", "b", "c"]]
