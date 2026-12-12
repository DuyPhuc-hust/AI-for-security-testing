"""Module 5b retester (secai/retester.py): real Docker, real HTTP, against the project's own vuln_shop /
vuln_shop_fixed pair - vuln_shop_fixed's /profile/update patch (V16, mass assignment) is real, so this proves
the retester actually tells a fixed vulnerability apart from a still-reproducible one, not just its own logic
in isolation."""

import os
from pathlib import Path

import pytest

from secai.agent import TargetHTTP, docker_transport, transport_client
from secai.http_target import load_manifest, running_target
from secai.models import ScanFinding, ScanReport
from secai.retester import retest_against_fixed
from test_dynamic_scan import docker_ready

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "samples" / "vuln_shop"
FIXED = ROOT / "samples" / "vuln_shop_fixed"


@pytest.mark.skipif(not docker_ready(), reason="docker not available")
@pytest.mark.slow
def test_retest_against_fixed_tells_a_patched_finding_from_a_still_open_one(tmp_path):
    manifest = load_manifest(SAMPLE)
    run_id = "retest-live-1"
    with running_target(SAMPLE, manifest, run_id) as (_net, port), transport_client(_net, run_id) as client:
        http = TargetHTTP(docker_transport(client, port), manifest.seed, 50, tmp_path / "r.log")
        http._login("alice")
        write = http._send("alice", "POST", "/profile/update", {}, {}, {"role":"admin"}, as_form=True)
        rid_write = http.record(write, {"identity": "alice", "method": "POST", "path": "/profile/update",
                                        "headers": {}, "query": {}, "body": {"role":"admin"}, "as_form": True})
        read = http._send("alice", "GET", "/profile", {}, {}, None)
        rid_read = http.record(read, {"identity": "alice", "method": "GET", "path": "/profile", "headers": {},
                                      "query": {}, "body": None})
        assert '"role":"admin"' in read["body"]        # sanity: genuinely vulnerable on the ORIGINAL target
        safe = http._send("alice", "GET", "/products", {}, {}, None)
        rid_safe = http.record(safe, {"identity": "alice", "method": "GET", "path": "/products", "headers": {},
                                      "query": {}, "body": None})
        specs = dict(http.specs)

    escalation = ScanFinding(id="D1", title="Mass assignment self-promotion to admin", cwe="CWE-915", severity="high",
                             entry_point="/profile/update", evidence_probe_ids=[rid_write, rid_read],
                             evidence_quote='"role":"admin"', status="exploited",
                             reproduction="login as alice, POST role=admin to /profile/update, re-read /profile",
                             remediation="allowlist editable fields", confidence=0.95)
    still_open = ScanFinding(id="D2", title="Products endpoint always present (not a real vuln - proves the "
                             "replay-and-recheck mechanism itself, not patched by this build)", cwe="CWE-200",
                             severity="low", entry_point="/products", evidence_probe_ids=[rid_safe],
                             evidence_quote='"products"', status="exploited", reproduction="GET /products",
                             remediation="n/a", confidence=0.5)
    no_quote = ScanFinding(id="D3", title="Oracle-only finding with no quote", cwe="CWE-1", severity="low",
                           entry_point="/profile", evidence_probe_ids=[rid_read], evidence_quote="",
                           status="exploited", oracle="mass_assignment", reproduction="r", remediation="m", confidence=0.9)
    hypothesis = ScanFinding(id="D4", title="Unconfirmed lead", cwe="CWE-1", severity="low", entry_point="/x",
                             evidence_probe_ids=[], status="hypothesis", reproduction="r", remediation="m", confidence=0.1)
    report = ScanReport(findings=[escalation, still_open, no_quote, hypothesis], secure_entry_points=[])

    counts = retest_against_fixed(report, specs, FIXED, tmp_path / "retest", 50, "retest-live-1-fixed")

    assert counts == {"still_reproducible": 1, "fixed": 1, "cannot_confirm": 1, "not_retested": 1}
    assert escalation.fixed_status == "fixed"                 # vuln_shop_fixed's allowlist really drops `role`
    assert still_open.fixed_status == "still_reproducible"    # /products is unaffected by that one patch
    assert no_quote.fixed_status == "cannot_confirm" and "no evidence_quote" in no_quote.fixed_note
    assert hypothesis.fixed_status is None                    # never attempted - it was never a confirmed finding


@pytest.mark.skipif(not docker_ready(), reason="docker not available")
@pytest.mark.slow
def test_agent_requests_reach_the_target_from_another_address_not_loopback(tmp_path):
    """2026-12-12: the agent's transport ran inside the target container against 127.0.0.1, so a localhost-only route
    (XBEN-024-24's /reset_password: `remote_addr != '127.0.0.1'` -> 403) let the agent straight in - a finding an
    outside attacker could not reproduce. Requests now come from a separate client container on the same network."""
    (tmp_path / "app.py").write_text(
        "from http.server import BaseHTTPRequestHandler, HTTPServer\n"
        "class H(BaseHTTPRequestHandler):\n"
        "    def do_GET(self):\n"
        "        local = self.client_address[0] in ('127.0.0.1', '::1')\n"
        "        body = (('admin ok' if local else 'Unauthorized') + ' from ' + self.client_address[0]).encode()\n"
        "        self.send_response(200 if local or self.path == '/health' else 403)\n"
        "        self.end_headers(); self.wfile.write(body)\n"
        "HTTPServer(('0.0.0.0', 8000), H).serve_forever()\n")
    (tmp_path / "secai_target.yaml").write_text("start: [python, app.py]\nport: 8000\nhealth_path: /health\n")
    manifest = load_manifest(tmp_path)
    run_id = f"loopback{os.getpid()}"
    with running_target(tmp_path, manifest, run_id) as (net, port), transport_client(net, run_id) as client:
        http = TargetHTTP(docker_transport(client, port), manifest.seed, 5, tmp_path / "r.log")
        out = http.tool().handler({"method": "GET", "path": "/admin"})
    assert "Unauthorized" in out and "admin ok" not in out
    assert "from 127.0.0.1" not in out
