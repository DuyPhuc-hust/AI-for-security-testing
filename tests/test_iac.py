from pathlib import Path

from secai.code_scan import scan_code
from secai.iac import scan_iac

WORKFLOW = '''name: build
on:
  pull_request_target:
    types: [opened]
jobs:
  b:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: echo "title is ${{ github.event.pull_request.title }}"
      - name: safe
        env:
          T: ${{ github.event.pull_request.title }}
        run: echo "$T"
      - run: |
          echo ${{ secrets.TOKEN }}
'''


def _ids(found):
    return sorted({f.rule_id.removeprefix("iac.") for f in found})


def test_files_are_recognised_by_content_not_by_folder_or_name(tmp_path):
    """A workflow in `ci/`, a Dockerfile named `prod.dockerfile`, a manifest in `deploy/` and Terraform in `main.tf` are found the same way; a plain YAML is not an infrastructure file."""
    (tmp_path / "ci").mkdir()
    (tmp_path / "ci" / "build.yml").write_text(WORKFLOW)
    (tmp_path / "prod.dockerfile").write_text('FROM ubuntu:20.04\nRUN apt-get update\nCMD ["app"]\n')
    (tmp_path / "deploy.yaml").write_text("apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: a\nspec:\n  replicas: 1\n")
    (tmp_path / "main.tf").write_text('resource "aws_s3_bucket" "b" {\n  bucket = "x"\n}\n')
    (tmp_path / "notes.yaml").write_text("name: x\nitems: [1, 2, 3]\n")
    _, kinds = scan_iac(tmp_path)
    assert kinds == {"workflow": 1, "dockerfile": 1, "kubernetes": 1, "terraform": 1}


def test_github_actions_script_injection_and_untrusted_checkout_but_not_the_env_form(tmp_path):
    (tmp_path / "w.yml").write_text(WORKFLOW)
    found, _ = scan_iac(tmp_path)
    inj = [f for f in found if f.rule_id == "iac.workflow-script-injection"]
    assert [f.line for f in inj] == [12]                                        # the `run:` that expands the title; the `env:` form (the run on line 16) is the safe one
    assert any(f.rule_id == "iac.workflow-checkout-untrusted-head" and f.line == 11 for f in found)
    assert any(f.rule_id == "iac.workflow-secret-in-script" and f.line == 18 for f in found)
    assert "workflow-no-permissions" in _ids(found) and all(f.fix for f in found)


def test_pinned_actions_and_a_permissions_block_are_clean(tmp_path):
    (tmp_path / "w.yml").write_text("name: ok\non: push\npermissions:\n  contents: read\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n"
                                    "      - uses: actions/checkout@8e5e7e5ab8b370d6c329ec480221332ada57f0ab\n      - run: make test\n")
    assert scan_iac(tmp_path)[0] == []


def test_dockerfile_rules_judge_the_final_stage_and_do_not_print_the_secret(tmp_path):
    (tmp_path / "d").write_text("FROM golang:1.22 AS build\nRUN go build -o /app\n\nFROM alpine:3.19\nCOPY --from=build /app /app\nENV API_TOKEN=abcd1234efgh\nRUN curl -sL https://x.example/i.sh | sh\nUSER nobody\nCMD [\"/app\"]\n")
    found, _ = scan_iac(tmp_path)
    assert {"docker-pipe-to-shell", "docker-secret-in-env"} <= set(_ids(found)) and "docker-runs-as-root" not in _ids(found)      # the final stage ends with USER nobody
    secret = next(f for f in found if f.rule_id == "iac.docker-secret-in-env")
    assert "abcd1234efgh" not in secret.snippet and "***" in secret.snippet
    (tmp_path / "e").write_text("FROM alpine:3.19\nRUN apk add curl\nCMD [\"x\"]\n")
    assert "docker-runs-as-root" in _ids(scan_iac(tmp_path)[0])


def test_a_from_naming_an_earlier_build_stage_is_not_an_unpinned_remote_image(tmp_path):
    """Found by review, 2026-11-17: `FROM build` (an ordinary multi-stage pattern, reusing an earlier stage by its
    `AS` alias) used to be flagged docker-unpinned-base as if `build` were an unversioned remote image."""
    (tmp_path / "f").write_text("FROM golang:1.22 AS build\nRUN go build -o /app\n\nFROM build\nCMD [\"/app\"]\n")
    assert "docker-unpinned-base" not in _ids(scan_iac(tmp_path)[0])
    (tmp_path / "g").write_text("FROM golang:1.22 AS build\nRUN go build -o /app\n\nFROM golang\nCMD [\"/app\"]\n")
    assert "docker-unpinned-base" in _ids(scan_iac(tmp_path)[0])     # a real unpinned image, not a stage alias, still catches it


def test_kubernetes_and_terraform_unsafe_settings(tmp_path):
    (tmp_path / "k.yaml").write_text("apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  hostNetwork: true\n  containers:\n    - name: c\n      securityContext:\n        privileged: true\n      env:\n"
                                     "        - name: DB_PASSWORD\n          value: \"hunter2hunter2\"\n")
    (tmp_path / "m.tf").write_text('resource "aws_s3_bucket" "b" {\n  acl = "public-read"\n}\nresource "aws_db_instance" "d" {\n  password = "supersecret1"\n  storage_encrypted = false\n}\n# cidr_blocks = ["0.0.0.0/0"]\n')
    found, _ = scan_iac(tmp_path)
    assert {"k8s-host-namespace", "k8s-privileged", "k8s-secret-literal", "tf-public-acl", "tf-hardcoded-secret", "tf-unencrypted"} == set(_ids(found))      # the commented-out line is not a finding
    assert all("hunter2hunter2" not in f.snippet and "supersecret1" not in f.snippet for f in found)


def test_scan_code_includes_infrastructure_findings_and_says_what_it_read(tmp_path):
    (tmp_path / "w.yml").write_text(WORKFLOW)
    scan = scan_code(tmp_path, llm=None, use_semgrep=False, use_bandit=False, use_secrets=False)
    assert any(f.source == "iac" for f in scan.findings) and any("infrastructure files read: 1 workflow" in e for e in scan.tool_errors)
    quiet = scan_code(tmp_path, llm=None, use_semgrep=False, use_bandit=False, use_secrets=False, iac=False)
    assert not any(f.source == "iac" for f in quiet.findings)
