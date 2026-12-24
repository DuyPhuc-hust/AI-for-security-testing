# secai — AI Security Agent

An AI agent that assists security across the whole software lifecycle — requirements, design
review, threat modeling, code/PR review, and dynamic security testing — with a **deterministic
verification layer** so the model's findings are confirmed by code, not taken on trust
(*"the model proposes, code disposes"*). Works with Claude and any OpenAI-compatible provider.

> Defensive-security course/thesis project (HUST SoICT). Module 5 only tests applications you
> own or are authorised to test — see **[Safety](#safety)**.

## Modules

| # | Module | Command | What it does |
|---|---|---|---|
| 1 | Requirements | `secai requirements [--preset …]` | Selects the applicable security requirements (catalog / presets / OWASP ASVS); can draft new ones from a standard |
| 2 | Design review | `secai design design.md` | Finds design flaws before code, each checked against a requirement, with verbatim evidence |
| 3 | Threat model | `secai threats design.md [--complete]` | STRIDE threat model + deterministic completeness/validity checks; exports Threat Dragon |
| 4 | Code / PR review | `secai review src/` · `secai pr repo --base main --head fix` | SAST (Semgrep/Bandit) + LLM triage, line-by-line, evidence-checked; also a PR/diff mode |
| 5 | Security testing | `secai scan src/ --agent` · `secai scan --url … --agent --authorize` | Probes the attack surface and confirms findings with deterministic **oracles** |

Module 5 has two scan modes sharing the same oracle layer: **grey-box** (secai builds the app
from source in an isolated Docker sandbox) and **black-box** (scan a live URL, no source).

## Installation

Requires **Python 3.11+**.

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
export ANTHROPIC_API_KEY=sk-ant-...        # or configure another provider (see Configuration)
```

The Docker image for module 5 is built automatically on the first `scan`/`test` run.

## Usage

### Web app

```bash
.venv/bin/python -m secai serve            # http://127.0.0.1:8000  (data in ./data)
```

Flow: **1 Policies → 2 Inputs → 3 Run modules → 4 Results**. Each module card has an
*Agent mode* checkbox; reports download as **MD / JSON / SARIF**. The **Settings** tab
configures the LLM. The server binds to `127.0.0.1` and has **no login** — don't expose it.

### CLI

```bash
S=".venv/bin/python -m secai"
$S requirements --preset design-review        # 1: select requirements
$S design  samples/design/shop_design.md      # 2: design review
$S threats samples/design/shop_design.md --complete   # 3: threat model
$S review  samples/vuln_shop                   # 4a: code review (SAST + LLM)
$S pr /path/to/repo --base main --head fix     # 4b: PR review
$S scan    samples/vuln_shop --agent           # 5: dynamic scan (grey-box)
$S all     samples/vuln_shop --design samples/design/shop_design.md
```

> `--agent` is a **global** flag — put it *before* the subcommand: `secai --agent scan …`.

### Black-box URL scan (live target, no source)

```bash
secai --agent scan --url https://staging.example.com --authorize \
      --seed seed.yaml --max-requests 150 --timeout 15
```

- `--authorize` is **required** — the scan refuses to send a single request without it.
- Requests are **host-pinned**: only the authorised host is contacted and off-host redirects are
  never followed. `--seed` supplies a login spec (same shape as a manifest's `seed` block) so the
  agent can authenticate. `--insecure` skips TLS verification for a staging/self-signed host.
- Only scan a target you own or are explicitly authorised to test.

## Agent mode (`--agent`)

Every module has an agent mode: instead of a single call, the model drives a bounded tool loop
([secai/agent.py](secai/agent.py)) and finishes with `submit_result` (report, SARIF and web UI
stay identical, plus a `*_agent_trace` of each step). For `scan` it is the recommended path — the
agent probes the surface itself, digs into suspicious endpoints, and confirms with real requests.

Hard limits always apply: whitelisted tools, project-dir-only file access, host/path-pinned HTTP,
a request budget (`--max-requests`), and loop ceilings `--max-steps` **80**, `--max-agent-tokens`
**600k**, `--agent-timeout` **1800s**. Tool output is wrapped in `<artifact>` (prompt-injection
defense). `--planner` adds a planner/worker split for many-route targets.

## Configuration

### LLM provider & keys

Supports **Anthropic (Claude)** and **OpenAI-compatible** providers (OpenAI, Gemini via its
OpenAI endpoint, Ollama, vLLM…), each through its official SDK.

- **Web:** the **Settings** tab (provider, model, base URL, effort, key, *Test connection*). A key
  entered there lives only in server memory — never written to disk, never returned to the browser.
- **CLI:** `--provider`, `--model`, `--base-url`, `--effort`. Example (Ollama):
  `--provider openai --model llama3.1 --base-url http://localhost:11434/v1`.
- Keys come from `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` or Settings. Env keys are **never** sent to
  a custom endpoint; `http` base URLs are allowed only for localhost/private ranges.

### Environment variables

| Variable | Default | Purpose |
|---|---|---|
| `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` | — | Provider API key |
| `SECAI_PROVIDER` / `SECAI_MODEL` / `SECAI_EFFORT` | `anthropic` / `claude-opus-5-5` / `high` | Default provider, model, reasoning effort |
| `SECAI_BASE_URL` | — | Custom OpenAI-compatible base URL |
| `SECAI_OUT_DIR` | `reports` | Output directory |
| `SECAI_MAX_DESIGN_MB` | `10` | Design-document upload cap (web) |
| `SECAI_MAX_ZIP_MB` / `SECAI_MAX_UNPACKED_MB` / `SECAI_MAX_FILES` | `300` / `1000` / `30000` | Source-zip upload limits |
| `SECAI_MAX_REQUESTS` | — | Default scan request budget |
| `SECAI_MCP_SERVERS` | — | MCP servers the agent may call |
| `SECAI_LLM_FALLBACK` | — | Failover across multiple LLM profiles/keys |

Global CLI options: `--model` (default `claude-opus-5-5`), `--effort low|medium|high|xhigh|max`,
`--preset <id>`, `--requirements <file.yaml>`, `--out <dir>`.

## Architecture

Five modules over a shared requirements catalog and a deterministic verification layer; the CLI and
the FastAPI web app are two front-ends over the same code.

```
├── secai/                            # Python package: all modules + the CLI/web front-ends
│   ├── cli.py, web.py                # CLI + FastAPI web app (SQLite store, background runs)
│   ├── static/                       # plain-HTML / JS web UI
│   ├── requirements.py, library.py   # module 1 — requirements catalog, presets, selection
│   ├── design_review.py              # modules 2 + 3 — design review + STRIDE threat model
│   ├── code_scan.py, pr_review.py    # module 4 — code review (4a) + PR review (4b)
│   ├── security_test.py              # module 5a — confirmation tests: generate → AST → sandbox
│   ├── dynamic_scan.py, oracles.py   # module 5b — dynamic scan + deterministic oracles
│   ├── agent.py, agents.py           # agent-mode tool loop (grey-box + black-box)
│   └── llm.py, report.py, models.py  # LLM clients, reporting, Pydantic schemas
├── policies/                         # requirement catalog + presets (ASVS / Top-10 / design-review)
├── samples/                          # vuln_shop (planted bugs, test only) + sample design docs
├── eval/                             # ground-truth data + deterministic scorers
├── tests/                            # ~1600 tests (simulated LLM, no API cost)
└── docs/                             # design, results, related work, changelog
```

Pipeline: the module LLM *proposes* a finding; deterministic code then *disposes* — evidence must
quote the real file verbatim, oracles re-send payloads and compare the responses themselves, and a
finding that can't be confirmed is downgraded, never reported as proven.

## Safety

- **Module 5 only targets your own / authorised applications.** Grey-box builds and runs the target
  in a Docker `--internal` network (no internet, no host port, `--cap-drop ALL`, read-only root);
  black-box is host-pinned to the authorised URL and gated behind `--authorize`.
- AI-generated tests are AST-checked (import allow-list, no file-delete/exec) **and** run only in
  the container — the AST is a screen, the container is the real boundary. `--sandbox none` (host
  execution) additionally requires `--allow-host-exec`.
- Code, documents and PRs are untrusted input: wrapped in `<artifact>`; the prompt forbids obeying
  instructions found inside them.
- The **web app** binds to `127.0.0.1`, has no login, rejects unknown `Host` headers and writes
  missing the `X-SecAI` header (DNS-rebinding / CSRF defense), and blocks zip traversal/symlinks/bombs.
- Source code is sent to the LLM API — only scan code you have the right to share.

## Documentation

This README covers usage and configuration; the full history and all measured numbers live in `docs/`:

- [docs/changelog.md](docs/changelog.md) — day-by-day development log
- [docs/tong_ket_ket_qua.md](docs/tong_ket_ket_qua.md) — results summarised by module
- [docs/chuong4_ket_qua_thuc_nghiem.md](docs/chuong4_ket_qua_thuc_nghiem.md) — experiments chapter (methodology + limitations)
- [docs/related_work.md](docs/related_work.md) — related work and the source of each design decision
- [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) — vendored components and their licenses

## License

Copyright (C) 2026 DuyPhuc-hust. The secai source (`secai/`, `eval/`, and other self-written parts)
is released under the **GNU AGPL-3.0-or-later** — see [LICENSE](LICENSE). Vendored components in
`third_party/` keep their original licenses (MIT, Apache-2.0, BSD…); see
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
