# Chapter 3 figures (architecture & pipeline)

Mermaid sources for the design chapter. Render to PNG/SVG with any Mermaid tool
(mermaid.live, `mmdc`, VS Code Mermaid preview) and drop into the report, or keep
the Mermaid blocks if the template supports them.

---

## Figure 3.1 — System architecture

secai exposes one engine through two front-ends (CLI and a FastAPI web app). All
five modules share one provider-agnostic LLM layer, a deterministic analysis
layer (SAST tools, oracles, static smells), and a persistence/reporting layer.

```mermaid
flowchart TB
  subgraph FE["Front-ends"]
    CLI["CLI (secai ...)"]
    WEB["Web app (secai serve)<br/>FastAPI SPA + SQLite"]
  end

  subgraph CORE["Analysis engine — 5 modules"]
    M1["M1 requirements<br/>policy selection"]
    M2["M2 design review"]
    M3["M3 threats (STRIDE)"]
    M4["M4 review (code / PR)"]
    M5["M5 scan / test (pentest)"]
  end

  subgraph DET["Deterministic layer (no LLM)"]
    SAST["SAST: semgrep · bandit · secrets · polyglot · IaC"]
    ORA["HTTP oracles (0 false positive)"]
    SMELL["static_smells (CWE-798/327/489/307)"]
    EXT["external DAST: nuclei · nikto · sqlmap · wapiti"]
  end

  subgraph LLM["Provider-agnostic LLM layer"]
    POOL["StructuredLLM / llm_pool<br/>Anthropic-protocol &amp; OpenAI-compatible"]
    PROV["providers: Claude · DeepSeek(AgentRouter) · Gemini · Groq ..."]
  end

  subgraph OUT["Persistence &amp; reporting"]
    STORE["store (SQLite runs)"]
    REP["report: Markdown · SARIF · Threat Dragon"]
  end

  CLI --> CORE
  WEB --> CORE
  CORE --> LLM
  M4 --> SAST
  M5 --> ORA
  M5 --> EXT
  M5 --> SMELL
  POOL --> PROV
  CORE --> STORE
  CORE --> REP
```

---

## Figure 3.2 — Module pipeline (artifacts passed between modules)

The modules chain: each one's output is the next one's input. Every module also
runs stand-alone, and M5 can run agent-mode directly on a live target without M4.
Two design principles are annotated: **deterministic-before-LLM** (code disproves
what it can before a model reads it) and **honest-by-construction** (a finding
survives only if it stays cited to evidence → 0 false positive at M5).

```mermaid
flowchart LR
  IN["System description /<br/>design docs / source / target URL"]

  M1["M1 requirements<br/>recommend_policies"]
  M2["M2 design review<br/>review_design"]
  M3["M3 threats<br/>threat_model (+complete)"]
  M4["M4 review<br/>scan_code: SAST∪LLM<br/>→ verify → variants"]
  M5["M5 scan<br/>probes → oracles<br/>→ external DAST → static"]

  IN --> M1
  M1 -- "policies / checklist" --> M2
  M2 -- "design flaws" --> M3
  M3 -- "STRIDE threats" --> M4
  M4 -- "entry_points<br/>(code_review.json)" --> M5
  M5 --> OUT["Findings + coverage ledger<br/>Markdown · SARIF · Threat Dragon"]

  M5 -. "agent-mode: discovers<br/>attack surface itself" .-> IN

  P1["principle: deterministic before LLM<br/>(refute_constant_sinks, oracles)"]:::note
  P2["principle: honest-by-construction<br/>(keep_cited / verify_* → drop if unanchored)"]:::note
  P1 -.-> M4
  P2 -.-> M5

  classDef note fill:#f6f6f6,stroke:#bbb,color:#333,font-size:11px;
```

---

### Caption text (ready for the report)

> **Figure 3.1.** secai's architecture. A single engine of five modules is driven
> from either the CLI or the web app. The modules call a provider-agnostic LLM
> layer (Anthropic-protocol or OpenAI-compatible back-ends), while Modules 4 and 5
> also drive a deterministic layer — SAST tools, HTTP oracles, static-smell checks
> and external DAST scanners — whose results need no model. All runs are persisted
> and rendered to Markdown, SARIF and Threat Dragon.

> **Figure 3.2.** The module pipeline. Each module's artifact feeds the next:
> policies → design flaws → STRIDE threats → code entry points → dynamic findings.
> Modules run independently too, and Module 5 in agent mode discovers the attack
> surface itself. Two principles govern every stage: deterministic analysis runs
> before the LLM, and a finding is kept only while it stays cited to evidence.
