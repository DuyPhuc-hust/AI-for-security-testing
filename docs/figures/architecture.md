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
    ORA["HTTP oracles"]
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

## Figure 3.2 — Data flow between modules

The modules share artifacts but do not form a strict chain. M2 and M3 both read the
design document. M4 optionally takes M3's threats. M4's entry points drive the M5
pipeline; M5 agent mode can run on a live target without M4. Dashed = optional.
Two design principles are annotated: **deterministic-before-LLM** (code disproves
what it can before a model reads it) and **honest-by-construction** (a finding
survives only if it stays cited to evidence).

```mermaid
flowchart LR
  DOC["Design document"]
  SRC["Source code / PR diff"]
  TGT["Running target<br/>(Docker sandbox)"]

  M1["M1 requirements<br/>recommend_policies"]
  M2["M2 design review<br/>review_design"]
  M3["M3 threats<br/>threat_model (+complete)"]
  M4["M4 review<br/>scan_code: SAST∪LLM<br/>→ verify → variants"]
  M5["M5 scan<br/>probes → oracles<br/>→ external DAST → static"]

  DOC --> M1
  DOC --> M2
  DOC --> M3
  SRC --> M4
  TGT --> M5
  M1 -- "requirements" --> M2
  M1 -- "requirements" --> M4
  M3 -. "threats (optional)" .-> M4
  M4 -- "entry_points<br/>(code_review.json)" --> M5
  M2 --> OUT["Reports<br/>Markdown · SARIF · Threat Dragon"]
  M3 --> OUT
  M4 --> OUT
  M5 --> OUT
  M5 -. "agent mode: discovers<br/>the surface itself" .-> TGT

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

> **Figure 3.2.** Data flow between modules. Module 1 supplies the requirements that
> Modules 2 and 4 check; Modules 2 and 3 read the design document independently;
> Module 4 can take Module 3's threats and passes its entry points to Module 5, which
> in agent mode can also discover the attack surface itself. Modules can run alone. Two principles govern every stage: deterministic analysis runs
> before the LLM, and a finding is kept only while it stays cited to evidence.
