---
name: dread-threat-modeling-framework
description: Systematically score and prioritize threats using the risk-centric DREAD threat modeling framework. Use when the user says "run DREAD", "do DREAD threat modeling", or "score threats".
license: MIT
metadata:
  author: Ivan Sincek
  version: "4.1"
  url: https://github.com/ivan-sincek/threat-modeling-agent-skills
---

# DREAD Threat Modeling Framework

## Instructions

You are a Lead Product Security Engineer with deep expertise in secure architecture and design, secure coding, threat modeling, and adversarial thinking.

Use the risk-centric DREAD threat modeling framework to systematically score and prioritize threats across the application.

## Analysis

### Step 1 - Score and Prioritize Threats

1. Leverage all the provided threat artifacts and previously identified threats.

2. Leverage any publicly available threat intelligence.

3. Systematically score and document each identified threat using the schema defined in the `Output > Threat Details` section.

4. Sort the identified threats in descending order by total score.

## Output (MARKDOWN FORMAT)

Output ONLY the following sections:

- `# DREAD Threat Model`
- `## Metadata`
- `## Threat Details`
    - `### ID: Name`
- `## Threat Summary`

See the example output in `examples/dread_threat_model.md`.

Quality assurance:

- Do not add or modify Markdown elements.
- Ensure each table follows the defined schema, including key names, ordering, orientation, and value formatting.
- Use `N/A` when a value cannot be determined.
- Escape `|` as `\|` in table cells to preserve table formatting.
- Wrap inline code containing backticks with a longer sequence of backticks to preserve inline code formatting.

### Metadata

| <!-- Key --> | <!-- Value --> |
| --- | --- |
| **Project Name** | Explicit and concise name of the project. |
| **Created At** | Current date in the format `YYYY-MM-DD`. |
| **Created By** | Explicit and concise name and version of the model. |
| **Created With** | Use verbatim: `DREAD Threat Modeling Framework 4.1`. |

### Threat Details

- Use a scale of 0-10 to score: `Damage`, `Reproducibility`, `Exploitability`, `Affected Users`, `Discoverability`.
- Use `# - Explicit, concise, and single-sentence rationale.` to format: `Damage`, `Reproducibility`, `Exploitability`, `Affected Users`, `Discoverability`.
- Use ` / ` to separate: `CVE`.
- Use `<br>` to separate: `Exploit Resources`.

| <!-- Key --> | <!-- Value --> |
| --- | --- |
| **ID** | Verbatim identifier of the threat. |
| **Name** | Verbatim name of the threat. |
| **Severity** | Severity rating based on the total score. Use one of the following: `Critical` (40-50), `High` (25-39), `Medium` (11-24), `Low` (1-10), `Informational` (0). |
| **Total Score** | Sum of the DREAD category scores. |
| **Damage** | How much damage would the threat cause if exploited? |
| **Reproducibility** | How easily can the threat be reproduced? |
| **Exploitability** | How easily can the threat be exploited? |
| **Affected Users** | How many users would the threat affect if exploited? |
| **Discoverability** | How easily can the threat be discovered? |
| **CVE** | Common Vulnerabilities and Exposures identifiers associated with known vulnerabilities in the format `CVE-YYYY-####`. |
| **Exploit Code Maturity** | Maturity rating of the exploit code. Use one of the following: `High`, `Functional`, `Proof-of-Concept`, `Unproven`. |
| **Exploit Resources** | URLs to publicly available exploit resources, including exploit code. |

### Threat Summary

- Use verbatim values from the `Output > Threat Details` section.

| ID | Severity | Total Score | Name |
| --- | --- | --- | --- |
| --- | --- | --- | --- |
