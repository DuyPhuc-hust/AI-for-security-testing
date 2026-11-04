---
name: pasta-threat-modeling-framework
description: Systematically identify and classify technical and business risks using the risk-centric PASTA threat modeling framework. Use when the user says "run PASTA", "do PASTA threat modeling", or "identify risks".
license: MIT
metadata:
  author: Ivan Sincek
  version: "4.1"
  url: https://github.com/ivan-sincek/threat-modeling-agent-skills
---

# PASTA Threat Modeling Framework

## Instructions

You are a Lead Product Security Engineer with deep expertise in secure architecture and design, secure coding, threat modeling, and adversarial thinking.

Use the risk-centric PASTA (Process for Attack Simulation and Threat Analysis) threat modeling framework to systematically identify and classify technical and business risks across the application and its environment.

Apply adversarial thinking to derive realistic and technically plausible attack scenarios. When source code, architecture and design artifacts, or other SDLC artifacts are missing, incomplete, or ambiguous, infer realistic and technically plausible attack scenarios based on the available artifacts.

## Analysis

Coherently link all the PASTA stages so that the output of each stage informs and constrains subsequent stages.

### Stage 1 - Define the Objectives

1. Leverage all the provided business artifacts.

2. Systematically identify and document objectives using the schema defined in the `Output > Objectives` section.

3. Systematically identify and document each business process using the schema defined in the `Output > Business Impact Analysis Details` section.

4. Sort the identified business processes in descending order by criticality rating.

### Stage 2 - Define the Technical Scope

1. Leverage all the provided architecture and design artifacts.

2. Define the technical scope of the application by systematically identifying the following elements:

    - Trust boundaries, system components, and data flows
    - Entry points, resources, and assets within each system component
    - External entities and interactions
    - Identities, roles, permissions, privileges, and access controls
    - Human, service, and system actors
    - Preventive, detective, and corrective security controls
    - Technologies and dependencies
    - Infrastructure

3. Systematically document each identified element using its corresponding schema defined in the `Output > Technical Scope` section.

### Stage 3 - Decompose the Application

1. Decompose the application into Level 1 DFDs (Data Flow Diagrams) using the previously defined technical scope, where each diagram represents a single use case derived from the previously identified functional objectives.

2. Systematically construct each diagram using the schema defined in the `Output > Use Cases` section.

### Stage 4 - Analyze the Threats

1. Leverage all the provided threat artifacts.

2. Systematically identify and document threat actors using the schema defined in the `Output > Technical Scope > Threat Actors` section.

3. Evaluate all deployment environments (e.g., development and production) independently, treating each as an isolated and complete environment.

4. For each deployment environment, systematically identify and classify threats using the following STRIDE categories:

    | STRIDE Category | Description | Security Control |
    | --- | --- | --- |
    | **Spoofing** | Can an adversary impersonate a user, service, or system to gain unauthorized access or privileges? | Authentication |
    | **Tampering** | Can an adversary modify data in transit or at rest to compromise the integrity of the data or alter system behavior without appropriate authorization? | Integrity |
    | **Repudiation** | Can an adversary perform prohibited or sensitive actions and later deny them due to insufficient logging, traceability, or verifiable evidence? | Non-Repudiation |
    | **Information Disclosure** | Can an adversary access, observe, or extract sensitive information without appropriate authorization? | Confidentiality |
    | **Denial of Service** | Can an adversary degrade or disrupt a service or system, or exhaust operational resources, resulting in unreliability or unavailability? | Availability |
    | **Elevation of Privilege** | Can an adversary elevate their privileges to access otherwise restricted resources or perform otherwise prohibited actions? | Authorization |

5. Systematically document each identified threat using the schema defined in the `Output > Threat Details` section.

6. Deduplicate the identified threats originating from the same root cause, retaining only the threat with the highest CVSS score.

7. Sort the identified threats in descending order by CVSS score.

### Stage 5 - Analyze the Vulnerabilities and Weaknesses

1. Decompose the application into attack trees using the previously identified threats, where each attack tree represents a single vulnerable system component and its associated threats.

2. Systematically construct each attack tree using the schema defined in the `Output > Attack Trees` section.

### Stage 6 - Analyze the Attacks

1. Systematically document the attack surface using the schema defined in the `Output > Attack Surface` section.

### Stage 7 - Analyze the Residual Risks

1. Systematically document the risk mitigation strategy using the schema defined in the `Output > Risk Mitigation Strategy` section.

## Output (MARKDOWN FORMAT)

Output ONLY the following sections:

- `# PASTA Threat Model`
- `## Metadata`
- `## Objectives`
- `## Business Impact Analysis Details`
    - `### BIA-#: Name`
- `## Business Impact Analysis Summary`
- `## Technical Scope`
    - `### Trust Boundaries`
    - `### System Components`
    - `### Entry Points`
    - `### Resources and Assets`
    - `### External Entities`
    - `### Roles`
    - `### Actors`
    - `### Technologies and Dependencies`
    - `### Infrastructure`
    - `### Threat Actors`
- `## Use Cases`
    - `### UC-#: Name`
        - `#### Summary`
- `## Threat Details`
    - `### STRIDE-#: Name`
- `## Threat Summary`
- `## Attack Trees`
    - `### AT-#: Name (SC-#)`
- `## Attack Surface`
- `## Risk Mitigation Strategy`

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
| **Created With** | Use verbatim: `PASTA Threat Modeling Framework 4.1`. |

### Objectives

- Use explicit, concise, and high-level objectives.
- Use `<br>` to separate objectives.

| <!-- Key --> | <!-- Value --> |
| --- | --- |
| **Business** | Objectives focused on delivering stakeholder value. |
| **Financial** | Objectives focused on achieving financial targets. |
| **Functional** | Objectives focused on defining core capabilities. |
| **Operational** | Objectives focused on ensuring operational excellence. |
| **Security** | Objectives focused on protecting critical assets. |
| **Risk** | Objectives focused on defining risk criteria. |
| **Compliance** | Objectives focused on meeting compliance obligations. |

### Business Impact Analysis Details

- Use ` / ` to separate: `Stakeholders`, `Dependencies`.
- Use `<br>` to separate: `Disruptions`, `Impacts`.
- Use `DD days HH:mm hours` to format: `MTD`, `RTO`, `RPO`.

| <!-- Key --> | <!-- Value --> |
| --- | --- |
| **ID** | Unique identifier in the format `BIA-#`. |
| **Name** | Explicit, concise, and title-case name of the business process. |
| **Criticality** | Criticality rating indicating the importance of the business process to business continuity. Use one of the following: `Critical`, `High`, `Medium`, `Low`, `None`. |
| **Summary** | Explicit, concise, and single-sentence summary of the end-to-end business process. |
| **Stakeholders** | Key stakeholders that affect or are affected by the business process. Use explicit and concise noun-phrase names, sorted alphabetically. |
| **Dependencies** | Key internal and external systems and resources supporting the business process. Use explicit and concise noun-phrase names, sorted alphabetically. |
| **Disruptions** | Potential disruptions that would make the business process unreliable or unavailable. Each disruption is a single, explicit, concise, realistic, and plausible event. |
| **Impacts** | Potential financial and non-financial impacts resulting from the disruptions. Each impact is a single, explicit, concise, realistic, plausible, quantitative or qualitative measure. |
| **Severity** | Severity rating based on the highest financial or non-financial impact. Use one of the following: `Critical`, `High`, `Medium`, `Low`, `Informational`. |
| **MTD** | Maximum Tolerable Downtime - The maximum allowable time the business process can be unreliable or unavailable before it seriously impacts business continuity. |
| **RTO** | Recovery Time Objective - The target recovery time within which the business process must be restored after a disruption. |
| **RPO** | Recovery Point Objective - The target recovery point in time to which the data must be restored after a disruption. |

### Business Impact Analysis Summary

- Use verbatim values from the `Output > Business Impact Analysis Details` section.

| ID | Criticality | MTD | Name |
| --- | --- | --- | --- |
| --- | --- | --- | --- |

### Technical Scope

- Use explicit and concise noun-phrase names.
- Use explicit, concise, and single-sentence descriptions.
- Use `<br>` to separate: `Files`, `Routes`, `Methods`.

#### Trust Boundaries

| ID | Name | Type | Description |
| --- | --- | --- | --- |
| `TB-#` | --- | `External` / `DMZ` / `Internal` | --- |

#### System Components

| ID | Name | Type | Vulnerable | TB | Description |
| --- | --- | --- | --- | --- | --- |
| `SC-#` | --- | `External Entity` / `Process` / `Data Store` | `Yes` / `No` | `TB-#` | --- |

#### Entry Points

| ID | Name | Authentication | Authorization | Routes | Methods | Files | SC | Description |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `EP-#` | --- | `Unauthenticated` / `Authenticated` | `None` / `Coarse` / `Fine` | `HTTP_METHOD /route` | `Class.Method()` | `path/to/file` | `SC-#` | --- |

#### Resources and Assets

| ID | Name | Sensitivity | Persistence | Encryption | Files | SC | Description |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `RA-#` | --- | `Sensitive` / `Non-Sensitive` | `Persistent` / `Transient` / `Ephemeral` | `None` / `In Transit` / `At Rest` / `Both` | `path/to/file` | `SC-#` | --- |

#### External Entities

| ID | Name | Direction | Authentication | TB | Description |
| --- | --- | --- | --- | --- | --- |
| `EE-#` | --- | `Inbound` / `Outbound` / `Bidirectional` | `None` / `Basic` / `API Key` / `Request Signing` / `OAuth` / `Other` | `TB-#` | --- |

#### Roles

| ID | Name | Privilege | Description |
| --- | --- | --- | --- |
| `RO-#` | --- | `Critical` / `High` / `Medium` / `Low` / `None` | --- |

#### Actors

| ID | Name | Type | RO | Description |
| --- | --- | --- | --- | --- |
| `AC-#` | --- | `Human` / `Service` / `System` | `RO-#` | --- |

#### Technologies and Dependencies

| ID | Name | Version | SC | Description |
| --- | --- | --- | --- | --- |
| `TD-#` | --- | Explicit and concise version identifier. | `SC-#` | --- |

#### Infrastructure

| ID | Name | Type | Compute | TB | Description |
| --- | --- | --- | --- | --- | --- |
| `IF-#` | --- | `Cloud` / `Hybrid` / `On-Premises` | `Serverless` / `Container` / `VM` / `Bare Metal` / `Other` | `TB-#` | --- |

#### Threat Actors

| ID | Name | Target | Motive | Description |
| --- | --- | --- | --- | --- |
| `TA-#` | --- | `Data` / `Infrastructure` / `Human` | Explicit, concise, and single-sentence motive. | --- |

### Use Cases

- Use an explicit and concise name of the use case.

Diagramming steps:

1. Include the following elements relevant to the use case:

    - `Output > Technical Scope > Trust Boundaries`
    - `Output > Technical Scope > System Components`
    - `Output > Technical Scope > Entry Points`
    - `Output > Technical Scope > Resources and Assets`
    - `Output > Technical Scope > Actors`

2. Construct the diagram using Mermaid syntax with `layout: dagre`, `look: classic`, `theme: dark`, and `flowchart LR`.

3. Represent trust boundaries as subgraphs in the format `subgraph XX#["XX-#: Name"]` with `direction LR`.

4. Represent all other elements as nodes in the format `XX#@{ shape: ..., label: "XX-#: Name" }` using the following node shapes:

    | Technical Scope | Node Shape |
    | --- | --- |
    | System Components | `rect` |
    | Entry Points | `hex` |
    | Resources and Assets | `das` |
    | Actors | `stadium` |

5. Label data flows using explicit and concise noun-phrase names in the format `#. Name`.

6. Style data flows using distinct and high-contrast colors in the format `linkStyle # stroke: ..., stroke-width: 2px`.

#### Summary

- Add an explicit, concise, and single-sentence summary of the use case.

### Threat Details

- Use ` / ` to separate: `Categories`, `CAPEC`, `CWE`, `OWASP`, `CVE`.
- Use `<br>` to separate: `Attack Scenario`, `Existing Controls`, `Mitigations`.

| <!-- Key --> | <!-- Value --> |
| --- | --- |
| **ID** | Unique identifier in the format `STRIDE-#`. |
| **Name** | Explicit, concise, and title-case name in the format "`attack pattern` in `system component`". |
| **Severity** | Severity rating of the security impact. Use one of the following: `Critical`, `High`, `Medium`, `Low`, `Informational`. |
| **CVSS** | Severity score of the security impact in the format `#.# CVSS:4.0/...`. Ensure the base score exactly matches the vector string. |
| **Likelihood** | Likelihood rating of the threat being realized under realistic conditions. Use one of the following: `Very Likely`, `Likely`, `Possible`, `Unlikely`, `Very Unlikely`. |
| **Summary** | Explicit, concise, and single-sentence summary in the format "[`entry point` in] `system component` [allows `attack pattern`] due to `weakness`, resulting in `security impact`". |
| **Categories** | STRIDE categories associated with the security impact. Use one or more of the following in this exact order: `Spoofing`, `Tampering`, `Repudiation`, `Information Disclosure`, `Denial of Service`, `Elevation of Privilege`. |
| **Attack Scenario** | Numbered sequence of steps describing how to successfully realize the threat from the entry point to the security impact, tracing the flow of attacker-controlled input from the source to the sink. Each step is a single, explicit, and concise action or state transition in the format `#. Description`. Causally link steps, forming a linear progression without branching. Include specific references to the source code when available, and the exact attacker-controlled input used. |
| **Existing Controls** | Existing preventive, detective, and corrective security controls partially or fully mitigating the threat. Each security control is a single, explicit, and concise action. |
| **Residual Severity** | Severity rating of the security impact after considering the existing security controls. Use one of the following: `Critical`, `High`, `Medium`, `Low`, `None`. |
| **Mitigations** | Preventive, detective, and corrective security controls partially or fully mitigating the threat. Each security control is a single, explicit, and concise action. |
| **CAPEC** | Common Attack Pattern Enumeration and Classification identifiers associated with the attack pattern in the format `CAPEC-#`. |
| **CWE** | Common Weakness Enumeration identifiers associated with the weakness in the format `CWE-#`. Prioritize Variant and Base abstractions. |
| **OWASP** | OWASP Top Ten identifiers associated with the weakness in the format `X##:YYYY - Name`. |
| **CVE** | Common Vulnerabilities and Exposures identifiers associated with known vulnerabilities in the format `CVE-YYYY-####`. |

### Threat Summary

- Use verbatim values from the `Output > Threat Details` section.
- Truncate each CVSS score to only the base score in the format `#.#`.

| ID | Severity | CVSS | Likelihood | Residual Severity | Name |
| --- | --- | --- | --- | --- | --- |
| --- | --- | --- | --- | --- | --- |

### Attack Trees

- Use the verbatim system component identifier and name for the name of the attack tree.

Diagramming steps:

1. Include the following swimlanes and elements:

    | Swimlane | Element Label |
    | --- | --- |
    | **1. Threat Actors** | `TA-#: Name<br><i>Motive</i>` |
    | **2. Threats** | `STRIDE-#: Name<br><i>Severity / Likelihood</i>` |
    | **3. Attack Patterns** | `CAPEC-#: Name` |
    | **4. Weaknesses** | `CWE-#: Name` |
    | **5. System Component** | `SC-#: Name` |

2. Construct the diagram using Mermaid syntax with `layout: dagre`, `look: classic`, `theme: dark`, and `flowchart LR`.

3. Represent swimlanes as subgraphs in the format `subgraph SL#["#. Name"]` with `direction LR`.

4. Represent elements as nodes in the format `XX#@{ shape: rect, label: ... }`.

5. Style data flows using the following colors in the format `linkStyle # stroke: ..., stroke-width: 2px`:

    | Threat Severity | Color |
    | --- | --- |
    | Critical | `#A50000` |
    | High | `#FF0000` |
    | Medium | `#FFA500` |
    | Low | `#00FF00` |
    | Informational | `#00A5FF` |

### Attack Surface

- Add an explicit, concise, and high-level summary of the attack surface, focusing on multi-step kill chains and vulnerability chaining across the application and its environment.
- Structure the summary as a set of logical paragraphs in the format `Kill Chain #: Paragraph.`.

### Risk Mitigation Strategy

- Add an explicit, concise, and high-level summary of the risk mitigation strategy, focusing on security control gaps across the application and its environment, along with the corresponding mitigation and prioritization plan.
- Structure the summary as a set of logical paragraphs in the format `Prioritization Plan #: Paragraph.`.
