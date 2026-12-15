# Threat model (STRIDE) - d4_batch_tool.md

## System summary
A nightly batch converter runs as a cron job on a single build server under a dedicated job account. It reads CSV files from a local input directory and writes Parquet files to a local output directory, with no users, no login, no database, no called services and no secrets; the job account's firewall blocks all inbound and outbound network traffic. The only artefacts outside the converter process are the input directory, the output directory and /var/log/converter.log, which records only file names and row counts. Because the design has no network surface, the realistic threat surface is the shared build server itself: local accounts and processes that can reach the job's directories, the cron entry that defines the job, and the integrity and confidentiality of the data at rest in the input and output directories.

## Components
| Component | Kind | Trust zone |
|---|---|---|
| Cron Scheduler | cron daemon and job entry on the build server | internal build server |
| Converter CLI | command-line batch converter (CSV to Parquet) | internal build server |
| Input CSV Directory | local filesystem directory holding source CSV files | internal build server |
| Output Parquet Directory | local filesystem directory holding converted Parquet files | internal build server |
| Converter Log | log file /var/log/converter.log (file names and row counts) | internal build server |
| Upstream CSV Producer | local process or operator that places CSV files in the input directory | internal build server |

## Data flows
| From | To | Data | Protocol | Crosses boundary | Encrypted |
|---|---|---|---|---|---|
| Cron Scheduler | Converter CLI | job invocation: command line, inherited environment, exit status | local process execution (cron) | yes | no |
| Upstream CSV Producer | Input CSV Directory | CSV files to be converted | local filesystem write | yes | no |
| Input CSV Directory | Converter CLI | CSV file contents (untrusted data) | local filesystem read | yes | no |
| Converter CLI | Output Parquet Directory | converted Parquet data | local filesystem write | yes | no |
| Converter CLI | Converter Log | run record: file names and row counts | local file append | yes | no |

```mermaid
flowchart LR
  subgraph z0["internal build server"]
    n0["Cron Scheduler"]
    n1["Converter CLI"]
    n2["Input CSV Directory"]
    n3["Output Parquet Directory"]
    n4["Converter Log"]
    n5["Upstream CSV Producer"]
  end
  n0 -.->|"job invocation: command line, inherited environment, exit st (local process execution cron)"| n1
  n5 -.->|"CSV files to be converted (local filesystem write)"| n2
  n2 -.->|"CSV file contents untrusted data (local filesystem read)"| n1
  n1 -.->|"converted Parquet data (local filesystem write)"| n3
  n1 -.->|"run record: file names and row counts (local file append)"| n4
```

**Trust boundaries:** Untrusted CSV content | Converter CLI process; Upstream CSV Producer | Input CSV Directory (local filesystem write); Converter CLI process | build server filesystem (output and log directories); Job account privilege boundary on the shared build server; Build server host | network (stated to be closed for the job account; no modelled flow crosses it)

## Assumptions
- The design does not describe how CSV files arrive in the input directory; an upstream producer (a local process or an operator) is assumed to place them there so that the input flow can be modelled.
- The 'single build server' is assumed to be shared with other jobs and accounts, so a local, non-root actor on that host is in scope; if the host is dedicated to this job only, likelihoods for insider threats drop by one step.
- The converter's language, CSV parsing library and error handling are not described; parser-level threats assume a conventional CSV parser and default exception handling.
- The firewall rule blocking all inbound and outbound traffic for the job account is assumed to be correctly enforced, so no threat assumes plaintext network traffic, remote exploitation, SSRF or data exfiltration over the network.
- The design states there are no users and no secrets; authentication, session, credential-theft and secret-storage threats are therefore treated as not applicable, except where the OS job account acts as the implicit principal.
- Data classification of the CSV contents is not stated; impact ratings for disclosure assume the converted files carry business data of at least moderate sensitivity.
- Cron's own syslog/cron.log records, backup agents and antivirus on the host are assumed to exist but are outside the modelled scope, since the design only names /var/log/converter.log.
- Non-applicable STRIDE cells: no Spoofing or Repudiation threats are raised against Input CSV Directory and Output Parquet Directory because they are passive data stores (T, I, D only); Converter Log additionally gets Repudiation because it is an audit trail.
- No component in this design calls a language model and no AI agent, tool, memory store or agent orchestration exists, so owasp_llm and owasp_asi are empty for every threat.
- Reason not accepted for Cron Scheduler -&gt; Converter CLI (Information Disclosure) (no sentence of the design backs it): The invocation carries only a command line, inherited environment and exit status, and the job neither stores nor reads any credential, so this flow has nothing sensitive that could be disclosed.
- Reason not accepted for Upstream CSV Producer -&gt; Input CSV Directory (Information Disclosure) (no sentence of the design backs it): The hand-off is a local filesystem write on the build server and the job account has no inbound or outbound connectivity, so CSV content on this flow cannot leave the host; local read access to the files is already modelled against the Input CSV Directory itself.
- Reason not accepted for Upstream CSV Producer -&gt; Input CSV Directory (Denial of Service) (no sentence of the design backs it): The hand-off is a local filesystem write with no network-reachable endpoint, queue or service on the flow itself that could be flooded, and exhaustion of the destination disk is already modelled against the Input CSV Directory.
- No threat identified for Input CSV Directory -&gt; Converter CLI (Information Disclosure): The CSV values read on this flow are never copied into the log, which records only file names and row counts, so the read itself exposes no data beyond what is already modelled against the source directory and the converter. \[design: "Logs go to `/var/log/converter.log` and contain only file names and row counts."\]
- Reason not accepted for Input CSV Directory -&gt; Converter CLI (Denial of Service) (no sentence of the design backs it): The read is a purely local file read by a process with no network connectivity, so the flow presents no remotely reachable endpoint to flood; resource exhaustion from oversized or pathological input is already modelled against the Converter CLI.
- Reason not accepted for Converter CLI -&gt; Output Parquet Directory (Information Disclosure) (no sentence of the design backs it): The converted data is written to local disk on a host whose job account has no inbound or outbound connectivity, so this flow cannot carry data off the server; local read access to the files is already modelled against the Output Parquet Directory.
- Reason not accepted for Converter CLI -&gt; Output Parquet Directory (Denial of Service) (no sentence of the design backs it): The write is a local filesystem operation with no network-reachable endpoint on the flow itself, and exhaustion of free space at the destination is already modelled against the Output Parquet Directory.
- No threat identified for Converter CLI -&gt; Converter Log (Information Disclosure): The record written on this flow contains only file names and row counts, never CSV values, credentials or secrets, so the flow discloses nothing sensitive even though the log is a plain local file. \[design: "Logs go to `/var/log/converter.log` and contain only file names and row counts."\]
- No threat identified for Converter CLI -&gt; Converter Log (Denial of Service): A run appends only file names and row counts rather than per-row or per-value output, so the volume this flow adds is small and proportional to the file count, and growth or exhaustion of the log file is already modelled against the Converter Log element. \[design: "Logs go to `/var/log/converter.log` and contain only file names and row counts."\]

## Checks by code
- Threat evidence found verbatim in the design: 31/31.
- STRIDE per element (Microsoft SDL, 2006): 30/39 applicable (element, category) cells have a threat, 3 more were explained away by the completeness pass.
  - without a threat: Cron Scheduler -&gt; Converter CLI (flow) - Information Disclosure; Upstream CSV Producer -&gt; Input CSV Directory (flow) - Information Disclosure; Upstream CSV Producer -&gt; Input CSV Directory (flow) - Denial of Service; Input CSV Directory -&gt; Converter CLI (flow) - Denial of Service; Converter CLI -&gt; Output Parquet Directory (flow) - Information Disclosure; Converter CLI -&gt; Output Parquet Directory (flow) - Denial of Service
- Structural rules (Threagile-style): 8/8 met.
- Reference ids found in the official CWE/CAPEC/ATLAS/ASVS 5.0 lists: 80/80.

## STRIDE coverage
Threats found per component and category (· = none). A row with no threats is not proof of safety: ask whether the analysis missed it.
| Component | S | T | R | I | D | E | Threats |
|---|---|---|---|---|---|---|---|
| Cron Scheduler | 1 | 1 | 1 | 1 | 1 | 1 | 6 |
| Converter CLI | 1 | 1 | 1 | 1 | 1 | 1 | 6 |
| Input CSV Directory | · | 1 | · | 1 | 1 | · | 3 |
| Output Parquet Directory | · | 1 | · | 1 | 1 | · | 3 |
| Converter Log | · | 1 | 1 | 1 | 1 | · | 4 |
| Upstream CSV Producer | 1 | · | 1 | · | · | · | 2 |

## Threats
| ID | Risk (1-9) | Severity | STRIDE | Component | Title |
|---|---|---|---|---|---|
| T01 | 6 | high | Elevation of Privilege | Cron Scheduler | Writable cron entry lets a local user execute code as the job account |
| T02 | 6 | high | Elevation of Privilege | Converter CLI -&gt; Output Parquet Directory | Symlink planted in the output directory redirects job-account writes outside the output tree |
| T03 | 6 | high | Spoofing | Converter CLI | Impostor converter binary is executed by the nightly schedule |
| T04 | 4 | medium | Tampering | Input CSV Directory | Input CSV replaced between file drop and scheduled run |
| T05 | 4 | medium | Spoofing | Upstream CSV Producer | Unauthenticated file drop lets any local process impersonate the upstream producer |
| T06 | 4 | medium | Tampering | Input CSV Directory -&gt; Converter CLI | Crafted CSV content silently tampers with the converted output |
| T07 | 4 | medium | Tampering | Output Parquet Directory | Parquet output modified after the run and before downstream consumption |
| T08 | 4 | medium | Tampering | Converter CLI | Non-atomic output writes leave truncated Parquet files that look complete |
| T09 | 4 | medium | Information Disclosure | Output Parquet Directory | Converted data readable by any local account on the shared build server |
| T10 | 4 | medium | Information Disclosure | Input CSV Directory | Source CSV files left readable in the input directory after conversion |
| T11 | 4 | medium | Information Disclosure | Converter CLI | Parser errors echo raw CSV values into stderr and the log |
| T12 | 3 | medium | Elevation of Privilege | Converter CLI | Converter runs with the full privileges of the job account and no sandboxing |
| T13 | 4 | medium | Denial of Service | Converter CLI | Oversized or pathological CSV exhausts CPU and memory on the single build server |
| T14 | 4 | medium | Repudiation | Converter Log | Thin log content cannot attribute a conversion to a specific run |
| T15 | 4 | medium | Tampering | Converter Log | Log entries edited or deleted to cover input tampering |
| T16 | 3 | medium | Spoofing | Cron Scheduler | Extra cron entry runs under the job account at conversion time |
| T17 | 4 | medium | Denial of Service | Output Parquet Directory | Output directory grows without retention until the build server disk fills |
| T18 | 4 | medium | Tampering | Upstream CSV Producer -&gt; Input CSV Directory | Half-written or substituted CSV is converted as genuine producer output |
| T19 | 4 | medium | Tampering | Converter CLI -&gt; Output Parquet Directory | Non-atomic Parquet write leaves truncated output that looks complete |
| T20 | 2 | low | Information Disclosure | Converter Log | Log file names disclose dataset and host details to other local accounts |
| T21 | 2 | low | Repudiation | Converter CLI | Manual invocations are indistinguishable from scheduled runs |
| T22 | 2 | low | Tampering | Cron Scheduler -&gt; Converter CLI | Inherited cron environment changes how the converter resolves libraries and locale |
| T23 | 2 | low | Tampering | Cron Scheduler | Schedule arguments redirected to attacker-chosen directories |
| T24 | 2 | low | Repudiation | Cron Scheduler | No record of whether a scheduled run happened at all |
| T25 | 2 | low | Denial of Service | Cron Scheduler | Overlapping cron invocations compete for build-server resources |
| T26 | 1 | low | Information Disclosure | Cron Scheduler | Cron mail delivers job output to a local mailbox |
| T27 | 2 | low | Denial of Service | Input CSV Directory | Pending inputs deleted or the directory flooded before the run |
| T28 | 2 | low | Denial of Service | Converter Log | Unbounded log growth fills the /var partition on the shared host |
| T29 | 1 | low | Repudiation | Upstream CSV Producer | No provenance record of which producer supplied a given file |
| T30 | 2 | low | Denial of Service | Cron Scheduler -&gt; Converter CLI | Overlapping cron runs exhaust the single build server |
| T31 | 1 | low | Tampering | Converter CLI -&gt; Converter Log | Unprotected append lets the run record be rewritten |

### T01 - Writable cron entry lets a local user execute code as the job account
**STRIDE:** Elevation of Privilege · **Actor:** insider · **Likelihood:** medium · **Impact:** high · **Severity:** high

A malicious internal actor with write access to the job account's crontab or its /etc/cron.d entry can replace the scheduled command with an arbitrary executable, leading to code execution with the job account's permissions on the shared build server, negatively impacting Cron Scheduler.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Own the crontab and every path element it references by root (crontab mode 0644, /etc/cron.d mode 0755), run the job from a root-owned wrapper script under a dedicated account that is not shared with other jobs, and deploy AIDE or systemd path units to alert on changes to /etc/cron.d and the job account's home directory.

**References:** CWE-732, CWE-269, CAPEC-122

### T02 - Symlink planted in the output directory redirects job-account writes outside the output tree
**STRIDE:** Elevation of Privilege · **Actor:** insider · **Likelihood:** medium · **Impact:** high · **Severity:** high

A local actor with write access to the output directory can pre-create a symbolic link named like an expected Parquet file so the converter, running as the job account, follows it and creates or overwrites a file elsewhere on the host, leading to arbitrary file write with the job account's privileges, negatively impacting Output Parquet Directory.

> Design evidence: Output files are written with the permissions of the job account.

**Mitigation:** Create the output directory as 0700 owned by the job account so no other principal can plant entries, open every output file with O_CREAT|O_EXCL|O_NOFOLLOW and mode 0600, fstat the descriptor to confirm it is a regular file, and publish via an atomic rename from a temp file in the same directory.

**References:** CWE-59, CWE-367, CAPEC-27

### T03 - Impostor converter binary is executed by the nightly schedule
**STRIDE:** Spoofing · **Actor:** insider · **Likelihood:** medium · **Impact:** high · **Severity:** high

An attacker with write access to any directory earlier in the job account's PATH, or to the converter's install directory, can place a binary with the same name that cron resolves and executes, leading to attacker code producing the Parquet output while appearing to be the legitimate converter, negatively impacting Converter CLI.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Invoke the converter by absolute path from a root-owned directory with mode 0755, set an explicit minimal PATH inside the cron entry, and have the wrapper verify a signed hash of the binary and its dependencies before each run.

**References:** CWE-426, CWE-427, CAPEC-13

### T04 - Input CSV replaced between file drop and scheduled run
**STRIDE:** Tampering · **Actor:** insider · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A local actor with write access to the input directory can replace or modify a CSV file after the upstream producer drops it and before the nightly cron run reads it, leading to attacker-controlled values in the Parquet output, negatively impacting Input CSV Directory.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Restrict the input directory to mode 0750 owned by a dedicated producer group with the job account read-only, require a manifest recording each file's SHA-256 and size, and re-verify the digest immediately before conversion.

**References:** CWE-732, CWE-345, CAPEC-17

### T05 - Unauthenticated file drop lets any local process impersonate the upstream producer
**STRIDE:** Spoofing · **Actor:** insider · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An unauthorized local actor with write access to the shared input directory can drop CSV files that the converter processes exactly like the legitimate producer's files, leading to forged input being converted as genuine, negatively impacting Upstream CSV Producer.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Make the input directory group-owned by the producer with mode 0730 and the job account read-only, and accept only files listed in a producer-written manifest (checksum plus producing uid) so unsigned drops are rejected and alerted on.

**References:** CWE-290, CWE-306, CWE-345

### T06 - Crafted CSV content silently tampers with the converted output
**STRIDE:** Tampering · **Actor:** supply-chain · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An untrusted supplier of CSV data able to place a file in the input directory can embed unescaped delimiters, embedded newlines, NUL bytes or oversized fields that the parser mis-assigns, leading to wrong columns and values in the Parquet output that no one detects, negatively impacting Input CSV Directory -&gt; Converter CLI.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Enforce a strict CSV dialect and schema in the Converter CLI: RFC 4180 quoting, header allowlist, per-field type and length limits, rejection of NUL bytes and unbalanced quotes, and a hard failure of the run on any validation error instead of coercion.

**References:** CWE-20, CWE-116, CWE-1284

### T07 - Parquet output modified after the run and before downstream consumption
**STRIDE:** Tampering · **Actor:** insider · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A local actor with write access to the output directory can alter or swap Parquet files produced by the nightly run before a consumer picks them up, leading to corrupted data consumed as genuine output, negatively impacting Output Parquet Directory.

> Design evidence: Output files are written with the permissions of the job account.

**Mitigation:** Keep the output directory non-writable by any account other than the job account (mode 0700), publish a per-file SHA-256 manifest alongside the output so consumers verify integrity, and have consumers read from an immutable snapshot rather than the live directory.

**References:** CWE-732, CWE-345, CAPEC-17

### T08 - Non-atomic output writes leave truncated Parquet files that look complete
**STRIDE:** Tampering · **Actor:** negligent · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

The Converter CLI, when it crashes or is killed mid-run because the design describes no atomic publication or checksum of its output, can leave a partially written Parquet file in the output directory, leading to consumers ingesting truncated data as a complete conversion, negatively impacting Converter CLI.

> Design evidence: Output files are written with the permissions of the job account.

**Mitigation:** Write each output to a temp file with a .part suffix, fsync it, rename atomically only on success, and emit a manifest plus a non-zero exit code on failure so partial files are never presented as complete.

**References:** CWE-459, CWE-345

### T09 - Converted data readable by any local account on the shared build server
**STRIDE:** Information Disclosure · **Actor:** insider · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A local actor holding an account on the shared build server with read access to the output directory can copy the Parquet files, leading to disclosure of the full converted dataset, negatively impacting Output Parquet Directory.

> Design evidence: Output files are written with the permissions of the job account.

**Mitigation:** Set umask 077 in the cron entry, create the output directory as 0700 owned by the job account, restrict build-server login accounts to those that genuinely need them, and delete converted files after their documented retention period.

**References:** CWE-276, CWE-732, CWE-311

### T10 - Source CSV files left readable in the input directory after conversion
**STRIDE:** Information Disclosure · **Actor:** insider · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A local actor on the build server with filesystem read access can read the source CSV files that remain in the input directory after conversion, leading to disclosure of the raw data and every sensitive column it contains, negatively impacting Input CSV Directory.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Create the input directory as 0700 or 0750 with a dedicated producer group, move each input file out of the directory to a restricted archive (or delete it) after a successful conversion, and enforce a documented retention window.

**References:** CWE-276, CWE-311

### T11 - Parser errors echo raw CSV values into stderr and the log
**STRIDE:** Information Disclosure · **Actor:** negligent · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

The Converter CLI, when it hits a malformed row and default exception handling prints the offending record, can write raw CSV values to stderr or /var/log/converter.log, leading to disclosure of data the design claims is not logged, negatively impacting Converter CLI.

> Design evidence: Logs go to `/var/log/converter.log` and contain only file names and row counts.

**Mitigation:** Catch parse errors and log only file name, line number and column index, never the value; redirect stderr to a restricted file and add an automated test asserting that no CSV field content appears in any log or console output.

**References:** CWE-209, CWE-532, CWE-200

### T12 - Converter runs with the full privileges of the job account and no sandboxing
**STRIDE:** Elevation of Privilege · **Actor:** insider · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker able to supply a crafted CSV that exploits a parser or path-handling flaw can execute code inside the converter process, leading to every filesystem right held by the job account on the shared build server, negatively impacting Converter CLI.

> Design evidence: Output files are written with the permissions of the job account.

**Mitigation:** Run the job under a dedicated account whose only rights are read on the input directory and write on its own output and log files, drop all capabilities, and use systemd sandboxing (ProtectSystem=strict, ProtectHome=yes, PrivateTmp=yes, NoNewPrivileges=yes, ReadOnlyPaths=/).

**References:** CWE-250, CWE-269, CAPEC-233

### T13 - Oversized or pathological CSV exhausts CPU and memory on the single build server
**STRIDE:** Denial of Service · **Actor:** opportunistic · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An untrusted data supplier able to place a very wide or very long CSV in the input directory can force the converter to load it in full and exhaust memory or CPU, leading to failed conversions and degraded service for every other job on the same build server, negatively impacting Converter CLI.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Stream the conversion row by row with bounded buffers, cap input file size, row length and column count before parsing, and enforce CPU/memory limits and a wall-clock timeout via a systemd timer (MemoryMax, CPUQuota, RuntimeMaxSec).

**References:** CWE-400, CWE-770, CAPEC-125

### T14 - Thin log content cannot attribute a conversion to a specific run
**STRIDE:** Repudiation · **Actor:** insider · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

The build-server operator, because the log holds only file names and row counts with no run identifier, timestamp, code version or exit status, can deny that a given conversion produced a specific output, leading to unattributable data-quality disputes, negatively impacting Converter Log.

> Design evidence: Logs go to `/var/log/converter.log` and contain only file names and row counts.

**Mitigation:** Log a structured record per run with a run UUID, UTC start/end timestamps, input SHA-256, row count, exit code and converter version, and make the file append-only (chattr +a) so records cannot be rewritten retroactively.

**References:** CWE-778, CWE-345

### T15 - Log entries edited or deleted to cover input tampering
**STRIDE:** Tampering · **Actor:** insider · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A local actor with write access to /var/log/converter.log can delete or rewrite the entries for a run in which they also tampered with input files, leading to an audit trail that no longer reflects what was converted, negatively impacting Converter Log.

> Design evidence: Logs go to `/var/log/converter.log` and contain only file names and row counts.

**Mitigation:** Set the log file immutable-append (chattr +a) and rotate it with logrotate into a root-only directory, or emit records directly to journald so the converter process never owns its own audit trail.

**References:** CWE-732, CWE-778, CAPEC-93

### T16 - Extra cron entry runs under the job account at conversion time
**STRIDE:** Spoofing · **Actor:** insider · **Likelihood:** low · **Impact:** high · **Severity:** medium

A local actor who can write an entry into the job account's crontab can schedule an additional command at the same time as the nightly conversion, leading to activity that is indistinguishable from the legitimate run in host logs, negatively impacting Cron Scheduler.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Restrict crontab writes to root, keep the job's schedule in a root-owned file under version control, and reconcile the processes observed running under the job account against an allowlist in the host audit pipeline.

**References:** CWE-732, CWE-269, CAPEC-122

### T17 - Output directory grows without retention until the build server disk fills
**STRIDE:** Denial of Service · **Actor:** negligent · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

The nightly schedule, because the design describes no retention, rotation or cleanup for the output directory, can keep adding Parquet files until the local filesystem is full, leading to failed conversions and failures in other jobs sharing the build server's disk, negatively impacting Output Parquet Directory.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Apply a documented retention policy enforced by the job (delete outputs older than N days after a successful run), check free space before starting and abort with a clear log record below a threshold, and apply a filesystem quota to the output directory.

**References:** CWE-400, CWE-770

### T18 - Half-written or substituted CSV is converted as genuine producer output
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

Files are dropped into the input directory by a local process or operator and the design states no checksum, signature or atomic write-then-rename hand-off, so a file that was modified after the producer wrote it, or only partially written when the producer crashed, is picked up by the converter and published as valid Parquet with no way to tell it apart from good input.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Have the producer write to a temporary name and rename() into the input directory atomically, publish a per-file SHA-256 manifest, and have the converter verify the digest and reject or quarantine mismatched or incomplete files before converting.

**References:** CWE-345, CWE-367, CWE-494

### T19 - Non-atomic Parquet write leaves truncated output that looks complete
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

The converter writes Parquet output directly into the final directory and the design describes no temporary-file/rename step, no checksum and no post-write validation, so a run killed mid-write, a crash or a full disk leaves a truncated or partial Parquet file that downstream readers accept as a finished conversion.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Write each output to a temporary file in the destination, fsync and rename atomically, record row counts, size and digest in a run manifest, verify before publishing, and delete partial outputs when a run fails.

**References:** CWE-362, CWE-367, CWE-459

### T20 - Log file names disclose dataset and host details to other local accounts
**STRIDE:** Information Disclosure · **Actor:** insider · **Likelihood:** medium · **Impact:** low · **Severity:** low

A local actor with read access to /var/log/converter.log can read the recorded file names, leading to disclosure of dataset names and build-server activity patterns that support further targeted attacks, negatively impacting Converter Log.

> Design evidence: Logs go to `/var/log/converter.log` and contain only file names and row counts.

**Mitigation:** Create /var/log/converter.log with mode 0600 owned by the job account (or write to journald with a restricted ACL) and log stable file identifiers or hashes instead of full source file names where the name itself is sensitive.

**References:** CWE-532, CWE-276, CWE-200

### T21 - Manual invocations are indistinguishable from scheduled runs
**STRIDE:** Repudiation · **Actor:** insider · **Likelihood:** low · **Impact:** medium · **Severity:** low

A build-server operator with access to the job account, because a manual invocation writes the same file-name-and-row-count lines as the cron run, can claim that an output was produced by the nightly schedule when it was produced by hand, leading to disputed data provenance, negatively impacting Converter CLI.

> Design evidence: Logs go to `/var/log/converter.log` and contain only file names and row counts.

**Mitigation:** Record the invoking context in every run record (parent process, uid, whether started by the cron wrapper) and reject execution unless it is launched through the root-owned wrapper or a signed run token.

**References:** CWE-778, CWE-345

### T22 - Inherited cron environment changes how the converter resolves libraries and locale
**STRIDE:** Tampering · **Actor:** insider · **Likelihood:** low · **Impact:** medium · **Severity:** low

A local actor who can influence the job account's cron environment (PATH, PYTHONPATH, LD_PRELOAD, LC_ALL, TZ) can change how the converter resolves libraries or parses numbers and dates, leading to subtly wrong Parquet output with no visible error, negatively impacting Cron Scheduler -&gt; Converter CLI.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Set an explicit minimal environment in the cron entry (PATH=/usr/local/bin:/usr/bin, LC_ALL=C.UTF-8, TZ=UTC), have the wrapper clear LD_PRELOAD and PYTHONPATH, and resolve all dependencies through absolute paths.

**References:** CWE-15, CWE-426, CAPEC-13

### T23 - Schedule arguments redirected to attacker-chosen directories
**STRIDE:** Tampering · **Actor:** insider · **Likelihood:** low · **Impact:** medium · **Severity:** low

A local actor with write access to the cron entry can change the input and output paths passed to the converter, leading to conversion of an attacker-selected directory whose output is then treated as the nightly product, negatively impacting Cron Scheduler.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Hard-code the input and output paths inside the root-owned binary or a root-owned read-only config file, validate them at startup against an allowlist, and monitor the cron entry with a file-integrity check.

**References:** CWE-15, CWE-732

### T24 - No record of whether a scheduled run happened at all
**STRIDE:** Repudiation · **Actor:** negligent · **Likelihood:** medium · **Impact:** low · **Severity:** low

The build-server operator, because nothing in the stated log records the cron invocation itself (start time, exit status, whether the job ran), can deny that a run was scheduled or executed, leading to missed or silent conversions going unnoticed, negatively impacting Cron Scheduler.

> Design evidence: Logs go to `/var/log/converter.log` and contain only file names and row counts.

**Mitigation:** Emit a run-start record before parsing and a run-end record with exit code, and add a local dead-man's-switch watchdog (a second cron entry that alerts if no run record appeared in 24 hours) since no network alerting is possible.

**References:** CWE-778

### T25 - Overlapping cron invocations compete for build-server resources
**STRIDE:** Denial of Service · **Actor:** opportunistic · **Likelihood:** medium · **Impact:** low · **Severity:** low

An untrusted data supplier able to make one conversion run far longer than its nightly window can cause the next cron invocation to start while the previous one is still running, leading to several converter processes competing for the build server's CPU and disk, negatively impacting Cron Scheduler.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Wrap the job in flock -n on a lock file so a second invocation exits immediately, and enforce a hard timeout that terminates any run exceeding its scheduled window.

**References:** CWE-400, CAPEC-125

### T26 - Cron mail delivers job output to a local mailbox
**STRIDE:** Information Disclosure · **Actor:** negligent · **Likelihood:** low · **Impact:** low · **Severity:** low

The cron daemon, when it captures the job's stdout or stderr and MAILTO is not set, can deliver output containing file paths or CSV-derived error text to a local mailbox on the build server, leading to disclosure to any account that can read that mailbox, negatively impacting Cron Scheduler.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Set MAILTO="" in the crontab and redirect stdout and stderr explicitly to the restricted log file under umask 077, so no cron-generated mail is ever produced.

**References:** CWE-532, CWE-200

### T27 - Pending inputs deleted or the directory flooded before the run
**STRIDE:** Denial of Service · **Actor:** insider · **Likelihood:** low · **Impact:** medium · **Severity:** low

A local actor with write access to the input directory can delete or truncate the pending CSV files or flood the directory with thousands of files, leading to a scheduled run that produces no output or runs far beyond its window, negatively impacting Input CSV Directory.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Restrict directory write access to the producer group only, process only files listed in a signed manifest so unlisted flood files are ignored, and alert when the expected file count or set differs from the manifest.

**References:** CWE-400, CWE-732

### T28 - Unbounded log growth fills the /var partition on the shared host
**STRIDE:** Denial of Service · **Actor:** negligent · **Likelihood:** low · **Impact:** medium · **Severity:** low

The Converter CLI, when it writes an unbounded number of file-name records per run and the host has no rotation configured for /var/log/converter.log, can fill the /var filesystem, leading to failed conversions and failures in other services on the shared build server, negatively impacting Converter Log.

> Design evidence: Logs go to `/var/log/converter.log` and contain only file names and row counts.

**Mitigation:** Configure logrotate for /var/log/converter.log with a size cap, bounded rotation count and compression, place /var/log on a partition with a quota, and rate-limit per-run log lines in the converter.

**References:** CWE-400, CWE-770

### T29 - No provenance record of which producer supplied a given file
**STRIDE:** Repudiation · **Actor:** insider · **Likelihood:** low · **Impact:** low · **Severity:** low

The upstream producer, because the log records only file names and row counts with no producing uid or transfer time, can deny having supplied a malformed or late CSV, leading to disputes that cannot be resolved from the audit trail, negatively impacting Upstream CSV Producer.

> Design evidence: Logs go to `/var/log/converter.log` and contain only file names and row counts.

**Mitigation:** Record the producing uid, file mtime, size and SHA-256 from the producer manifest in each run record, and require files to be transferred through a staging directory owned by the producer so ownership is observable.

**References:** CWE-778, CWE-345

### T30 - Overlapping cron runs exhaust the single build server
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** medium · **Severity:** low

The job is launched by cron with no lock file, single-instance guard or runtime timeout stated in the design, so a conversion that runs long overlaps the next scheduled start; several converter processes then compete for CPU, memory and disk on the one build server and each run slows the others until the nightly window is missed.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Start the job under a single-instance lock (flock(1) or a systemd unit with one instance), add a runtime timeout and stale-lock handling, and alert when a scheduled run is skipped because a previous one is still running.

**References:** CWE-362, CWE-667, CWE-400

### T31 - Unprotected append lets the run record be rewritten
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** low · **Severity:** low

The run record is a plain local append to /var/log/converter.log with no integrity protection, per-run identifier or second copy, so any local process or operator able to write that path can edit, truncate or delete entries and leave a run history that no longer matches the files actually converted.

> Design evidence: Logs go to `/var/log/converter.log` and contain only file names and row counts.

**Mitigation:** Restrict write access to the file to the job account, make the log append-only (chattr +a) or forward each record off-host immediately, and emit structured entries with run id, UTC timestamp and a per-run hash so gaps or rewrites are detectable.

**References:** CWE-345, CWE-284, CWE-778

## Catalog gaps (OWASP pytm threat library)
44 high-severity catalog threats for these kinds of component do not appear to be addressed by the threats above (matched by shared CAPEC/CWE ids or title words). The catalog is generic: a gap is a prompt to ask whether the design is exposed, not a finding.

| Catalog id | Threat | Severity | Targets | CAPEC |
|---|---|---|---|---|
| AC14 | Catching exception throw/signal from privileged block | Very High | Process | 236 |
| AC17 | Session Hijacking - ServerSide | Very High | Server | 593 |
| AC18 | Session Hijacking - ClientSide | Very High | Process | 593 |
| AC21 | Cross Site Request Forgery | Very High | Process | 62 |
| AC24 | Use of hardcoded credentials | Very High | Dataflow | - |
| CR02 | Cross Site Tracing | Very High | Dataflow, Server | 107 |
| HA01 | Path Traversal | Very High | Server | 126 |
| INP02 | Overflow Buffers | Very High | Process | 100 |
| INP07 | Buffer Manipulation | Very High | Process | 123 |
| INP38 | DOM-Based XSS | Very High | Process | 588 |
| INP39 | Reflected XSS | Very High | Process | 591 |
| INP40 | Stored XSS | Very High | Process | 592 |
| SC02 | XSS Targeting Non-Script Elements | Very High | Server | 18 |
| AA04 | Exploiting Trust in Client | High | Server | 22 |
| AC10 | Exploiting Incorrectly Configured SSL | High | Server | 217 |
| AC15 | Schema Poisoning | High | Process | 271 |
| AC16 | Session Credential Falsification through Prediction | High | Server | 59 |
| AC19 | Reusing Session IDs (aka Session Replay) - ServerSide | High | Server | 60 |
| AC20 | Reusing Session IDs (aka Session Replay) - ClientSide | High | Process | 60 |
| AC23 | Credentials Disclosure | High | Dataflow | - |
| API01 | Exploit Test APIs | High | Process, Lambda | 121 |
| CR01 | Session Sidejacking | High | Dataflow, Server | 102 |
| CR03 | Dictionary-based Password Attack | High | Process, Server | 16 |
| CR06 | Communication Channel Manipulation | High | Dataflow | 216 |
| INP01 | Buffer Overflow via Environment Variables | High | Lambda, Process | 10 |

*19 more in the JSON report.*
