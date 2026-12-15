# Threat model (STRIDE) - d4_batch_tool.md

## System summary
A cron-scheduled command-line converter runs on one build server, converting CSV files from a local directory into Parquet files in another local directory, with no users, no login, no network access, no database, no secrets, and a plain-text log of file names and row counts. The realistic attack surface is that server's filesystem: whoever can write input CSVs, read or tamper with output Parquet, or edit the cron entry and log is the threat actor. There are no AI/LLM or agentic components, so OWASP LLM/ASI fields are empty.

## Components
| Component | Kind | Trust zone |
|---|---|---|
| Nightly Data Converter | command-line batch process (CSV to Parquet) | build server, job account |
| Cron Scheduler | OS scheduler on the build server | build server, OS/root |
| CSV Input Directory | local filesystem directory (input files) | build server filesystem, data supplier zone |
| Parquet Output Directory | local filesystem directory (output files) | build server filesystem, job account |
| Converter Log | local log file /var/log/converter.log | build server filesystem, /var/log |

## Data flows
| From | To | Data | Protocol | Crosses boundary | Encrypted |
|---|---|---|---|---|---|
| CSV Input Directory | Nightly Data Converter | CSV files: names and all row/field content, no checksum or signature | local filesystem read | yes | no |
| Cron Scheduler | Nightly Data Converter | job invocation: command line, environment, intervals, job account identity | local process spawn | yes | no |
| Nightly Data Converter | Parquet Output Directory | converted Parquet data files created with job-account permissions | local filesystem write | yes | no |
| Nightly Data Converter | Converter Log | log records containing only file names and row counts | local filesystem append | yes | no |

```mermaid
flowchart LR
  subgraph z0["build server, job account"]
    n0["Nightly Data Converter"]
  end
  subgraph z1["build server, OS/root"]
    n1["Cron Scheduler"]
  end
  subgraph z2["build server filesystem, data supplier zone"]
    n2["CSV Input Directory"]
  end
  subgraph z3["build server filesystem, job account"]
    n3["Parquet Output Directory"]
  end
  subgraph z4["build server filesystem, /var/log"]
    n4["Converter Log"]
  end
  n2 -.->|"CSV files: names and all row/field content, no checksum or s (local filesystem read)"| n0
  n1 -.->|"job invocation: command line, environment, intervals, job ac (local process spawn)"| n0
  n0 -.->|"converted Parquet data files created with job-account permis (local filesystem write)"| n3
  n0 -.->|"log records containing only file names and row counts (local filesystem append)"| n4
```

**Trust boundaries:** data supplier / CSV input directory | job account (build server filesystem); build server OS and cron administration | job account; job account (converter) | /var/log OS logging area

## Assumptions
- The design is silent on who may write the input directory and read the output directory, so the supplier side is assumed less-trusted than the job account.
- No input validation, schema check, checksum or size limit is described, so CSV content is assumed attacker-controllable and unvalidated.
- No encryption or access control for Parquet output is named beyond permissions inherited from the job account.
- The firewall and job-account restriction are assumed to hold, so no network-facing threat (eavesdropping, remote exploitation, credential theft) is modelled; provider/OS patching is out of scope.
- Nothing is stated about crontab ownership, log file mode, rotation, backups or retention, so local-administrator access is assumed possible.
- Cron availability itself (scheduler crash, OS failure) is an OS-platform concern; only cron's invocation, identity and change-control aspects are in scope.
- No language model, AI agent, plugin/MCP tool or vector store exists here, so OWASP LLM/ASI fields stay empty.
- Spoofing of a caller identity does not apply to the Converter Log or Parquet Output Directory datastores, which hold no authenticated identity of their own.

## Checks by code
- Threat evidence found verbatim in the design: 32/32.
- STRIDE per element (Microsoft SDL, 2006): 30/30 applicable (element, category) cells have a threat.
- Structural rules (Threagile-style): 9/9 met.
- Reference ids found in the official CWE/CAPEC/ATLAS/ASVS 5.0 lists: 87/87.

## STRIDE coverage
Threats found per component and category (· = none). A row with no threats is not proof of safety: ask whether the analysis missed it.
| Component | S | T | R | I | D | E | Threats |
|---|---|---|---|---|---|---|---|
| Nightly Data Converter | 1 | 1 | 1 | 1 | 1 | 1 | 6 |
| Cron Scheduler | 1 | · | 1 | · | · | · | 2 |
| CSV Input Directory | · | 1 | · | 1 | 1 | · | 3 |
| Parquet Output Directory | · | 1 | · | 1 | 1 | · | 3 |
| Converter Log | · | 1 | 1 | 1 | 1 | · | 4 |

## Threats
| ID | Risk (1-9) | Severity | STRIDE | Component | Title |
|---|---|---|---|---|---|
| T01 | 6 | high | Tampering | Nightly Data Converter | Unvalidated CSV content corrupts converted data |
| T02 | 6 | high | Information Disclosure | Parquet Output Directory | Parquet output readable beyond the job's trust zone |
| T03 | 6 | high | Tampering | CSV Input Directory -&gt; Nightly Data Converter | Input files swapped without integrity verification |
| T04 | 3 | medium | Information Disclosure | CSV Input Directory -&gt; Nightly Data Converter | Symlinked input makes converter disclose unrelated files |
| T05 | 3 | medium | Elevation of Privilege | Nightly Data Converter | Parser exploitation through crafted files escalates to job account |
| T06 | 4 | medium | Spoofing | Nightly Data Converter | Manual invocation impersonates the scheduled converter |
| T07 | 3 | medium | Elevation of Privilege | Cron Scheduler -&gt; Nightly Data Converter | Environment hijack of the cron-spawned converter |
| T08 | 4 | medium | Tampering | Cron Scheduler -&gt; Nightly Data Converter | Cron invocation arguments redirected to other paths |
| T09 | 3 | medium | Spoofing | Cron Scheduler | Rogue crontab entry impersonates the nightly converter job |
| T10 | 4 | medium | Spoofing | CSV Input Directory -&gt; Nightly Data Converter | Unauthenticated local principal impersonates the data supplier |
| T11 | 4 | medium | Repudiation | Nightly Data Converter | No proof of which run processed which file |
| T12 | 4 | medium | Repudiation | Converter Log | Log entries cannot be attributed to a genuine run |
| T13 | 4 | medium | Tampering | Nightly Data Converter -&gt; Converter Log | File-name log injection forges log records |
| T14 | 4 | medium | Tampering | Converter Log | Converter log rewritten to hide data tampering |
| T15 | 2 | medium | Information Disclosure | Converter Log | Log reveals dataset file names to other local users |
| T16 | 2 | medium | Information Disclosure | Nightly Data Converter -&gt; Converter Log | Plaintext log records observable on the logging path |
| T17 | 4 | medium | Information Disclosure | CSV Input Directory | Raw CSV data exposed to other local users |
| T18 | 4 | medium | Tampering | CSV Input Directory | Staged CSV modified in place at rest |
| T19 | 4 | medium | Repudiation | Cron Scheduler | Unowned crontab lets schedule changes be denied |
| T20 | 4 | medium | Tampering | Parquet Output Directory | Published Parquet modified after the run |
| T21 | 2 | medium | Tampering | Nightly Data Converter -&gt; Parquet Output Directory | Symlink or pre-created output path redirects converter writes |
| T22 | 4 | medium | Information Disclosure | Nightly Data Converter -&gt; Parquet Output Directory | In-progress output files readable before publication |
| T23 | 4 | medium | Denial of Service | CSV Input Directory -&gt; Nightly Data Converter | Special-file input stalls the nightly run |
| T24 | 4 | medium | Denial of Service | Nightly Data Converter | Input flood or oversized files exhaust build-server resources |
| T25 | 2 | low | Denial of Service | Nightly Data Converter -&gt; Parquet Output Directory | Disk exhaustion mid-write leaves truncated output |
| T26 | 2 | low | Information Disclosure | Nightly Data Converter | Temporary and crash artefacts leak row data |
| T27 | 2 | low | Denial of Service | CSV Input Directory | Input files deleted or never delivered before the run |
| T28 | 2 | low | Denial of Service | Parquet Output Directory | Output directory fills and blocks future runs |
| T29 | 1 | low | Denial of Service | Converter Log | Unbounded log growth fills the /var filesystem |
| T30 | 2 | low | Denial of Service | Nightly Data Converter -&gt; Converter Log | Log sink failure aborts the conversion run |
| T31 | 2 | low | Information Disclosure | Cron Scheduler -&gt; Nightly Data Converter | Invocation arguments and environment exposed to local users |
| T32 | 2 | low | Denial of Service | Cron Scheduler -&gt; Nightly Data Converter | Silently skipped scheduled run goes undetected |

### T01 - Unvalidated CSV content corrupts converted data
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** high

A data supplier with write access to the input directory, knowing no schema or content validation occurs, can supply crafted CSV rows, leading to falsified data in the Parquet dataset.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Validate each CSV against an explicit schema and reject failures with a non-zero exit; publish a per-file SHA-256 manifest for consumers.

**References:** CWE-20, CWE-345, CAPEC-153

### T02 - Parquet output readable beyond the job's trust zone
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

A local user on the shared build server, permitted by the default umask applied to job-account output, can read written Parquet files, leading to disclosure of the converted dataset.

> Design evidence: Output files are written with the permissions of the job account.

**Mitigation:** Create the output directory as mode 0700 owned by the job account, set umask 0077 in the cron entry, and assert file ownership and mode after each run.

**References:** CWE-276, CWE-732, CAPEC-127

### T03 - Input files swapped without integrity verification
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** high

An insider with input-directory write access, knowing the flow verifies no checksum or signature, can replace a CSV before the nightly run, leading to falsified data published as authoritative Parquet output.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Require a signed manifest per delivered CSV and verify it before processing; keep the input directory writable only by the supplier account.

**References:** CWE-345, CWE-353, CAPEC-153

### T04 - Symlinked input makes converter disclose unrelated files
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** high · **Severity:** medium

A local user able to plant a symlink in the input directory, since the read path is unvalidated, can make the converter copy any file the job account can read, leading to that file's content appearing in the output.

> Design evidence: converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Open inputs with O_NOFOLLOW, verify the resolved path stays inside the input root, and accept only regular files of expected type and size.

**References:** CWE-59, CWE-22, CAPEC-27

### T05 - Parser exploitation through crafted files escalates to job account
**STRIDE:** Elevation of Privilege · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker able to plant a crafted CSV, exploiting a parser or library flaw in the nightly run, can execute code in the converter process, leading to compromise of the job account's access to both directories.

> Design evidence: It does not use a database, does not call other services and does not create or read any secrets.

**Mitigation:** Use a memory-safe parser, patch runtime and parser libraries, and run under a systemd/seccomp sandbox denying exec and network syscalls.

**References:** CWE-502, CWE-787, CAPEC-586

### T06 - Manual invocation impersonates the scheduled converter
**STRIDE:** Spoofing · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A local user who manually starts the tool against attacker-chosen paths, since runs carry no identity marker, can produce output indistinguishable from the nightly job, leading to forged data attributed to the converter.

> Design evidence: Output files are written with the permissions of the job account.

**Mitigation:** Stamp every output and log record with a run id and job-account identity and reject consumers' files lacking a verified manifest entry.

**References:** CWE-290, CAPEC-151

### T07 - Environment hijack of the cron-spawned converter
**STRIDE:** Elevation of Privilege · **Likelihood:** low · **Impact:** high · **Severity:** medium

A local user who can influence the cron environment or working directory, since only a cron invocation is specified, can inject an attacker-controlled interpreter or library, leading to code execution as the job account.

> Design evidence: run by cron on a single build server

**Mitigation:** Invoke by absolute path from a root-owned non-group-writable directory, set a fixed minimal environment, and run under a systemd unit with sandboxing.

**References:** CWE-426, CWE-427, CAPEC-38

### T08 - Cron invocation arguments redirected to other paths
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An operator or insider able to edit the cron entry, since its arguments and paths are unprotected, can redirect the invocation to different input or output paths, leading to conversion of the wrong dataset.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Manage the crontab declaratively with drift detection, restrict edit rights to one admin account, and sign the configured path set.

**References:** CWE-283, CWE-732, CAPEC-122

### T09 - Rogue crontab entry impersonates the nightly converter job
**STRIDE:** Spoofing · **Likelihood:** low · **Impact:** high · **Severity:** medium

A local user with crontab or cron.d write access, since the scheduler does not verify the job binary, can install an entry mimicking the nightly job, leading to attacker code running under the converter's identity and schedule.

> Design evidence: run by cron on a single build server

**Mitigation:** Restrict cron.d and crontab ownership to an admin group, verify the executable's checksum before each run, and alert on any cron configuration change.

**References:** CWE-283, CWE-732, CAPEC-122

### T10 - Unauthenticated local principal impersonates the data supplier
**STRIDE:** Spoofing · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

Any local principal able to drop files into the input directory, since the flow carries no authentication or origin check, can impersonate the legitimate data supplier, leading to its data being treated as the authoritative batch.

> Design evidence: It has no users, no login and no network access: the server's firewall blocks all inbound and outbound connections for the job's account.

**Mitigation:** Restrict input write access to one supplier group and accept only files whose signed manifest verifies.

**References:** CWE-290, CWE-306, CAPEC-151

### T11 - No proof of which run processed which file
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An insider who corrupts data and knows the log records only file names and row counts, with no run id or exit status, can deny causing the bad conversion, leading to untraceable accountability.

> Design evidence: Logs go to `/var/log/converter.log` and contain only file names and row counts.

**Mitigation:** Log run id, timestamps, input/output hashes, byte counts, exit status and job account per run.

**References:** CWE-778, CWE-117, CAPEC-93

### T12 - Log entries cannot be attributed to a genuine run
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

Any principal with write access to the log file, since entries record no authenticated origin or run identity, can insert records claiming a conversion happened, leading to a false audit trail.

> Design evidence: Logs go to `/var/log/converter.log` and contain only file names and row counts.

**Mitigation:** Emit signed, structured records carrying run id and job-account identity to a collector the job account cannot write to.

**References:** CWE-778, CWE-345, CAPEC-93

### T13 - File-name log injection forges log records
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An attacker controlling input file names, since the tool writes names into the log unsanitised, can embed newlines or escape sequences to forge records, leading to corrupted evidence of the run.

> Design evidence: Logs go to `/var/log/converter.log` and contain only file names and row counts.

**Mitigation:** Log only escaped basenames stripped of control characters and emit one structured JSON record per file.

**References:** CWE-117, CAPEC-93

### T14 - Converter log rewritten to hide data tampering
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An insider or compromised job account that can write converter.log, a plain file with no integrity protection, can delete or edit entries after a bad conversion, leading to loss of the only run record.

> Design evidence: Logs go to `/var/log/converter.log` and contain only file names and row counts.

**Mitigation:** Make the local file append-only (chattr +a, mode 0640) and ship records to a remote append-only collector.

**References:** CWE-778, CWE-732, CAPEC-93

### T15 - Log reveals dataset file names to other local users
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** low · **Severity:** medium

A local user with default /var/log read access, since no log file mode is specified, can read the log to learn which datasets were delivered, leading to disclosure of supply metadata.

> Design evidence: Logs go to `/var/log/converter.log` and contain only file names and row counts.

**Mitigation:** Create the log with mode 0640 owned by the job account and an admin-only group, and log basenames only.

**References:** CWE-532, CWE-732, CAPEC-122

### T16 - Plaintext log records observable on the logging path
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** low · **Severity:** medium

A local user able to read the shared log path, since records are appended in plaintext with no redaction of the file-name field, can observe dataset names and volumes as they are written, leading to disclosure of processing metadata.

> Design evidence: Logs go to `/var/log/converter.log` and contain only file names and row counts.

**Mitigation:** Write through the local syslog socket to a restricted file, keep the record minimal, and avoid supplier-identifying naming in logged fields.

**References:** CWE-532, CAPEC-122

### T17 - Raw CSV data exposed to other local users
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A local user on the shared build server, where no directory access control is stated, can read staged CSV files, leading to disclosure of the raw dataset including personal data.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Set the input directory to 0730 with supplier-write and job-account read only, and delete each file after successful conversion.

**References:** CWE-276, CWE-732, CAPEC-127

### T18 - Staged CSV modified in place at rest
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An insider with write access to the input directory, where staged CSV files are assumed to persist until processing, can edit a file in place before the run, leading to altered content entering the dataset.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Land files into write-once staging (chmod 0440 on delivery) and verify a delivery-time hash before conversion.

**References:** CWE-345, CWE-732, CAPEC-153

### T19 - Unowned crontab lets schedule changes be denied
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An insider who edits the schedule, since the cron entry has no stated owner or change history, can deny having skipped or altered a run, leading to unattributable gaps in the conversion history.

> Design evidence: run by cron on a single build server

**Mitigation:** Manage cron from configuration management with drift alerting and record the scheduler identity of each run centrally.

**References:** CWE-778, CWE-283, CAPEC-93

### T20 - Published Parquet modified after the run
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An insider with output-directory write access, where files land with ordinary job-account permissions and no sealing step, can replace a published Parquet file, leading to consumers acting on fabricated data.

> Design evidence: Output files are written with the permissions of the job account.

**Mitigation:** Publish by atomic rename into a job-owned directory with mode 0400 and record per-file SHA-256 for consumers to verify.

**References:** CWE-345, CWE-732, CAPEC-153

### T21 - Symlink or pre-created output path redirects converter writes
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** medium · **Severity:** medium

A local user who pre-creates output paths or symlinks, since the write path has no stated symlink or exclusivity check, can redirect the write to another location, leading to overwrite of unrelated files with job-account privileges.

> Design evidence: Output files are written with the permissions of the job account.

**Mitigation:** Open outputs with O_CREAT|O_EXCL|O_NOFOLLOW under a job-owned directory and verify the resolved path stays inside the output root.

**References:** CWE-59, CWE-367, CAPEC-27

### T22 - In-progress output files readable before publication
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A local user able to read the output directory, since partially written files inherit the job account's default mode, can read incomplete Parquet files mid-run, leading to partial dataset disclosure.

> Design evidence: Output files are written with the permissions of the job account.

**Mitigation:** Write to a mode-0600 staging directory and publish atomically with mode 0400 so incomplete files are never exposed.

**References:** CWE-276, CWE-377, CAPEC-127

### T23 - Special-file input stalls the nightly run
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A principal able to write the input directory, since no file-type or timeout control exists on the read, can substitute a FIFO or device file so the read blocks indefinitely, leading to the nightly run never completing.

> Design evidence: converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Accept only regular files (S_ISREG) with expected extensions, and bound each run with a timeout that fails and alerts.

**References:** CWE-400, CWE-367, CAPEC-130

### T24 - Input flood or oversized files exhaust build-server resources
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A principal able to write the input directory, with no file-count, size or duration limit, can drop very large or numerous CSVs so each run exhausts CPU, memory and disk, leading to missed conversions.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Enforce per-file size and row caps, a per-run file budget and a run timeout that rejects oversized inputs.

**References:** CWE-400, CWE-770, CAPEC-130

### T25 - Disk exhaustion mid-write leaves truncated output
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** medium · **Severity:** low

An attacker supplying oversized input, with no output size budget or free-space check stated, can exhaust the target filesystem mid-write, leading to truncated output files for consumers.

> Design evidence: Output files are written with the permissions of the job account.

**Mitigation:** Check free space before writing, cap output size per run, and write to a temp file that is only renamed on successful completion.

**References:** CWE-770, CWE-404

### T26 - Temporary and crash artefacts leak row data
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** medium · **Severity:** low

A local user in the same trust zone, since temp artefacts and crash dumps inherit job-account permissions or default umask, can read leftover files containing row data, leading to disclosure beyond the intended output.

> Design evidence: Output files are written with the permissions of the job account.

**Mitigation:** Convert in memory or in a private 0700 temp directory removed on exit, set umask 0077, and disable core dumps for the job account.

**References:** CWE-200, CWE-377, CAPEC-37

### T27 - Input files deleted or never delivered before the run
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** medium · **Severity:** low

A principal with write access to the input directory, with no documented delivery-completeness check, can delete or withhold CSVs so an empty or partial batch is converted, leading to unnoticed missing data.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Compare delivered files against a supplier manifest each run and fail with an alert on any missing file.

**References:** CWE-404, CAPEC-594

### T28 - Output directory fills and blocks future runs
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** medium · **Severity:** low

An attacker able to trigger repeated conversions, with no output quota or retention described, can fill the output filesystem so later runs fail, leading to loss of the nightly conversion.

> Design evidence: Output files are written with the permissions of the job account.

**Mitigation:** Apply a filesystem quota, prune verified outputs after a retention period, and alert when free space crosses a threshold.

**References:** CWE-770, CAPEC-130

### T29 - Unbounded log growth fills the /var filesystem
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** low · **Severity:** low

An attacker able to cause many long file-name entries, since no rotation or size cap is stated, can grow the log until /var is full, leading to failed logging and failed conversions.

> Design evidence: Logs go to `/var/log/converter.log` and contain only file names and row counts.

**Mitigation:** Configure logrotate with a hard size cap and short retention and truncate over-long file names per record.

**References:** CWE-770, CWE-400

### T30 - Log sink failure aborts the conversion run
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** medium · **Severity:** low

A local user able to fill or make the log path unwritable, since no logging-failure behaviour is specified, can cause conversion to abort or block, leading to skipped nightly runs.

> Design evidence: Logs go to `/var/log/converter.log` and contain only file names and row counts.

**Mitigation:** Log asynchronously with a bounded buffer, treat log-sink failure as a non-fatal alert rather than an abort, and monitor sink availability.

**References:** CWE-400, CWE-778

### T31 - Invocation arguments and environment exposed to local users
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** low · **Severity:** low

A local user able to read process listings, since the invocation is unencrypted with arguments and environment, can learn input and output paths plus job account details, leading to reconnaissance for later tampering.

> Design evidence: run by cron on a single build server

**Mitigation:** Pass configuration via a root-owned config file rather than argv/env, and hide process arguments where the platform allows it.

**References:** CWE-497, CWE-214, CAPEC-116

### T32 - Silently skipped scheduled run goes undetected
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** medium · **Severity:** low

An operator or attacker able to remove or misconfigure the cron entry, since no run-completion monitoring is described, can silently stop the conversion, leading to undetected data staleness.

> Design evidence: run by cron on a single build server

**Mitigation:** Create a dead-man's-switch alert when the expected nightly log record or output manifest is absent.

**References:** CWE-778, CWE-404

## Catalog gaps (OWASP pytm threat library)
46 high-severity catalog threats for these kinds of component do not appear to be addressed by the threats above (matched by shared CAPEC/CWE ids or title words). The catalog is generic: a gap is a prompt to ask whether the design is exposed, not a finding.

| Catalog id | Threat | Severity | Targets | CAPEC |
|---|---|---|---|---|
| AC14 | Catching exception throw/signal from privileged block | Very High | Process | 236 |
| AC17 | Session Hijacking - ServerSide | Very High | Server | 593 |
| AC18 | Session Hijacking - ClientSide | Very High | Process | 593 |
| AC21 | Cross Site Request Forgery | Very High | Process | 62 |
| AC24 | Use of hardcoded credentials | Very High | Dataflow | - |
| CR02 | Cross Site Tracing | Very High | Dataflow, Server | 107 |
| INP02 | Overflow Buffers | Very High | Process | 100 |
| INP07 | Buffer Manipulation | Very High | Process | 123 |
| INP38 | DOM-Based XSS | Very High | Process | 588 |
| INP39 | Reflected XSS | Very High | Process | 591 |
| INP40 | Stored XSS | Very High | Process | 592 |
| SC02 | XSS Targeting Non-Script Elements | Very High | Server | 18 |
| AA04 | Exploiting Trust in Client | High | Server | 22 |
| AC04 | XML Schema Poisoning | High | Dataflow | 146 |
| AC10 | Exploiting Incorrectly Configured SSL | High | Server | 217 |
| AC12 | Privilege Escalation | High | Process | 233 |
| AC15 | Schema Poisoning | High | Process | 271 |
| AC16 | Session Credential Falsification through Prediction | High | Server | 59 |
| AC19 | Reusing Session IDs (aka Session Replay) - ServerSide | High | Server | 60 |
| AC20 | Reusing Session IDs (aka Session Replay) - ClientSide | High | Process | 60 |
| AC23 | Credentials Disclosure | High | Dataflow | - |
| API01 | Exploit Test APIs | High | Process, Lambda | 121 |
| CR01 | Session Sidejacking | High | Dataflow, Server | 102 |
| CR03 | Dictionary-based Password Attack | High | Process, Server | 16 |
| CR06 | Communication Channel Manipulation | High | Dataflow | 216 |

*21 more in the JSON report.*
