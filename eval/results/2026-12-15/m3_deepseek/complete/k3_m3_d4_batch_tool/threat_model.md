# Threat model (STRIDE) - d4_batch_tool.md

## System summary
A nightly batch tool runs from cron on a single build server under a dedicated job account and converts CSV files from one local directory into Parquet files in another local directory. It has no users, no login, no network access (firewall-blocked for the job account), no database, no external service calls and no secrets. Output files inherit the job account's permissions and the only telemetry is a plaintext log at /var/log/converter.log containing file names and row counts. The realistic threat sources are a malicious or curious internal actor on the shared build server, a legitimate but negligent operator, a compromised upstream process that writes into the input directory, and an untrusted data supplier whose CSV content is parsed unvalidated. All threats are therefore local-privilege and data-integrity threats rather than network threats.

## Components
| Component | Kind | Trust zone |
|---|---|---|
| Cron scheduler | OS job scheduler (crontab entry that launches the nightly job) | build server host |
| Converter CLI | command-line batch converter (CSV to Parquet) | build server host / job account |
| Job account | OS service account the nightly job runs as | build server host |
| Input CSV directory | local filesystem directory holding source CSV files | local filesystem |
| Output Parquet directory | local filesystem directory holding converted Parquet files | local filesystem |
| Converter log | plaintext application log at /var/log/converter.log | local filesystem |

## Data flows
| From | To | Data | Protocol | Crosses boundary | Encrypted |
|---|---|---|---|---|---|
| Cron scheduler | Converter CLI | job invocation: executable path, arguments, environment | local process execution (cron) | yes | no |
| Input CSV directory | Converter CLI | CSV rows (business data) plus file names | local file read | yes | no |
| Converter CLI | Output Parquet directory | converted Parquet files | local file write | yes | no |
| Converter CLI | Converter log | file names and row counts | local file append | yes | no |

```mermaid
flowchart LR
  subgraph z0["build server host"]
    n0["Cron scheduler"]
    n2["Job account"]
  end
  subgraph z1["build server host / job account"]
    n1["Converter CLI"]
  end
  subgraph z2["local filesystem"]
    n3["Input CSV directory"]
    n4["Output Parquet directory"]
    n5["Converter log"]
  end
  n0 -.->|"job invocation: executable path, arguments, environment (local process execution cron)"| n1
  n3 -.->|"CSV rows business data plus file names (local file read)"| n1
  n1 -.->|"converted Parquet files (local file write)"| n4
  n1 -.->|"file names and row counts (local file append)"| n5
```

**Trust boundaries:** Build server host OS and other local accounts | job account / Converter CLI process; Untrusted input file content | Converter CLI parser; Converter CLI | downstream consumers of the Parquet output and of the log; Build/deployment supply chain | build server (binary and dependencies arrive from outside the job account's control)

## Assumptions
- Threat sources selected: malicious internal actor on the build server, negligent operator, compromised upstream process that writes into the input directory, and untrusted data supplier (CSV content). External network attackers are not modelled because the design states 'It has no users, no login and no network access'.
- The design names no external entity (no user, no partner, no third-party service); therefore Spoofing and Repudiation threats from external actors do not apply, except for the local substitutes modelled in T05 and T09.
- How CSV files reach the input directory (manual copy, an upstream job on the same host, removable media) is not described; the analysis assumes another local principal or process can write to that directory, which is what makes T01 and T07 reachable.
- How the converter binary and its dependencies are deployed and updated is not described; the supply chain is modelled only as a trust boundary and no threat is raised against the build pipeline itself.
- The design is silent on the sensitivity of the CSV content; impact ratings for information disclosure (T03, T11) assume business data that is not already public.
- Input CSV files are not stated to be deleted after conversion; residual retention of raw source files on the host is recorded here as a risk rather than as a threat, because no sentence in the design describes retention behaviour.
- Encryption is not described anywhere; every flow is a local filesystem read or write on a single host, so plaintext is assumed and no eavesdropping threat is raised for these local flows.
- The permissions and reach of the job account beyond writing output are not stated; T04 assumes the account can reach files outside the input and output directories, which is the normal case for a shared build server account.
- Converter CLI error output and crash traces (stderr, stack traces that might embed data rows) are not described; the statement that logs contain only file names and row counts is taken at face value.
- Cron scheduler: Information Disclosure does not apply (it handles no application data); Denial of Service against the cron daemon itself is a host-level concern outside the tool's scope and is not modelled; Repudiation of job execution is covered by T09 against the Converter log.
- Converter CLI: Spoofing of the process is covered by T05 on the invocation flow, Repudiation by T09 on the log, Information Disclosure by T03 on output permissions, and Tampering of its input by T01.
- Input CSV directory: Tampering is covered by T01 on the flow into the parser; Denial of Service by T07; Information Disclosure (raw files readable by other local accounts) is not raised because the design says nothing about directory permissions, so it is captured here instead.
- Output Parquet directory: Tampering is covered by T08 (concurrent/partial writes) and Denial of Service by T07 (filesystem exhaustion); no separate threat is raised for deletion of output files because no access control statement exists to contradict.
- No secrets, credentials, database or network services exist per the design, so threats requiring credential theft, SQL injection, service-to-service interception or cloud misconfiguration are out of scope.
- Reason not accepted for Cron scheduler -&gt; Converter CLI (Information Disclosure) (no sentence of the design backs it): The invocation carries only an executable path and its arguments for a job that handles no credentials, so there is no secret material on this flow that could be disclosed.
- Reason not accepted for Cron scheduler -&gt; Converter CLI (Denial of Service) (no sentence of the design backs it): The invocation is a local fork/exec by the cron daemon on the same host, with no network hop, queue, or remote caller that could be flooded or throttled; a run that does not happen at all is the scheduler availability threat T13.
- Reason not accepted for Input CSV directory -&gt; Converter CLI (Information Disclosure) (no sentence of the design backs it): The CSV read is a purely local file read and the firewall blocks every inbound and outbound connection for the job's account, so the rows never traverse a network segment where they could be intercepted; at-rest readability is captured on the Input CSV directory as T14.
- Reason not accepted for Input CSV directory -&gt; Converter CLI (Denial of Service) (no sentence of the design backs it): There is no network path or shared queue on this flow for a remote party to flood; resource exhaustion caused by an oversized or malformed input file is the converter availability threat T06.
- Reason not accepted for Converter CLI -&gt; Output Parquet directory (Information Disclosure) (no sentence of the design backs it): The write is a local file operation and the firewall blocks every inbound and outbound connection for the job's account, so Parquet data is never exposed in transit; readability of the written files is captured on the output directory as T03.
- Reason not accepted for Converter CLI -&gt; Output Parquet directory (Denial of Service) (no sentence of the design backs it): There is no network hop, queue, or remote consumer on this flow that could be flooded, and the one capacity pressure on the destination is already the output-directory availability threat T17.
- No threat identified for Converter CLI -&gt; Converter log (Information Disclosure): The log records only file names and row counts, so no CSV rows, credentials, or free-text error detail pass along this flow; the residual exposure of file names is T11. \[design: "Logs go to `/var/log/converter.log` and contain only file names and row counts."\]
- No threat identified for Converter CLI -&gt; Converter log (Denial of Service): The flow appends one short entry per processed file and the log holds only file names and row counts, a volume bounded by the number of input files, so this write path cannot itself fill the disk; unbounded log growth is T10. \[design: "Logs go to `/var/log/converter.log` and contain only file names and row counts."\]
- Reason not accepted for Cron scheduler (Spoofing) (no sentence of the design backs it): The scheduler is the host's cron daemon and the build server has no users, no login and no network access, so there is no remote interface or authenticated identity at the scheduler that could be impersonated; impersonation of the invocation itself is T05.
- Reason not accepted for Cron scheduler (Repudiation) (no sentence of the design backs it): Every run the scheduler starts leaves a record of the files it handled, because the log records file names and row counts, so a completed conversion cannot plausibly be denied.
- Reason not accepted for Cron scheduler (Information Disclosure) (no sentence of the design backs it): The scheduled entry holds only a local path and arguments for a tool that creates and reads no secrets, so the scheduler stores nothing confidential.
- Reason not accepted for Cron scheduler (Elevation of Privilege) (no sentence of the design backs it): The scheduler starts the job with the job account's rights and nothing more, and that account has no login and no network access, so the scheduler is not a route to higher privilege; acquiring the job account's rights is T04.
- Reason not accepted for Converter CLI (Spoofing) (no sentence of the design backs it): The converter is a batch process with no users, no login and no network listener, so it presents no identity that could be spoofed; substitution of the executable it runs is covered by T12.
- Reason not accepted for Converter CLI (Tampering) (no sentence of the design backs it): The tool keeps no persistent configuration or state to tamper with, and it uses no database, calls no services and holds no secrets; modification of the binary itself is covered by T12.
- No threat identified for Converter CLI (Repudiation): The converter has no interactive operator and logs the files and row counts it processed, so a completed run cannot be plausibly denied; the log's own integrity weakness is T09. \[design: "Logs go to `/var/log/converter.log` and contain only file names and row counts."\]
- Reason not accepted for Converter CLI (Information Disclosure) (no sentence of the design backs it): The process handles business CSVs and holds no credentials because the tool creates and reads no secrets, so there is no secret material in converter memory to disclose; CSV content exposure through the output is T03.
- Reason not accepted for Job account (Spoofing) (no sentence of the design backs it): The job account is a local OS identity whose credential the tool never presents, since it creates and reads no secrets and the firewall blocks every inbound and outbound connection for the account, so no remote system exists on which its identity could be spoofed.
- Reason not accepted for Job account (Tampering) (no sentence of the design backs it): The account holds no tool configuration or credential store to modify, because the tool uses no database, calls no services and creates or reads no secrets; writes the account makes are covered on the output and log elements.
- Reason not accepted for Job account (Repudiation) (no sentence of the design backs it): Activity under the account is recorded in the converter log, which holds the file names and row counts the run processed, so a conversion cannot be repudiated; the log's own integrity weakness is T09.
- Reason not accepted for Job account (Information Disclosure) (no sentence of the design backs it): The account stores no credentials because the tool does not create or read any secrets, and its only outputs are the Parquet files and log already covered by T03 and T11.
- No threat identified for Job account (Denial of Service): Nothing authenticates to the account, because cron launches the process locally and there are no users, no login and no network access, so there is no login or lockout path to deny it service; exhausting the host is T06. \[design: "It has no users, no login and no network access: the server's firewall blocks all inbound and outbound connections for the job's account."\]
- Reason not accepted for Input CSV directory (Tampering) (no sentence of the design backs it): The store is reachable only from the build server itself, since the firewall blocks all inbound and outbound connections for the job's account, so no remote party can alter the stored files; modification of CSV content on the read path is T01.
- No threat identified for Converter log (Tampering): The log receives only file names and row counts from the job account, so the only tampering routes are forged entries written through the log flow (T18) and edits that break accountability (T09). \[design: "Logs go to `/var/log/converter.log` and contain only file names and row counts."\]

## Checks by code
- Threat evidence found verbatim in the design: 18/18.
- STRIDE per element (Microsoft SDL, 2006): 17/40 applicable (element, category) cells have a threat, 5 more were explained away by the completeness pass.
  - without a threat: Cron scheduler (process) - Spoofing; Cron scheduler (process) - Repudiation; Cron scheduler (process) - Information Disclosure; Cron scheduler (process) - Elevation of Privilege; Converter CLI (process) - Spoofing; Converter CLI (process) - Tampering; Converter CLI (process) - Information Disclosure; Job account (process) - Spoofing; Job account (process) - Tampering; Job account (process) - Repudiation; Job account (process) - Information Disclosure; Input CSV directory (datastore) - Tampering; Cron scheduler -&gt; Converter CLI (flow) - Information Disclosure; Cron scheduler -&gt; Converter CLI (flow) - Denial of Service; Input CSV directory -&gt; Converter CLI (flow) - Information Disclosure; Input CSV directory -&gt; Converter CLI (flow) - Denial of Service; Converter CLI -&gt; Output Parquet directory (flow) - Information Disclosure; Converter CLI -&gt; Output Parquet directory (flow) - Denial of Service
- Structural rules (Threagile-style): 6/6 met.
- Reference ids found in the official CWE/CAPEC/ATLAS/ASVS 5.0 lists: 48/48.

## STRIDE coverage
Threats found per component and category (· = none). A row with no threats is not proof of safety: ask whether the analysis missed it.
| Component | S | T | R | I | D | E | Threats |
|---|---|---|---|---|---|---|---|
| Cron scheduler | · | 1 | · | · | 1 | · | 2 |
| Converter CLI | · | · | · | · | 1 | 1 | 2 |
| Job account | · | · | · | · | · | 1 | 1 |
| Input CSV directory | · | · | · | 1 | 1 | · | 2 |
| Output Parquet directory | · | 1 | · | 1 | 1 | · | 3 |
| Converter log | · | · | 1 | 1 | 1 | · | 3 |

## Threats
| ID | Risk (1-9) | Severity | STRIDE | Component | Title |
|---|---|---|---|---|---|
| T01 | 6 | high | Tampering | Input CSV directory -&gt; Converter CLI | Tampered CSV input is converted into trusted Parquet output |
| T02 | 6 | high | Elevation of Privilege | Converter CLI | Crafted CSV achieves code execution or arbitrary file write as the job account |
| T03 | 6 | high | Information Disclosure | Output Parquet directory | Converted Parquet files are readable by unrelated local accounts |
| T04 | 6 | high | Elevation of Privilege | Job account | Converter compromise inherits the job account's whole local privilege set |
| T05 | 3 | high | Tampering | Cron scheduler -&gt; Converter CLI | Cron entry or referenced executable can be replaced by any local writer |
| T06 | 6 | high | Tampering | Output Parquet directory | Converted Parquet files can be altered after the run with no integrity control |
| T07 | 3 | medium | Spoofing | Cron scheduler -&gt; Converter CLI | Attacker-substituted binary executed by cron as the job account |
| T08 | 4 | medium | Denial of Service | Converter CLI | Oversized or malformed CSV exhausts memory and stalls the shared build server |
| T09 | 4 | medium | Denial of Service | Input CSV directory | Figure-accumulating input directory fills the shared filesystem |
| T10 | 4 | medium | Tampering | Cron scheduler | Overlapping cron runs interleave writes and leave partial Parquet files |
| T11 | 4 | medium | Denial of Service | Cron scheduler | Single unmonitored cron entry can silently stop the nightly conversion |
| T12 | 4 | medium | Information Disclosure | Input CSV directory | Source CSVs left readable to other local accounts |
| T13 | 4 | medium | Tampering | Converter CLI -&gt; Output Parquet directory | Interrupted write leaves a truncated Parquet file under its final name |
| T14 | 4 | medium | Denial of Service | Output Parquet directory | Unbounded Parquet accumulation fills the build server filesystem |
| T15 | 4 | medium | Tampering | Converter CLI -&gt; Converter log | File names written verbatim into the log allow forged log lines |
| T16 | 2 | low | Repudiation | Converter log | Log forging and log deletion defeat the conversion audit trail |
| T17 | 2 | low | Denial of Service | Converter log | Unbounded log growth fills the log filesystem |
| T18 | 1 | low | Information Disclosure | Converter log | Processed file names in the world-readable log leak business context |

### T01 - Tampered CSV input is converted into trusted Parquet output
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** high

A local principal or upstream process with write access to the input directory can modify or replace CSV content before the nightly run, leading to corrupted or falsified records in the Parquet output that consumers treat as authoritative, negatively impacting the integrity of the converted dataset.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Have the converter verify a per-file checksum or detached signature published by the CSV producer before parsing (rejecting files without one), record the source digest in the log per file, and set the input directory to mode 0750 owned by the producing account with the converter holding read-only access.

**References:** CWE-345, CWE-20, CAPEC-153

### T02 - Crafted CSV achieves code execution or arbitrary file write as the job account
**STRIDE:** Elevation of Privilege · **Likelihood:** medium · **Impact:** high · **Severity:** high

A threat actor who can place a crafted CSV file in the input directory can exploit parsing or output-path handling in the converter to execute code or write outside the output directory, leading to code execution with the job account's privileges, negatively impacting the build server and every file that account can reach.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Parse with a maintained, memory-safe CSV/Parquet library; derive output names from an allow-list of characters and canonicalise the resolved path, aborting if it escapes the output directory; enforce a maximum file size and row count before parsing; run under a systemd unit with NoNewPrivileges=yes, ProtectSystem=strict, ProtectHome=yes, PrivateTmp=yes and ReadWritePaths limited to the output and log directories.

**References:** CWE-20, CWE-22, CWE-73, CWE-94, CAPEC-126

### T03 - Converted Parquet files are readable by unrelated local accounts
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

An unprivileged local account on the build server with read access to the output directory can read the converted Parquet files, because they are created with the job account's umask and no explicit restriction is stated, leading to disclosure of the converted business data, negatively impacting the confidentiality of the output dataset.

> Design evidence: Output files are written with the permissions of the job account.

**Mitigation:** Set umask 0077 in the converter before creating files and create the output directory mode 0700 owned by the job account; verify effective permissions after each write and fail the run if a file ends up group- or world-readable; publish results to consumers via an explicit group chmod step or a controlled copy rather than a shared directory.

**References:** CWE-732, CWE-276, CWE-200

### T04 - Converter compromise inherits the job account's whole local privilege set
**STRIDE:** Elevation of Privilege · **Likelihood:** medium · **Impact:** high · **Severity:** high

A threat actor who achieves code execution in the converter (see T02) can inherit every local file permission of the job account, because the design restricts only that account's network access and states no sandbox or least-privilege boundary, leading to reading or modifying unrelated files on the build server, negatively impacting the build server host.

> Design evidence: It has no users, no login and no network access: the server's firewall blocks all inbound and outbound connections for the job's account.

**Mitigation:** Run the job as a dedicated account whose only grants are read on the input directory and read/write on the output directory and log, enforced with filesystem ACLs (setfacl) as well as a systemd sandbox (ProtectSystem=strict, ReadWritePaths limited to those two directories, NoNewPrivileges=yes, SystemCallFilter=@system-service), and keep the account in no shared groups.

**References:** CWE-250, CWE-269, CAPEC-233

### T05 - Cron entry or referenced executable can be replaced by any local writer
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** high

The nightly run is defined by a crontab entry that names an executable path and arguments executed on the build server; the design states no ownership, fixed path, or integrity check on that entry, so a local account able to write the crontab or the script it points at can substitute its own program. That program then runs with the job account's rights and rewrites every Parquet output, making the substitution invisible to downstream consumers.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Pin the cron entry to an absolute path in a root-owned, non-writable directory; verify a hash of the executable before each run; restrict crontab and script permissions to root; prefer a root-owned systemd timer unit.

**References:** CWE-345, CWE-494, CWE-732

### T06 - Converted Parquet files can be altered after the run with no integrity control
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** high

Output lands in a plain local directory protected only by file permissions, with no signature, checksum, or manifest. Any account that can write there, or that can get a process running as the job account, can edit, replace, or add Parquet files that downstream consumers will treat as the product of the nightly conversion.

> Design evidence: Output files are written with the permissions of the job account.

**Mitigation:** Restrict the directory to the job account with 0700, mark written files read-only, and publish a signed per-run manifest of file names and hashes that consumers verify before loading.

**References:** CWE-345, CWE-732

### T07 - Attacker-substituted binary executed by cron as the job account
**STRIDE:** Spoofing · **Likelihood:** low · **Impact:** high · **Severity:** medium

A local actor with write access to the job account's crontab or to a directory resolved through the job's search path can substitute an attacker-controlled program for the converter that cron then invokes, leading to arbitrary code running as the job account at the next scheduled run, negatively impacting the build server and the converted data.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Invoke the converter by absolute path from a root-owned, non-group/world-writable location, set an empty PATH in the cron environment, restrict crontab write access to root, and have a wrapper verify a pinned SHA-256 of the binary before execution.

**References:** CWE-426, CWE-732, CWE-269

### T08 - Oversized or malformed CSV exhausts memory and stalls the shared build server
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A threat actor able to drop a very large or deeply malformed CSV into the input directory can force the converter to consume unbounded memory or disk while converting it, leading to the nightly run failing and co-located jobs on the shared build server being starved of resources, negatively impacting the conversion job and the build server.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Stream CSV records in bounded batches instead of loading a file whole, reject files above a configured size or row-count threshold before parsing, set MemoryMax and RuntimeMaxSec on the systemd unit, and check free space on the output filesystem before starting.

**References:** CWE-400, CWE-770, CAPEC-130

### T09 - Figure-accumulating input directory fills the shared filesystem
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A local actor with write access to the input directory can flood it with files or oversized content that the design never removes, leading to the filesystem filling on the shared build server and the converter being unable to write output, negatively impacting the nightly conversion.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Move processed inputs to an archive directory with a defined retention policy at the end of each successful run, apply a filesystem quota to the input and output directories, and alert when free space on either drops below a threshold.

**References:** CWE-400, CWE-770, CAPEC-130

### T10 - Overlapping cron runs interleave writes and leave partial Parquet files
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A negligent operator or a single run that overruns its window with no stated single-instance lock can let two converter executions overlap, leading to interleaved and partially overwritten Parquet files that downstream consumers read as complete, negatively impacting the integrity of the output dataset.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Wrap the invocation in flock on a lock file so a second run exits immediately, write each output to a temporary file and rename it into place only after a successful conversion, and exit non-zero so cron's MAILTO reports the failure.

**References:** CWE-362, CWE-667, CAPEC-26

### T11 - Single unmonitored cron entry can silently stop the nightly conversion
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

The conversion depends on one cron entry on one build server with no stated retry, overlap protection, or freshness monitoring. A reboot at the scheduled hour, a previous run still holding files, a stopped cron daemon, or a full filesystem means the job simply never runs, and downstream consumers keep reading yesterday's Parquet files with no signal that the data is stale.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Alert on missing output and enforce a maximum-age freshness check on the Parquet files; use a persistent timer with catch-up scheduling and a lock file against overlapping runs; record the last successful run.

**References:** CWE-754, CWE-693

### T12 - Source CSVs left readable to other local accounts
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

The design fixes the permissions of the converted output but says nothing about who may read the directory holding the source CSVs. The full business dataset therefore sits in a plain local directory where every account or process on the build server that can traverse it reads the raw data that the access control on the Parquet output was meant to protect.

> Design evidence: Output files are written with the permissions of the job account.

**Mitigation:** Set the input directory to 0700 owned by the job account (or stage inputs into a private staging directory) and add a startup check that fails the run if the directory is group- or world-readable.

**References:** CWE-732, CWE-276, CWE-200

### T13 - Interrupted write leaves a truncated Parquet file under its final name
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

The converter writes Parquet files straight into the destination directory and the design states no atomic-write, checksum, or post-write validation step. A crash, a full disk, or a kill mid-run leaves a partial file with the final name that downstream consumers cannot distinguish from a complete one, so they ingest a silently truncated dataset.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Write to a temporary file in the destination, fsync, validate the Parquet footer, then rename into place; publish a checksum or manifest per run and quarantine anything without one.

**References:** CWE-459, CWE-345

### T14 - Unbounded Parquet accumulation fills the build server filesystem
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

Every nightly run adds Parquet files to the same local directory and the design states no retention, rotation, or capacity check. The directory grows without limit until the filesystem fills, after which the conversion fails, the log can no longer be appended, and other workloads on the same build server are affected.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Apply a retention policy that prunes old releases, put the output on a quota-limited filesystem, and abort with an alert before the run if free space is below a threshold.

**References:** CWE-400, CWE-770

### T15 - File names written verbatim into the log allow forged log lines
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

The log records file names taken straight from the input directory and the design states no encoding or sanitising of those names. A file whose name contains newlines or control characters, which any account able to write the input directory can create, writes attacker-chosen extra lines into /var/log/converter.log, forging row counts or hiding which files were processed.

> Design evidence: Logs go to `/var/log/converter.log` and contain only file names and row counts.

**Mitigation:** Reject or escape newlines and control characters in input file names, and emit structured (JSON) log records in which the name is a single escaped field.

**References:** CWE-117

### T16 - Log forging and log deletion defeat the conversion audit trail
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** low · **Severity:** low

A local actor who can write to /var/log/converter.log, or who supplies an input file name containing newline characters that the converter writes verbatim, can forge or delete log lines, leading to the operator being unable to prove which files a run actually processed, negatively impacting the conversion audit trail.

> Design evidence: Logs go to `/var/log/converter.log` and contain only file names and row counts.

**Mitigation:** Escape newlines and control characters in file names before logging (or log a salted hash of the name), emit entries through journald/syslog with the application's own facility so the file is append-only for the job account, and include a per-run UUID plus start and end markers so missing or forged runs are detectable.

**References:** CWE-117, CWE-778, CAPEC-93

### T17 - Unbounded log growth fills the log filesystem
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** medium · **Severity:** low

A threat actor able to influence how many files appear in the input directory can grow /var/log/converter.log without a stated rotation limit, leading to the log filesystem filling and the next scheduled run failing, negatively impacting the nightly conversion.

> Design evidence: Logs go to `/var/log/converter.log` and contain only file names and row counts.

**Mitigation:** Configure logrotate for /var/log/converter.log with a size cap, a small retention count and compress, and have the converter stop logging and exit with an error once a configured maximum log size is reached.

**References:** CWE-400, CWE-770

### T18 - Processed file names in the world-readable log leak business context
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** low · **Severity:** low

A local account able to read /var/log/converter.log can learn the names of every file processed, leading to disclosure of business topics and the data-supply structure of the pipeline, negatively impacting the confidentiality of the file inventory.

> Design evidence: Logs go to `/var/log/converter.log` and contain only file names and row counts.

**Mitigation:** Restrict /var/log/converter.log to the job account and a dedicated log-reading group (mode 0640, directory 0750), and log a stable synthetic file identifier or salted hash instead of the raw file name.

**References:** CWE-532, CWE-200

## Catalog gaps (OWASP pytm threat library)
46 high-severity catalog threats for these kinds of component do not appear to be addressed by the threats above (matched by shared CAPEC/CWE ids or title words). The catalog is generic: a gap is a prompt to ask whether the design is exposed, not a finding.

| Catalog id | Threat | Severity | Targets | CAPEC |
|---|---|---|---|---|
| AC03 | Subverting Environment Variable Values | Very High | Process, Lambda | 13 |
| AC14 | Catching exception throw/signal from privileged block | Very High | Process | 236 |
| AC17 | Session Hijacking - ServerSide | Very High | Server | 593 |
| AC18 | Session Hijacking - ClientSide | Very High | Process | 593 |
| AC21 | Cross Site Request Forgery | Very High | Process | 62 |
| AC24 | Use of hardcoded credentials | Very High | Dataflow | - |
| INP02 | Overflow Buffers | Very High | Process | 100 |
| INP07 | Buffer Manipulation | Very High | Process | 123 |
| INP38 | DOM-Based XSS | Very High | Process | 588 |
| INP39 | Reflected XSS | Very High | Process | 591 |
| INP40 | Stored XSS | Very High | Process | 592 |
| SC02 | XSS Targeting Non-Script Elements | Very High | Server | 18 |
| AA03 | Exploitation of Trusted Credentials | High | Server | 21 |
| AA04 | Exploiting Trust in Client | High | Server | 22 |
| AC04 | XML Schema Poisoning | High | Dataflow | 146 |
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

*21 more in the JSON report.*
