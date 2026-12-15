# Threat model (STRIDE) - d4_batch_tool.md

## System summary
A minimal, non-interactive batch job: cron on a single build server runs a command-line tool that reads CSV files from one local directory and writes Parquet files to another using the job account's permissions. There are no users, no login, no network access (the host firewall blocks inbound and outbound for the job account), no database, no external services and no secrets; the tool logs only file names and row counts locally. Trust therefore rests entirely on host-level file permissions, job-account privilege and input provenance, and every remaining risk is a local-account or job-account risk.

## Components
| Component | Kind | Trust zone |
|---|---|---|
| Cron Scheduler | host OS scheduler (cron) | build server host OS |
| Converter Tool | command-line batch process | converter job account |
| Input CSV directory | local filesystem directory | build server filesystem |
| Output Parquet directory | local filesystem directory | build server filesystem |
| Converter Log | log file /var/log/converter.log | build server filesystem |
| Build Server Accounts | other local OS users/processes on the build server | build server host OS |

## Data flows
| From | To | Data | Protocol | Crosses boundary | Encrypted |
|---|---|---|---|---|---|
| Cron Scheduler | Converter Tool | job invocation, working directory and inherited environment (PATH, umask, locale) | process spawn | yes | unknown |
| Input CSV directory | Converter Tool | CSV rows to be converted (contents may be sensitive, integrity unverified) | local filesystem read | yes | unknown |
| Converter Tool | Output Parquet directory | converted Parquet data files | local filesystem write | yes | no |
| Converter Tool | Converter Log | file names and row counts | local filesystem append | yes | no |
| Build Server Accounts | Input CSV directory | CSV files placed for conversion | local filesystem write | yes | no |

```mermaid
flowchart LR
  subgraph z0["build server host OS"]
    n0["Cron Scheduler"]
    n5["Build Server Accounts"]
  end
  subgraph z1["converter job account"]
    n1["Converter Tool"]
  end
  subgraph z2["build server filesystem"]
    n2["Input CSV directory"]
    n3["Output Parquet directory"]
    n4["Converter Log"]
  end
  n0 -.->|"job invocation, working directory and inherited environment  (process spawn)"| n1
  n2 -.->|"CSV rows to be converted contents may be sensitive, integrit (local filesystem read)"| n1
  n1 -.->|"converted Parquet data files (local filesystem write)"| n3
  n1 -.->|"file names and row counts (local filesystem append)"| n4
  n5 -.->|"CSV files placed for conversion (local filesystem write)"| n2
```

**Trust boundaries:** host OS / cron scheduler context | converter job account execution context; build server other local accounts and processes | converter job account files (input, output, log); build server filesystem | corporate network (firewalled: no inbound or outbound for the job account)

## Assumptions
- The CSV content is business data that may be sensitive (the design never classifies it), so tampering/disclosure of input and output is treated as impactful.
- The build server is not dedicated: other local accounts or builds may exist on it, since the design only says 'a single build server' and never states exclusive ownership of the host.
- Because no network path exists to the job account, remote spoofing, TLS eavesdropping and network DoS are out of scope per the stated firewall control; confidentiality of files at rest is still a local-account risk.
- Log confidentiality of record data is not a finding (the design states only file names and row counts are logged); folders and dataset names are still metadata.
- The design is silent on umask/modes, filesystem ACLs, input provenance checks, retention/cleanup and where the tool code and crontab live, so those are treated as omissions rather than assumed good practice.
- The tool is assumed to parse CSV/Parquet with its own or third-party libraries, and the design does not state how malformed, oversized or non-regular input files are handled.
- Reason not accepted for Cron Scheduler (Spoofing) (no sentence of the design backs it): Cron is the local host OS scheduler invoked only on the build server; the design states the job account has no network access, so there is no remote scheduling interface or credential that an external party could spoof. Local tampering with cron configuration would be a tampering or elevation threat, not spoofing of the scheduler.
- No threat identified for Build Server Accounts (Spoofing): The design gives the converter no application users, login, or authentication, so there is no application-level identity of a build server account that could be impersonated; all local OS accounts are outside the tool's authentication model and file input is accepted without an asserted producer identity. \[design: "It has no users, no login and no network access: the server's firewall blocks all inbound and outbound connections for the job's account."\]

## Checks by code
- Threat evidence found verbatim in the design: 37/37.
- STRIDE per element (Microsoft SDL, 2006): 33/35 applicable (element, category) cells have a threat, 1 more were explained away by the completeness pass.
  - without a threat: Cron Scheduler (external) - Spoofing
- Structural rules (Threagile-style): 8/8 met.
- Reference ids found in the official CWE/CAPEC/ATLAS/ASVS 5.0 lists: 108/110.
  - not found (invented?): ASVS-1.11.1 (T14), ASVS-1.11.1 (T21)
- OWASP Top 10 for Agentic Applications, component Converter Tool: 0/2 relevant items have a threat.
  - no threat names: ASI02, ASI04 (a prompt to ask whether each applies here, not a finding)

## STRIDE coverage
Threats found per component and category (· = none). A row with no threats is not proof of safety: ask whether the analysis missed it.
| Component | S | T | R | I | D | E | Threats |
|---|---|---|---|---|---|---|---|
| Cron Scheduler | · | · | 1 | · | · | · | 1 |
| Converter Tool | 1 | 2 | 1 | 1 | 1 | 1 | 7 |
| Input CSV directory | · | 1 | · | 1 | 1 | · | 3 |
| Output Parquet directory | · | 1 | · | 1 | 1 | · | 3 |
| Converter Log | · | 1 | 1 | 1 | 1 | · | 4 |
| Build Server Accounts | · | · | 1 | · | · | · | 1 |

## Threats
| ID | Risk (1-9) | Severity | STRIDE | Component | Title |
|---|---|---|---|---|---|
| T01 | 6 | high | Information Disclosure | Output Parquet directory | Converted data readable by other local accounts through job-account file permissions |
| T02 | 6 | high | Tampering | Converter Tool | Hostile CSV exercises a parser weakness in the Converter Tool |
| T03 | 3 | medium | Tampering | Converter Tool | Substitution of Converter Tool code on the shared build server |
| T04 | 4 | medium | Spoofing | Input CSV directory -&gt; Converter Tool | Input substitution because staged files carry no provenance check |
| T05 | 4 | medium | Denial of Service | Converter Tool | Unbounded input or overlapping runs exhaust build-server resources |
| T06 | 4 | medium | Tampering | Output Parquet directory | Post-conversion modification of Parquet output by other local accounts |
| T07 | 4 | medium | Repudiation | Converter Log | Only file names and row counts are recorded, so misprocessing can be repudiated |
| T08 | 4 | medium | Repudiation | Converter Tool -&gt; Converter Log | Log entry forgery through attacker-controlled file names |
| T09 | 4 | medium | Tampering | Build Server Accounts -&gt; Input CSV directory | Unauthorised local accounts can write into the input staging directory |
| T10 | 3 | medium | Information Disclosure | Input CSV directory | Staged CSV batches readable by other accounts on the build server |
| T11 | 3 | medium | Information Disclosure | Converter Tool -&gt; Output Parquet directory | Parquet output written in clear into a directory other accounts can traverse |
| T12 | 4 | medium | Tampering | Input CSV directory -&gt; Converter Tool | Torn or in-flight input file converted as if complete |
| T13 | 3 | medium | Tampering | Converter Tool -&gt; Output Parquet directory | Symlink planted in the output directory redirects converter writes |
| T14 | 4 | medium | Information Disclosure | Converter Tool | Unfiltered column copying widens exposure of sensitive fields |
| T15 | 2 | medium | Information Disclosure | Build Server Accounts -&gt; Input CSV directory | Cross-producer disclosure through the shared staging directory |
| T16 | 2 | medium | Tampering | Cron Scheduler -&gt; Converter Tool | Scheduler-supplied working directory or environment redirects conversion paths |
| T17 | 4 | medium | Denial of Service | Converter Tool -&gt; Output Parquet directory | Output volume exhaustion from unbounded converted data |
| T18 | 4 | medium | Denial of Service | Converter Log | Unbounded converter log growth exhausts filesystem |
| T19 | 2 | low | Denial of Service | Converter Tool -&gt; Converter Log | Unrotated Converter Log growth fills the log filesystem |
| T20 | 2 | low | Denial of Service | Output Parquet directory | Unbounded output accumulation exhausts the output filesystem |
| T21 | 2 | low | Information Disclosure | Input CSV directory -&gt; Converter Tool | Over-broad file selection in the input directory publishes unintended files |
| T22 | 2 | low | Spoofing | Converter Tool | Manual invocation masquerades as the scheduled nightly run |
| T23 | 2 | low | Repudiation | Converter Tool | No record of the invoking account for out-of-band converter runs |
| T24 | 2 | low | Spoofing | Cron Scheduler -&gt; Converter Tool | Impostor converter launched via job definition or PATH manipulation |
| T25 | 2 | low | Information Disclosure | Cron Scheduler -&gt; Converter Tool | Inherited scheduler umask leaves output and log world-readable |
| T26 | 2 | low | Denial of Service | Cron Scheduler -&gt; Converter Tool | Overlapping scheduler invocations of the same nightly job |
| T27 | 2 | low | Repudiation | Cron Scheduler | No verifiable record that the scheduled nightly run occurred |
| T28 | 2 | low | Repudiation | Build Server Accounts | Input provenance is unattributable to a specific local account |
| T29 | 2 | low | Tampering | Converter Log | Converter Log entries can be altered or truncated by local accounts |
| T30 | 2 | low | Tampering | Converter Tool -&gt; Converter Log | Log path symlink redirects converter log writes |
| T31 | 2 | low | Elevation of Privilege | Converter Tool | Compromised converter run inherits the job account's filesystem rights |
| T32 | 2 | low | Denial of Service | Build Server Accounts -&gt; Input CSV directory | Staging volume exhaustion by a producer account |
| T33 | 2 | low | Tampering | Input CSV directory | Retained source files drift and lose reconciliation with produced output |
| T34 | 2 | low | Denial of Service | Input CSV directory | Accumulated processed inputs fill the staging filesystem |
| T35 | 2 | low | Denial of Service | Input CSV directory -&gt; Converter Tool | Non-regular file in the staging directory stalls the converter |
| T36 | 2 | low | Information Disclosure | Converter Tool -&gt; Converter Log | Log read access leaks processed file names and feed structure |
| T37 | 2 | low | Information Disclosure | Converter Log | Converter log readable by other local accounts |

### T01 - Converted data readable by other local accounts through job-account file permissions
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

A non-privileged local user with shell access to the shared build server can read the produced Parquet files because they are created with the job account's default permissions, leading to disclosure of the full converted dataset on the Output Parquet directory.

> Design evidence: Output files are written with the permissions of the job account.

**Mitigation:** Create the output directory mode 0700 owned by the job account, set umask 077 in the timer/cron unit, open output files with 0600, and verify ownership and mode of every produced Parquet file after each run.

**References:** CWE-732, CWE-552, CWE-276, CAPEC-127

### T02 - Hostile CSV exercises a parser weakness in the Converter Tool
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** high

A producer or local account with write access to the input path can place a crafted CSV that exercises a parser weakness, leading to corrupted output and possible code execution in the converter on the Converter Tool.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Validate schema, column count, encoding, maximum size and row count before parsing, use a current hardened CSV/Parquet library, and run conversion in a sandboxed unit with ProtectSystem=strict, no network and a read-only code mount; quarantine files that fail validation.

**References:** CWE-20, CWE-1284, CAPEC-17

### T03 - Substitution of Converter Tool code on the shared build server
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

An attacker with write access to the tool's install path on the multi-purpose build server can modify the tool's script or a dependency, leading to attacker logic executing with the job account's privileges at each nightly run on the Converter Tool.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Keep the tool and dependencies root-owned mode 0755 outside account-writable paths, pin dependency versions to hashes, and run a pre-execution hash-manifest check that aborts and alerts on divergence.

**References:** CWE-345, CWE-494, CAPEC-13

### T04 - Input substitution because staged files carry no provenance check
**STRIDE:** Spoofing · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A local account able to drop files into the input directory, with no checksum or producer signature on the files, can substitute a forged export that passes as the expected upstream batch, leading to fabricated data being published as legitimate output on the Input CSV directory -&gt; Converter Tool flow.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Require a producer-signed checksum or manifest verified against a key in a root-owned file, and reject files whose signature, owning UID or batch identifier does not match the approved producer.

**References:** CWE-345, CWE-354, CAPEC-13

### T05 - Unbounded input or overlapping runs exhaust build-server resources
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A producer or local account dropping an oversized CSV or a file-count spike, with no size limit or single-instance guard described, can exhaust disk, memory and CPU so the nightly run never finishes, leading to loss of that day's converted data on the Output Parquet directory.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Enforce maximum file size and row count, stream rows instead of loading whole files, take a flock lockfile so runs never overlap, cap total input bytes per run, and alert on free-space thresholds and incomplete runs.

**References:** CWE-400, CWE-770, CAPEC-130

### T06 - Post-conversion modification of Parquet output by other local accounts
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A local account with write access to the output path, where the design specifies no immutability or integrity control, can alter or replace finished Parquet files, leading to silently corrupted downstream data on the Output Parquet directory.

> Design evidence: Output files are written with the permissions of the job account.

**Mitigation:** Make the output directory mode 0700 owned by the job account, write to a temporary name and rename atomically, publish a per-file SHA-256 manifest, and have consumers verify the manifest before reading.

**References:** CWE-732, CWE-345, CAPEC-176

### T07 - Only file names and row counts are recorded, so misprocessing can be repudiated
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An operator or producer, after a bad or missing nightly conversion, can plausibly deny that a file was submitted or that output was wrong because the log holds only file names and row counts with no checksum, owner, size or outcome, leading to untraceable integrity disputes on the Converter Log.

> Design evidence: Logs go to `/var/log/converter.log` and contain only file names and row counts.

**Mitigation:** Record per file the full path, producing UID, size, input and output SHA-256, timestamps, exit status and rejection reason, plus one batch-level record proving the run completed or failed.

**References:** CWE-778, CWE-223, ASVS-16.4.2

### T08 - Log entry forgery through attacker-controlled file names
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A local account that can name an input file can embed newline or control characters in the filename so the converter writes forged extra log entries, leading to fabricated or hidden conversion records on the Converter Tool -&gt; Converter Log flow.

> Design evidence: Logs go to `/var/log/converter.log` and contain only file names and row counts.

**Mitigation:** Validate input filenames against a strict allowlist, escape or strip control characters before logging, emit structured records (journald or JSON) and alert on lines that do not match the schema.

**References:** CWE-117, CWE-150, CAPEC-93

### T09 - Unauthorised local accounts can write into the input staging directory
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

Any local account on the shared build server, where the design gives no permissions for the input directory, can write or overwrite files deposited for conversion, leading to unauthorised data entering the nightly output on the Build Server Accounts -&gt; Input CSV directory flow.

> Design evidence: converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Make the input directory mode 0730 owned by a dedicated drop group with write-only access for producers, and reject any queued file whose owning UID/GID is not on an allowlist.

**References:** CWE-732, CWE-276, CWE-863

### T10 - Staged CSV batches readable by other accounts on the build server
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** high · **Severity:** medium

A local user with read access to the staging directory, where at-rest protection and permissions are unspecified, can read the queued CSV batches before conversion, leading to disclosure of the raw business data on the Input CSV directory.

> Design evidence: converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Create the input directory mode 0700 owned by the job account, set a restrictive umask for producers, delete each source file immediately after successful conversion, and use volume-level encryption for the staging area.

**References:** CWE-732, CWE-311, CWE-552

### T11 - Parquet output written in clear into a directory other accounts can traverse
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** high · **Severity:** medium

A local user able to traverse the output path can read Parquet files as the converter writes them in clear with job-account permissions, leading to disclosure of the converted dataset on the Converter Tool -&gt; Output Parquet directory flow.

> Design evidence: Output files are written with the permissions of the job account.

**Mitigation:** Write into a mode 0700 staging subdirectory, create each file with mode 0600 at open time, move into place atomically, and encrypt the output volume where the data is sensitive.

**References:** CWE-732, CWE-311, CWE-377

### T12 - Torn or in-flight input file converted as if complete
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A producer whose upload is still in progress, with no atomic-publish convention described, can leave a partially written file that the nightly run reads, leading to silently truncated or inconsistent Parquet output on the Input CSV directory -&gt; Converter Tool flow.

> Design evidence: converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Require producers to write to a .part/hidden name and rename on completion, have the converter skip files modified within a settle window and files without the expected final extension, and verify a trailing row count or checksum before publishing.

**References:** CWE-362, CWE-367, CAPEC-26

### T13 - Symlink planted in the output directory redirects converter writes
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

A local account able to pre-create a symlink at the next expected output filename can redirect the converter's write, which runs with the job account's rights, leading to arbitrary file overwrite outside the output directory on the Converter Tool -&gt; Output Parquet directory flow.

> Design evidence: Output files are written with the permissions of the job account.

**Mitigation:** Open output files with O_CREAT|O_EXCL|O_NOFOLLOW and a random suffix, refuse to write if the target exists or is not a regular file, and keep the output directory mode 0700 so other accounts cannot pre-create entries.

**References:** CWE-59, CWE-367, CAPEC-27

### T14 - Unfiltered column copying widens exposure of sensitive fields
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

The converter, copying every column of every queued file with no filtering or classification, can propagate sensitive fields that downstream consumers never need, leading to wider disclosure of sensitive data than the conversion task requires on the Converter Tool.

> Design evidence: converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Define an explicit output schema per feed and copy only approved columns, drop or hash fields not needed downstream, and record which columns were emitted so the data minimisation is auditable.

**References:** CWE-359, CWE-213, ASVS-1.11.1

### T15 - Cross-producer disclosure through the shared staging directory
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** medium · **Severity:** medium

A producer account writing into a shared staging directory can also read files other producers left there, where permissions are unspecified, leading to disclosure of another team's data feed on the Build Server Accounts -&gt; Input CSV directory flow.

> Design evidence: converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Give each producer a separate write-only drop directory (mode 0730, group write, no read for others) merged by the converter, or accept files only through a proxy account that removes producer access after upload.

**References:** CWE-732, CWE-552, ASVS-1.2.3

### T16 - Scheduler-supplied working directory or environment redirects conversion paths
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** medium · **Severity:** medium

An attacker able to influence the scheduler's starting directory or environment, where the design pins neither absolute input/output paths nor a sanitized environment, can make the tool read or write a different directory, leading to conversion of unintended files on the Cron Scheduler -&gt; Converter Tool flow.

> Design evidence: run by cron on a single build server

**Mitigation:** Pass absolute, hard-coded input, output and log paths as arguments from the scheduler, set a fixed WorkingDirectory and a minimal PATH in the unit, and make the tool reject any path that is not the configured absolute path.

**References:** CWE-426, CWE-807, CAPEC-13

### T17 - Output volume exhaustion from unbounded converted data
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An attacker able to drop large or numerous CSV files can cause the converter to emit far more Parquet data than the volume can hold, leading to failed writes and a corrupt output set on the Converter Tool -&gt; Output Parquet directory flow.

> Design evidence: Output files are written with the permissions of the job account.

**Mitigation:** Bound output size per file and per run, check free space against an estimate before writing, fail the run cleanly rather than partially, and alert on output-volume capacity thresholds.

**References:** CWE-400, CWE-770, CAPEC-130

### T18 - Unbounded converter log growth exhausts filesystem
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

The design appends to /var/log/converter.log without stating any rotation, size limit, or retention control. A local user who can place many CSV files in the input directory, or a runaway conversion job, can cause the log to grow until the filesystem containing /var/log is full, preventing the converter from writing output and potentially disrupting other host processes.

> Design evidence: Logs go to `/var/log/converter.log` and contain only file names and row counts.

**Mitigation:** Configure logrotate or size-based rotation for /var/log/converter.log with retention limits; monitor free space on the log filesystem; cap per-run log entries or aggregate counts; ensure log write failures do not block conversion.

**References:** CWE-400, CWE-770, CWE-779

### T19 - Unrotated Converter Log growth fills the log filesystem
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** medium · **Severity:** low

A run that discovers many input files, with no rotation or size limit described for `/var/log/converter.log`, can grow the log until the filesystem fills, leading to failed conversions and lost logs on the Converter Tool -&gt; Converter Log flow.

> Design evidence: Logs go to `/var/log/converter.log` and contain only file names and row counts.

**Mitigation:** Manage the log with logrotate (size cap, rotation and retention) or send it to journald with SystemMaxUse limits, and count lines per run so a runaway log is detected early.

**References:** CWE-400, CWE-770, CWE-779

### T20 - Unbounded output accumulation exhausts the output filesystem
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** medium · **Severity:** low

An operator or local account, where no retention or cleanup policy for produced Parquet files is described, can let the output directory grow without bound, leading to disk exhaustion that stops future nightly conversions on the Output Parquet directory.

> Design evidence: Output files are written with the permissions of the job account.

**Mitigation:** Define and automate a retention policy for the output directory (or have consumers move files off-host), monitor free space with an alert threshold, and fail the run before the filesystem is full.

**References:** CWE-400, CWE-770

### T21 - Over-broad file selection in the input directory publishes unintended files
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** medium · **Severity:** low

A local account that places extra files in the staging directory, where the design states no filename filter or allowlist, can have unrelated files swept into the conversion, leading to unintended data being published on the Input CSV directory -&gt; Converter Tool flow.

> Design evidence: converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Convert only files matching an explicit extension and naming pattern, require an accompanying manifest, and quarantine unmatched files instead of converting them.

**References:** CWE-1284, CWE-213, ASVS-1.11.1

### T22 - Manual invocation masquerades as the scheduled nightly run
**STRIDE:** Spoofing · **Likelihood:** low · **Impact:** medium · **Severity:** low

A local account with execute access to the tool, in a design with no login, caller verification or run token, can invoke it manually to produce Parquet files that are indistinguishable from the scheduled nightly output, leading to forged published data on the Converter Tool.

> Design evidence: It has no users, no login and no network access: the server's firewall blocks all inbound and outbound connections for the job's account.

**Mitigation:** Restrict execute permission on the tool to the job account, require a per-run token or manifest written by the scheduler and validated by the tool, and tag output files with the run identifier so unscheduled runs are detectable.

**References:** CWE-306, CWE-863, CAPEC-1

### T23 - No record of the invoking account for out-of-band converter runs
**STRIDE:** Repudiation · **Likelihood:** low · **Impact:** medium · **Severity:** low

An operator who runs the tool by hand, where nothing is recorded about the invoking account, can later deny having produced a given output set, leading to unattributable conversions on the Converter Tool.

> Design evidence: It has no users, no login and no network access: the server's firewall blocks all inbound and outbound connections for the job's account.

**Mitigation:** Log the invoking UID, parent process and scheduler unit for every run, reject manual runs unless an explicit operator flag plus UID check is present, and make each output reference its run record.

**References:** CWE-778, CWE-306, ASVS-16.4.2

### T24 - Impostor converter launched via job definition or PATH manipulation
**STRIDE:** Spoofing · **Likelihood:** low · **Impact:** medium · **Severity:** low

An attacker able to write an earlier directory in the job's PATH or edit the crontab, where neither absolute tool path nor root-owned job definition is described, can make the scheduler launch a substituted command, leading to attacker code running as the job account on the Cron Scheduler -&gt; Converter Tool flow.

> Design evidence: run by cron on a single build server

**Mitigation:** Invoke the tool by absolute path with a fixed minimal PATH and no inherited environment, keep the crontab or systemd unit root-owned, and alert on changes to the job definition or tool directory.

**References:** CWE-345, CWE-426, CAPEC-13

### T25 - Inherited scheduler umask leaves output and log world-readable
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** medium · **Severity:** low

The scheduler's inherited process defaults, where the design sets no umask for the job, can cause the tool to create output and log files readable by other local accounts, leading to disclosure of converted data on the Cron Scheduler -&gt; Converter Tool flow.

> Design evidence: Output files are written with the permissions of the job account.

**Mitigation:** Set UMask=0077 in the systemd unit (or umask 077 in the cron wrapper) and have the tool create files with explicit restrictive modes instead of relying on the inherited default.

**References:** CWE-276, CWE-732, ASVS-13.2.3

### T26 - Overlapping scheduler invocations of the same nightly job
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** medium · **Severity:** low

A slow or large nightly batch, with no lock or overlap guard in the design, can let a second scheduled invocation start while the first still runs, leading to duplicated or interleaved writes on the Cron Scheduler -&gt; Converter Tool flow.

> Design evidence: run by cron on a single build server

**Mitigation:** Serialize runs with a flock-based lockfile the tool acquires at start, add a timeout so a stuck run is killed, and alert when a scheduled start finds the previous run still active.

**References:** CWE-362, CWE-400, CAPEC-26

### T27 - No verifiable record that the scheduled nightly run occurred
**STRIDE:** Repudiation · **Likelihood:** low · **Impact:** medium · **Severity:** low

An operator or local account, where the design describes no per-run execution record from the scheduler, can deny that the nightly job ran or claim it ran when it did not, leading to undetected gaps in converted data on the Cron Scheduler.

> Design evidence: run by cron on a single build server

**Mitigation:** Use a systemd timer and capture start/stop results in the journal, emit an explicit success record with row totals, and alert when no completion record exists for the expected nightly window.

**References:** CWE-778, CWE-223, ASVS-16.4.2

### T28 - Input provenance is unattributable to a specific local account
**STRIDE:** Repudiation · **Likelihood:** low · **Impact:** medium · **Severity:** low

A local account that deposited a batch, where files carry no producer identity, can deny being the source of the data that was converted, leading to unattributable integrity incidents on the Build Server Accounts.

> Design evidence: converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Require one dedicated drop account per producer or a signed manifest, and log the resolved producing UID/GID and signature identity for every input file so provenance is attributable.

**References:** CWE-778, CWE-345, ASVS-16.4.2

### T29 - Converter Log entries can be altered or truncated by local accounts
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** medium · **Severity:** low

A local account or a compromised converter run, with write access to `/var/log/converter.log` for which no permission or integrity control is described, can rewrite or truncate entries, leading to loss of the only evidence of which files were converted on the Converter Log.

> Design evidence: Logs go to `/var/log/converter.log` and contain only file names and row counts.

**Mitigation:** Create the log mode 0600 owned by root or the job account, log through journald or rsyslog with append-only protection, forward entries to a host the build server cannot rewrite, and alert on rotation gaps or size rollback.

**References:** CWE-117, CWE-732, CWE-778

### T30 - Log path symlink redirects converter log writes
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** medium · **Severity:** low

A local account able to pre-create a symlink or file at the log's path, where the design doesn't fix ownership of `/var/log/converter.log`, can redirect the tool's appends into another file, leading to corrupted or misleading records on the Converter Tool -&gt; Converter Log flow.

> Design evidence: Logs go to `/var/log/converter.log` and contain only file names and row counts.

**Mitigation:** Pre-create the log root-owned mode 0600, open it with O_APPEND|O_NOFOLLOW, refuse to log if the path is not a regular file owned by the expected account, and prefer logging to the journal instead of a path the job can be tricked into opening.

**References:** CWE-59, CWE-367, CAPEC-27

### T31 - Compromised converter run inherits the job account's filesystem rights
**STRIDE:** Elevation of Privilege · **Likelihood:** low · **Impact:** medium · **Severity:** low

An attacker who gains code execution in the converter via a hostile CSV or modified dependency inherits the job account's file rights and can read all staged inputs and overwrite historical output, leading to broad data compromise on the Converter Tool.

> Design evidence: Output files are written with the permissions of the job account.

**Mitigation:** Run the tool under a dedicated no-shell, no-home account with ReadWritePaths limited to its input, output and log paths, drop all capabilities, apply a seccomp/AppArmor profile and forbid sudo.

**References:** CWE-250, CWE-269, CAPEC-122

### T32 - Staging volume exhaustion by a producer account
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** medium · **Severity:** low

A local account that fills the staging directory with junk or oversized files, with no quota described, can exhaust the filesystem the converter also writes to, leading to failed nightly runs on the Build Server Accounts -&gt; Input CSV directory flow.

> Design evidence: converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Put the staging directory on a separate filesystem or quota-limited volume, cap per-producer bytes, and monitor free space with an alert before the intake volume fills.

**References:** CWE-400, CWE-770, CAPEC-130

### T33 - Retained source files drift and lose reconciliation with produced output
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** medium · **Severity:** low

A producer or local account that keeps source files in place after conversion, where no cleanup is described, can later modify a retained CSV so it no longer matches the Parquet derived from it, leading to unreconcilable source-to-output drift on the Input CSV directory.

> Design evidence: converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Remove or archive each source file atomically after successful conversion, retain an immutable archive of the input hashes, and reconcile output against recorded input checksums rather than the live directory.

**References:** CWE-345, CWE-778, ASVS-16.2.1

### T34 - Accumulated processed inputs fill the staging filesystem
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** medium · **Severity:** low

An operator or producer, where nothing in the design says sources are deleted after conversion, can let the directory accumulate files until the staging filesystem is full, leading to skipped nightly conversions on the Input CSV directory.

> Design evidence: converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Delete or move each source file immediately after successful conversion, apply a time-based sweeper for stale files, and alert on the staging directory's file count and free-space trend.

**References:** CWE-400, CWE-770

### T35 - Non-regular file in the staging directory stalls the converter
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** medium · **Severity:** low

A local account able to create a FIFO or device node in the staging directory, where the design does not require regular files, can block the converter's open or read call indefinitely, leading to a hung nightly job on the Input CSV directory -&gt; Converter Tool flow.

> Design evidence: converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Open inputs with O_NONBLOCK and stat each entry first, skipping anything that is not a regular file owned by an allowlisted account, and impose a per-file read timeout so a stalled read fails the run cleanly.

**References:** CWE-67, CWE-400, CAPEC-25

### T36 - Log read access leaks processed file names and feed structure
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** low · **Severity:** low

A local account with read access to the log, where its permissions are unspecified, can learn which files and data sets the job handles from the logged file names, leading to reconnaissance of the data processing estate on the Converter Tool -&gt; Converter Log flow.

> Design evidence: Logs go to `/var/log/converter.log` and contain only file names and row counts.

**Mitigation:** Restrict the log to mode 0600 owned by root or the job account, and avoid logging full paths that disclose directory structure or feed names beyond what operators need.

**References:** CWE-532, CWE-200, CWE-732

### T37 - Converter log readable by other local accounts
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** low · **Severity:** low

The design places converter log output at /var/log/converter.log and does not state restrictive file permissions or log access controls. Other local OS users or processes on the build server could read the log and learn which CSV files were processed and their row counts, exposing dataset names and processing volumes that can inform further attacks or leak business metadata.

> Design evidence: Logs go to `/var/log/converter.log` and contain only file names and row counts.

**Mitigation:** Create the log with mode 0600 owned by the job account; restrict /var/log/converter.log via a dedicated log directory with group/other access removed; avoid recording sensitive file names or hash them; use a log rotation policy that preserves permissions.

**References:** CWE-532, CWE-200, CWE-732

## Catalog gaps (OWASP pytm threat library)
47 high-severity catalog threats for these kinds of component do not appear to be addressed by the threats above (matched by shared CAPEC/CWE ids or title words). The catalog is generic: a gap is a prompt to ask whether the design is exposed, not a finding.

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

*22 more in the JSON report.*
