# Threat model (STRIDE) - d4_batch_tool.md

## System summary
A cron-driven command-line "Nightly data converter" on a single shared build server converts CSV files from one local directory into Parquet files in another local directory. It has no users, no login, no network access (the firewall blocks all inbound and outbound connections), no database, no calls to other services and no secrets. Outputs inherit the job account's permissions; the only record is /var/log/converter.log containing file names and row counts. The attack surface is therefore entirely local: untrusted input files, a shared host with other accounts and other cron jobs, an unauthenticated scheduler, unstated file permissions and unstated log rotation. Network-borne and cloud-provider threats are out of scope by the stated design.

## Components
| Component | Kind | Trust zone |
|---|---|---|
| Data Conversion Tool | CLI batch job | job account on shared build server |
| CSV Input Directory | filesystem directory | shared build server filesystem (producer/untrusted local accounts) |
| Parquet Output Directory | filesystem directory | shared build server filesystem (job account) |
| Converter Audit Log | log file | shared build server host /var/log |
| Build Server Scheduler | cron scheduler | shared build server host (outside the job account's control) |

## Data flows
| From | To | Data | Protocol | Crosses boundary | Encrypted |
|---|---|---|---|---|---|
| CSV Input Directory | Data Conversion Tool | CSV rows (full record contents, potentially sensitive business data), file names, row counts | local filesystem read | yes | no |
| Data Conversion Tool | Parquet Output Directory | converted Parquet records (full row contents) and batch file names | local filesystem write | yes | no |
| Data Conversion Tool | Converter Audit Log | file names and row counts of processed files | local filesystem append to /var/log/converter.log | yes | no |
| Build Server Scheduler | Data Conversion Tool | cron schedule, command/script path and inherited environment; job stdout/stderr back to cron | cron invocation | yes | no |

```mermaid
flowchart LR
  subgraph z0["job account on shared build server"]
    n0["Data Conversion Tool"]
  end
  subgraph z1["shared build server filesystem producer/untrusted local acco"]
    n1["CSV Input Directory"]
  end
  subgraph z2["shared build server filesystem job account"]
    n2["Parquet Output Directory"]
  end
  subgraph z3["shared build server host /var/log"]
    n3["Converter Audit Log"]
  end
  subgraph z4["shared build server host outside the job accounts control"]
    n4["Build Server Scheduler"]
  end
  n1 -.->|"CSV rows full record contents, potentially sensitive busines (local filesystem read)"| n0
  n0 -.->|"converted Parquet records full row contents and batch file n (local filesystem write)"| n2
  n0 -.->|"file names and row counts of processed files (local filesystem append to /var/log/converter.log)"| n3
  n4 -.->|"cron schedule, command/script path and inherited environment (cron invocation)"| n0
```

**Trust boundaries:** CSV producer / untrusted local accounts | job account (Data Conversion Tool); job account (Data Conversion Tool) | shared build server host and other local accounts; conversion job | downstream consumers of the Parquet output; Build Server Scheduler (cron) | Data Conversion Tool

## Assumptions
- The CSV files are written to the input directory by another team, process or local account on the same build server and their integrity is not vouched for by any signature, manifest or hash (the design only says 'CSV files from a local directory').
- Because the design states the job account has no network access and the firewall blocks all inbound and outbound connections, remote eavesdropping, remote spoofing of an authenticated caller and remote denial of service against the Data Conversion Tool, CSV Input Directory, Parquet Output Directory and Converter Audit Log are ruled out: those components are not network-reachable, so their remaining surface is local only.
- The build server is shared: other accounts and other cron jobs run on it, so 'a local account' is a realistic attacker. If the host were single-tenant with root-only login, likelihood for the local tampering, spoofing and privilege-escalation threats would drop.
- The converter has no input validation, no schema allow-list, no digest verification and no output atomicity: the design only says it 'converts', so these controls are treated as absent rather than assumed.
- The CSV row contents are potentially sensitive business data; the design gives no data classification, and logging only file names and row counts implies the job treats the contents as out of scope for protection.
- Permissions on the input directory, the output directory and /var/log/converter.log are not stated beyond 'the permissions of the job account', so default-umask exposure is treated as possible; Spoofing and Repudiation are not required on the three datastores (a data store has no identity of its own) and are covered instead on the process and flows.
- No application-level integrity protection, log rotation policy or retention for the Parquet output directory is described anywhere in the design.
- The presence of unmanaged stdout/stderr and cron mail is inferred from the design saying only where logs go and that the log 'contain\[s\] only file names and row counts', implying no other output channel is controlled.
- All flows are local filesystem reads/writes and a local cron invocation with no encryption stated or expected anywhere, so 'encrypted' is recorded as 'no' rather than 'unknown'.
- No database, queue, container runtime, cloud provider, language model or AI agent is in scope ('does not use a database, does not call other services'), so OWASP LLM and Agentic (ASI) items do not apply to any threat here.
- The document was checked line by line and contains no embedded instruction attempting to influence this analysis.

## Checks by code
- Threat evidence found verbatim in the design: 32/32.
- STRIDE per element (Microsoft SDL, 2006): 30/30 applicable (element, category) cells have a threat.
- Structural rules (Threagile-style): 10/10 met.
- Reference ids found in the official CWE/CAPEC/ATLAS/ASVS 5.0 lists: 90/90.
- OWASP Top 10 for Agentic Applications, component Data Conversion Tool: 0/2 relevant items have a threat.
  - no threat names: ASI02, ASI04 (a prompt to ask whether each applies here, not a finding)

## STRIDE coverage
Threats found per component and category (· = none). A row with no threats is not proof of safety: ask whether the analysis missed it.
| Component | S | T | R | I | D | E | Threats |
|---|---|---|---|---|---|---|---|
| Data Conversion Tool | 1 | 1 | 1 | 1 | 1 | 1 | 6 |
| CSV Input Directory | · | 1 | · | 1 | 1 | · | 3 |
| Parquet Output Directory | · | 1 | · | 1 | 1 | · | 3 |
| Converter Audit Log | · | 1 | 1 | 1 | 1 | · | 4 |
| Build Server Scheduler | 1 | · | 1 | · | · | · | 2 |

## Threats
| ID | Risk (1-9) | Severity | STRIDE | Component | Title |
|---|---|---|---|---|---|
| T01 | 9 | high | Tampering | CSV Input Directory | Unverified CSV input poisons the converted Parquet batch |
| T02 | 6 | high | Information Disclosure | Parquet Output Directory | Parquet copies of source rows readable by other local accounts |
| T03 | 6 | high | Spoofing | Build Server Scheduler | Cron entry or script path substitution impersonates the nightly job |
| T04 | 6 | high | Spoofing | CSV Input Directory -&gt; Data Conversion Tool | Impersonated producer drops fabricated CSV into the input flow |
| T05 | 6 | high | Information Disclosure | CSV Input Directory | Raw source CSV in the drop directory readable by other local accounts |
| T06 | 6 | high | Tampering | Data Conversion Tool -&gt; Parquet Output Directory | Parquet batch altered or redirected on the shared filesystem write path |
| T07 | 3 | medium | Tampering | Data Conversion Tool | Symlink planted at the output path redirects the Parquet write |
| T08 | 3 | medium | Elevation of Privilege | Data Conversion Tool | Crafted CSV value or file name executes code as the job account |
| T09 | 3 | medium | Tampering | Parquet Output Directory | Published Parquet batch replaced or deleted with no digest to detect it |
| T10 | 3 | medium | Spoofing | Data Conversion Tool | Manual invocation of the converter impersonates the scheduled nightly run |
| T11 | 6 | medium | Denial of Service | Data Conversion Tool | Oversized or expanding CSV exhausts disk or memory in the nightly window |
| T12 | 4 | medium | Tampering | CSV Input Directory -&gt; Data Conversion Tool | CSV modified between acceptance and read produces mixed input |
| T13 | 4 | medium | Denial of Service | CSV Input Directory -&gt; Data Conversion Tool | Special or still-growing file blocks the input read |
| T14 | 4 | medium | Repudiation | Data Conversion Tool -&gt; Converter Audit Log | Digest-free mutable run log cannot prove what was processed |
| T15 | 4 | medium | Tampering | Data Conversion Tool -&gt; Converter Audit Log | Log injection through crafted input file names forges audit entries |
| T16 | 4 | medium | Denial of Service | Data Conversion Tool -&gt; Converter Audit Log | Unbounded audit log growth fills the /var/log filesystem |
| T17 | 4 | medium | Tampering | Converter Audit Log | Audit log entries inserted or truncated directly in the log file |
| T18 | 4 | medium | Tampering | Build Server Scheduler -&gt; Data Conversion Tool | Duplicate invocation interleaves concurrent writes to the same batch |
| T19 | 3 | medium | Denial of Service | Build Server Scheduler -&gt; Data Conversion Tool | Scheduled invocation removed or disabled with no missed-run alert |
| T20 | 4 | medium | Denial of Service | Data Conversion Tool -&gt; Parquet Output Directory | Full disk mid-write leaves a truncated batch that looks valid |
| T21 | 4 | medium | Denial of Service | Parquet Output Directory | No retention on the output directory exhausts the partition |
| T22 | 4 | medium | Denial of Service | CSV Input Directory | Undrained input directory fills the filesystem and stalls the run |
| T23 | 4 | medium | Repudiation | Data Conversion Tool | Conversion runs cannot be attributed to a specific invocation |
| T24 | 4 | medium | Repudiation | Build Server Scheduler | No record of cron dispatch, schedule changes or missed runs |
| T25 | 4 | low | Information Disclosure | CSV Input Directory -&gt; Data Conversion Tool | Every input column is copied into the output with no allow-list |
| T26 | 4 | low | Information Disclosure | Data Conversion Tool -&gt; Parquet Output Directory | Unclassified Parquet copies can be propagated without protection |
| T27 | 2 | low | Information Disclosure | Data Conversion Tool -&gt; Converter Audit Log | Verbatim file names in the audit log expose dataset identifiers |
| T28 | 4 | low | Information Disclosure | Data Conversion Tool | Error output and cron mail leak row content outside the audit log |
| T29 | 4 | low | Information Disclosure | Build Server Scheduler -&gt; Data Conversion Tool | Cron mail delivery exposes job output to other local accounts |
| T30 | 2 | low | Repudiation | Converter Audit Log | Rotation and deletion destroy the conversion history needed for disputes |
| T31 | 4 | low | Denial of Service | Converter Audit Log | Audit writes silently fail and runs go unrecorded |
| T32 | 2 | low | Information Disclosure | Converter Audit Log | World-readable log discloses the conversion inventory |

### T01 - Unverified CSV input poisons the converted Parquet batch
**STRIDE:** Tampering · **Likelihood:** high · **Impact:** high · **Severity:** high

A local account or upstream data producer with write access to the input directory can add, modify or replace CSV files that the converter ingests without any schema, count or digest check, leading to corrupted or attacker-chosen content in the nightly Parquet batch on the converted dataset.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Have the producer publish a detached SHA-256 manifest signed with a producer key for each batch and make the Data Conversion Tool verify hash and signature before conversion; make the input directory a write-only drop-box (sticky bit, no write for other accounts) and convert from a private staging copy; validate CSV schema, column count, encoding, row-count range and file naming pattern before writing Parquet, and abort the whole batch on any mismatch.

**References:** CWE-345, CWE-20, CWE-367, CAPEC-153

### T02 - Parquet copies of source rows readable by other local accounts
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

Any unprivileged local account on the build server with read access to the output directory can read the Parquet files that are written with the permissions of the job account, leading to disclosure of a full second, unencrypted copy of every source row on the converted dataset.

> Design evidence: Output files are written with the permissions of the job account.

**Mitigation:** Create the output directory 0700 and files 0600 with an explicit umask 077 in the job's wrapper script, assert the resulting mode with stat after each run and fail the run if it is wider; keep the output path outside any world- or group-readable parent; classify the data and propagate that classification to downstream ACLs and retention; where the data is sensitive, write encrypted Parquet with a key held outside the job account and delete the staged CSV copies.

**References:** CWE-732, CWE-276, CWE-312

### T03 - Cron entry or script path substitution impersonates the nightly job
**STRIDE:** Spoofing · **Likelihood:** medium · **Impact:** high · **Severity:** high

A local actor with write access to the job account's crontab entry or to the path of the script cron invokes can substitute the scheduled command under the trusted nightly-job identity, leading to unauthorised reads and rewrites attributed to the converter on the CSV input and Parquet output data.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Restrict crontab and /etc/cron.d ownership to root, run the job from a root-owned, non-writable directory with an absolute interpreter and script path, and verify the script and interpreter hash at start-up; prefer a systemd timer with a fixed ExecStart plus ProtectSystem=strict, ProtectHome=yes, ReadOnlyPaths for everything except the output directory and DynamicUser; log and alert on any change to the timer/crontab definition.

**References:** CWE-732, CWE-426, CWE-693

### T04 - Impersonated producer drops fabricated CSV into the input flow
**STRIDE:** Spoofing · **Likelihood:** medium · **Impact:** high · **Severity:** high

A local account that can write into the input directory can drop files named exactly like the legitimate upstream feed so the converter consumes attacker-supplied rows as if they came from the trusted producer, leading to fabricated or altered records in the converted dataset that downstream consumers treat as authoritative.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Give each producer its own drop subdirectory with owner-only and group-drop ACLs enforced by the job account before reading, and reject files whose owner is not on an allow-list; require an unpredictable per-batch nonce or manifest supplied out of band so a correct file name alone is not sufficient; copy accepted files into job-account-only staging (O_NOFOLLOW) and quarantine and alert on unexpected names, duplicate batch ids or files appearing outside the expected drop window.

**References:** CWE-290, CWE-345, CWE-73

### T05 - Raw source CSV in the drop directory readable by other local accounts
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

Any unprivileged local account on the shared build server can read the raw CSV files sitting in the input directory, because the design specifies permissions only for the output files, leading to disclosure of the un-minimised source data on the source CSV dataset.

> Design evidence: Output files are written with the permissions of the job account.

**Mitigation:** Set the input directory to 0750 or 0700 owned by a dedicated producer group and set the process umask 077 in the producer's publish step; document and periodically audit the directory ACL (getfacl diff in the nightly job); avoid staging raw CSV on a shared host at all where possible by streaming the feed into the converter's private staging area and deleting it after conversion.

**References:** CWE-732, CWE-276, CWE-200

### T06 - Parquet batch altered or redirected on the shared filesystem write path
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** high

The conversion result is written to a local directory on a shared build server rather than to a destination only the job account can address. Because the design states nothing that fixes the output path against pre-existing files, symlinks or a re-created directory under another local account's control, a local producer/untrusted account on the same server can pre-place or swap the target so the tool writes converted records over an attacker-chosen file or into an attacker-controlled location, silently corrupting or misplacing the Parquet batch.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Create the output directory with job-account-only ownership and mode (0700/0750), refuse to follow symlinks and use O_NOFOLLOW/O_EXCL semantics or write each batch to a fresh temp file then rename, verify the resolved output path sits inside the expected directory before writing, and checksum the produced Parquet batch so downstream consumers can detect substitution.

**References:** CWE-367, CWE-59, CWE-732, CWE-377

### T07 - Symlink planted at the output path redirects the Parquet write
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

A local account that can pre-create or swap a symbolic link at the output path the converter is configured to write to can redirect the Parquet write onto another file, leading to arbitrary file overwrite as the job account on the host filesystem, the Parquet output and the audit trail.

> Design evidence: Output files are written with the permissions of the job account.

**Mitigation:** Open output files with O_CREAT|O_EXCL|O_NOFOLLOW and write only inside a directory owned by the job account with mode 0700; resolve and verify paths with realpath against an allow-list of output directories before writing; refuse to overwrite existing paths, write to a fresh per-run temp file and rename atomically; run under systemd with ProtectSystem=strict and ReadOnlyPaths so only the output directory is writable.

**References:** CWE-59, CWE-377, CWE-732

### T08 - Crafted CSV value or file name executes code as the job account
**STRIDE:** Elevation of Privilege · **Likelihood:** low · **Impact:** high · **Severity:** medium

A local attacker able to supply a crafted CSV cell value or file name can trigger unsafe parsing behaviour in the converter that runs with the job account's filesystem access, leading to code execution as the job account on the input and output data.

> Design evidence: It has no users, no login and no network access: the server's firewall blocks all inbound and outbound connections, it does not use a database, does not call other services and does not create or read any secrets.

**Mitigation:** Parse CSV with a hardened streaming reader and never eval, unpickle or shell out on cell content; reject control characters and oversized fields; sandbox the run (systemd DynamicUser, ProtectSystem=strict, NoNewPrivileges=yes, PrivateTmp=yes, no capabilities) with a dedicated unprivileged account not shared with other jobs; neutralise leading =, +, -, @ and tab characters in string columns so downstream consumers cannot be hit by formula injection.

**References:** CWE-502, CWE-1236, CWE-78, CAPEC-35

### T09 - Published Parquet batch replaced or deleted with no digest to detect it
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** high · **Severity:** medium

A local account with write or delete access to the output directory can replace or remove a completed Parquet batch after publication, and since no per-batch digest or manifest is produced the substitution is undetectable, leading to falsified history on the converted dataset used by downstream consumers.

> Design evidence: Output files are written with the permissions of the job account.

**Mitigation:** Make each completed batch directory read-only and owned by the job account (0550 directory, 0440 files) immediately after the atomic rename; publish a signed SHA-256 manifest per batch outside the job account's write scope for consumers to verify; alert on inode/mtime changes to completed batches and on disappearance of a batch id.

**References:** CWE-345, CWE-732, CWE-693

### T10 - Manual invocation of the converter impersonates the scheduled nightly run
**STRIDE:** Spoofing · **Likelihood:** low · **Impact:** high · **Severity:** medium

A local account with execute permission on the converter can run it by hand at an arbitrary time with attacker-chosen arguments or directories so the resulting files appear to be the scheduled nightly output, leading to unauthorised writes attributed to the trusted nightly job on the Parquet output and the audit trail.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Restrict execute permission on the converter and its wrapper to the job account (0700) and allow only the scheduler principal to invoke it (systemd unit with ExecStart, or a root-owned wrapper that checks the parent process/PAM session); have the tool refuse to run outside its scheduled window and record the invoking uid, cmdline and a scheduler-supplied run token in the audit record; ignore caller-supplied input/output paths and read them from a root-owned config file.

**References:** CWE-269, CWE-863, CWE-290

### T11 - Oversized or expanding CSV exhausts disk or memory in the nightly window
**STRIDE:** Denial of Service · **Likelihood:** high · **Impact:** medium · **Severity:** medium

A data supplier or local account able to place files in the input directory can submit an oversized or highly expanding CSV with no size, row-count or timeout limit on the job, leading to disk or memory exhaustion and a missing or truncated nightly batch on the converted dataset.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Enforce maximum file size, row count and decompression ratio before conversion; stream rows in bounded chunks instead of loading whole files; apply a run timeout and cgroup quotas (systemd MemoryMax, CPUQuota, IOAccounting); pre-check free space against an estimated output size; on any failure exit non-zero, delete the partial output and raise an alert instead of leaving a truncated Parquet file.

**References:** CWE-400, CWE-770, CWE-1284, CAPEC-130

### T12 - CSV modified between acceptance and read produces mixed input
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A producer or local account can modify a CSV file after the batch is accepted and while it is being read, because the converter reads directly from the shared drop directory with no lock, snapshot copy or per-file digest, leading to a partially read or mixed-content record set in the Parquet output.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Copy each accepted file into job-account-only staging with a rename or hard link, hold an exclusive advisory lock while reading, and verify the file size and SHA-256 before and after the read; require producers to write to a dot-prefixed temp name and rename into place; record the verified digest in the run's audit entry.

**References:** CWE-367, CWE-362, CWE-345

### T13 - Special or still-growing file blocks the input read
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A producer or local account can leave a FIFO, a device node or a file that is still growing in the input directory, and because the converter opens whatever it finds without checking file type or a read deadline, the read blocks or runs indefinitely, leading to the nightly batch hanging and the output not being produced on the converted dataset.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Before opening, lstat each candidate and accept only regular files inside the input directory, rejecting symlinks, FIFOs and device nodes; enable O_NONBLOCK and an overall per-file read deadline with a watchdog; abort the run with a non-zero exit and alert on any rejected file type or name.

**References:** CWE-67, CWE-400, CWE-59

### T14 - Digest-free mutable run log cannot prove what was processed
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

The job account itself or anyone else with write access to /var/log/converter.log can rewrite, truncate or delete run entries that contain only file names and row counts, and with no per-file digest the replacement is undetectable, leading to undetectable and unattributable data changes on the conversion audit trail.

> Design evidence: Logs go to `/var/log/converter.log` and contain only file names and row counts.

**Mitigation:** Write each run record to append-only or off-host storage the job account cannot modify (chattr +a, remote syslog/SIEM forwarder, or a WORM bucket) with an HMAC or hash chain over consecutive entries; include per-file SHA-256 of input and output, byte sizes, start/end timestamps, exit status and the tool version; alert on gaps in the expected nightly sequence and on log-file truncation.

**References:** CWE-778, CWE-345, CAPEC-93

### T15 - Log injection through crafted input file names forges audit entries
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A local account that can place files in the input directory can embed newlines, control characters or fake log prefixes in a file name so the converter writes forged lines into the audit log, leading to fabricated processing entries that misrepresent what happened to the converted dataset.

> Design evidence: Logs go to `/var/log/converter.log` and contain only file names and row counts.

**Mitigation:** Encode file names before logging (percent-encode or JSON-escape), strip CR/LF and other control characters, cap name length, and write records in a structured one-line-per-event format (syslog RFC 5424 or JSON) rather than concatenated text; log the file inode and digest rather than relying on the name alone.

**References:** CWE-117, CWE-150, CAPEC-93

### T16 - Unbounded audit log growth fills the /var/log filesystem
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

The converter can append unboundedly to /var/log/converter.log with no rotation limit described, so a large batch or repeated runs can fill the /var/log filesystem, leading to a failed audit write and disruption of other services logging on the same host on the host's logging capacity.

> Design evidence: Logs go to `/var/log/converter.log` and contain only file names and row counts.

**Mitigation:** Configure logrotate (size and daily limits, compression, bounded retention) for /var/log/converter.log or log to the journal/syslog with a rate limit and SystemMaxUse; cap the number of entries written per run; monitor filesystem usage of the log partition and alert at 80 percent.

**References:** CWE-400, CWE-770

### T17 - Audit log entries inserted or truncated directly in the log file
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A local account able to write or truncate /var/log/converter.log, or the job account itself, can insert, edit or delete entries directly in the file, leading to a falsified audit record of which files were processed and with what row counts on the conversion audit trail.

> Design evidence: Logs go to `/var/log/converter.log` and contain only file names and row counts.

**Mitigation:** Create the log file 0600 owned by the job account with group write removed, and use an append-only attribute where the platform allows; forward entries in real time to a central log service with its own access control so the local copy is not the record of truth; alert on permission changes, truncation and out-of-sequence entries to the log file.

**References:** CWE-732, CWE-276, CWE-778

### T18 - Duplicate invocation interleaves concurrent writes to the same batch
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A local actor who can edit the job's schedule can add a second invocation, and because the design provides no locking or singleton guard, two converter processes run concurrently and interleave writes to the same output directory, leading to duplicated and partially overwritten batches on the converted dataset.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Take an exclusive flock on a lock file in the job account's directory at start-up and exit non-zero if another instance holds it; derive the output batch id from the schedule date and refuse to write a batch id that already exists; restrict cron.d ownership to root and alert on changes to the schedule; use systemd timer with a single non-overlapping unit.

**References:** CWE-362, CWE-367, CWE-732

### T19 - Scheduled invocation removed or disabled with no missed-run alert
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** high · **Severity:** medium

A local account able to stop the cron daemon, disable the timer or delete the job entry can prevent the scheduled invocation entirely, and since the design has no missed-run detection the nightly conversion silently stops, leading to missing Parquet batches on downstream data consumers.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Restrict service control and cron configuration to root and monitor the cron/timer unit with the host's availability monitoring; emit a per-night heartbeat marker and alert externally when no completed batch exists by a deadline; alert on stop/disable events and on schedule definition changes from the audit subsystem.

**References:** CWE-693, CWE-400

### T20 - Full disk mid-write leaves a truncated batch that looks valid
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A large batch or a repeated run can exhaust the output filesystem in the middle of a write, and because no pre-flight space check or atomic publish is described the run leaves a truncated Parquet file that looks like a valid batch, leading to corrupted data being consumed from the converted dataset.

> Design evidence: Output files are written with the permissions of the job account.

**Mitigation:** Pre-flight check free space against an estimated output size plus a margin and abort before writing; stream to a temp path, fsync, verify the Parquet footer and row count, then rename atomically; delete partial files on failure and set a non-zero exit status; enforce a quota or separate filesystem for the output directory.

**References:** CWE-400, CWE-252, CWE-770

### T21 - No retention on the output directory exhausts the partition
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

Every nightly run adds a new Parquet file set with no retention or cleanup described, so the output directory grows without bound until the filesystem is full, leading to failed subsequent runs and failure of other writes on the same partition on the output filesystem.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Define a retention policy (keep N days or N batches) enforced by the converter or a separate root-owned janitor job, with the policy in version control; put the output directory on a dedicated volume with a quota; alert on usage thresholds and on the count of retained batches exceeding policy.

**References:** CWE-400, CWE-770

### T22 - Undrained input directory fills the filesystem and stalls the run
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

The input directory accumulates delivered CSV files with no cleanup behaviour described, so abandoned or repeated deliveries fill the filesystem and the next run fails to open or complete, leading to a stalled nightly conversion on the source and converted datasets.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Move processed files out of the drop directory into an archive with a retention limit as part of each successful run, quarantine rejects separately, and alert when the drop directory holds more than the expected number of files or exceeds a size threshold; monitor free space on the input partition.

**References:** CWE-400, CWE-770

### T23 - Conversion runs cannot be attributed to a specific invocation
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

The tool records only file names and row counts, with no run identifier, invoking account, command-line arguments, start/end timestamps, exit status or output-file hash, and job stdout/stderr merely returns to cron. Any holder of the shared job account can therefore run the converter by hand, re-run a batch, or skip one, and afterwards the log gives no way to tell that run apart from the scheduled one or to prove which invocation produced a given Parquet file.

> Design evidence: Logs go to `/var/log/converter.log` and contain only file names and row counts.

**Mitigation:** Log one structured record per run and per file with a unique run id, start/end time, the invoked command line and environment hash, input file size/hash, output file name and hash, and exit status; ship the log to a host the job account cannot rewrite, and restrict interactive use of the job account so manual executions are visible in host auth/process auditing.

**References:** CWE-778, CWE-223, CWE-117

### T24 - No record of cron dispatch, schedule changes or missed runs
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

The job is launched by the host cron scheduler, which the design places outside the job account's control, and nothing in the design records the schedule's contents, edits to the crontab, each dispatch attempt, or a skipped/failed run. A change to the schedule, a disabled entry, or a manually simulated run therefore leaves no attributable trace, so the absence of a nightly Parquet batch cannot be distinguished from the job never having been scheduled.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Manage the crontab (or a systemd timer) from version-controlled configuration with restricted write access, enable cron/systemd execution logging to a remote or job-account-immutable destination, alert on missing expected runs and on schedule modifications, and have the converter itself emit a signed start/end heartbeat per run.

**References:** CWE-778, CWE-223, CWE-285

### T25 - Every input column is copied into the output with no allow-list
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** medium · **Severity:** low

A data supplier who includes a column the conversion does not need, and because the design describes no column allow-list, the converter reads every column and carries it into the Parquet copy, leading to disclosure of data that was never meant to leave the source system on the converted dataset.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Define an explicit expected-column allow-list per feed in the converter's configuration and fail the batch on unexpected or missing columns; drop or hash columns that downstream does not require before writing; review the retained column set with the data owner whenever the producer schema changes.

**References:** CWE-213, CWE-200

### T26 - Unclassified Parquet copies can be propagated without protection
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** medium · **Severity:** low

The converter writes unclassified Parquet copies of every source row into a directory shared on the build server, so an operator copying the output onward has no label telling them the data is sensitive, leading to uncontrolled onward disclosure of the converted dataset.

> Design evidence: Output files are written with the permissions of the job account.

**Mitigation:** Attach data classification to each batch (a sidecar metadata file and, where supported, Parquet file-level metadata) and make the converter refuse to write a batch whose classification is missing; keep the output outside any path served to other teams; require an explicit sharing step with access review rather than filesystem convenience.

**References:** CWE-200, CWE-311

### T27 - Verbatim file names in the audit log expose dataset identifiers
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** low · **Severity:** low

The converter writes verbatim input file names, which typically encode dataset, system or even customer identifiers, into a log whose readers are not restricted by design, leading to disclosure of what data exists and where it came from on the conversion inventory.

> Design evidence: Logs go to `/var/log/converter.log` and contain only file names and row counts.

**Mitigation:** Log an indexed dataset id plus a hashed file name rather than the raw name, keep raw names only in the job account's private run record, and restrict log file permissions to the job account and the logging group; document the log contents in the data classification record.

**References:** CWE-532, CWE-200

### T28 - Error output and cron mail leak row content outside the audit log
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** medium · **Severity:** low

On a malformed row the converter can emit a stack trace or error message containing file paths or row content to stdout/stderr, which cron or the journal captures outside the file that is stated to hold only names and counts, leading to disclosure of source data through an unmanaged channel on the source CSV contents.

> Design evidence: Logs go to `/var/log/converter.log` and contain only file names and row counts.

**Mitigation:** Catch all exceptions at top level and print only an error code, the file name and the row number; never echo row content; set a fixed MAILTO or redirect stdout/stderr into the controlled log or the journal with restricted access; test error paths with sensitive fixtures to confirm no row data reaches output.

**References:** CWE-209, CWE-532

### T29 - Cron mail delivery exposes job output to other local accounts
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** medium · **Severity:** low

Because the design does not fix a mail destination for the invocation, cron can deliver the job's stdout/stderr to a local mailbox that other accounts on the shared build server can read, leading to disclosure of processing details and any leaked row content on the source CSV data.

> Design evidence: It has no users, no login and no network access: the server's firewall blocks all inbound and outbound connections, it does not use a database, does not call other services and does not create or read any secrets.

**Mitigation:** Set MAILTO="" or to a controlled address in the cron entry and redirect output explicitly into the job's log or the journal (`>>/var/log/converter.log 2>&1`); ensure the job account has no local mail spool readable by others and include the cron mail configuration in the host baseline check.

**References:** CWE-532, CWE-200

### T30 - Rotation and deletion destroy the conversion history needed for disputes
**STRIDE:** Repudiation · **Likelihood:** medium · **Impact:** low · **Severity:** low

The log is rotated and eventually deleted under the host's default policy with no retention requirement stated, so an investigator cannot reconstruct which conversions happened in the past, leading to unprovable processing history on the conversion audit trail.

> Design evidence: Logs go to `/var/log/converter.log` and contain only file names and row counts.

**Mitigation:** Set an explicit retention period in logrotate or the central log platform (for example 12 months) with compression and immutable storage, align it with the data protection policy, and verify periodically that an entry from one retention period ago can still be produced.

**References:** CWE-778, CWE-404

### T31 - Audit writes silently fail and runs go unrecorded
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** low

Anyone able to remove the log file or fill its filesystem can stop audit writes, and because the converter only appends and does not fail or alert on a failed write, runs continue unrecorded, leading to an incomplete audit trail on the conversion record.

> Design evidence: Logs go to `/var/log/converter.log` and contain only file names and row counts.

**Mitigation:** Treat a failed audit write as a fatal error: exit non-zero and abort the conversion rather than continuing unlogged; keep the log on a separate filesystem or forward to a central collector with local buffering alerting; alert on missing log file, permission changes and on runs recorded in the heartbeat but absent from the log.

**References:** CWE-778, CWE-400, CWE-693

### T32 - World-readable log discloses the conversion inventory
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** low · **Severity:** low

Any local account able to read /var/log/converter.log under default permissions can learn which datasets were converted, when and with how many rows, leading to disclosure of conversion inventory metadata on the input and output data.

> Design evidence: Logs go to `/var/log/converter.log` and contain only file names and row counts.

**Mitigation:** Create the log 0640 owned by the job account with a restricted group, or ship it straight to a central log store with access control instead of /var/log; replace verbatim dataset names with hashed identifiers and keep row counts aggregate; include who can read the job's log metadata in the shared build server's access review.

**References:** CWE-532, CWE-276, CWE-200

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
| HA01 | Path Traversal | Very High | Server | 126 |
| INP02 | Overflow Buffers | Very High | Process | 100 |
| INP07 | Buffer Manipulation | Very High | Process | 123 |
| INP38 | DOM-Based XSS | Very High | Process | 588 |
| INP39 | Reflected XSS | Very High | Process | 591 |
| INP40 | Stored XSS | Very High | Process | 592 |
| SC02 | XSS Targeting Non-Script Elements | Very High | Server | 18 |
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
