# Threat model (STRIDE) - d4_batch_tool.md

## System summary
A single command-line batch tool, scheduled by cron on one build server, copies/converts CSV files from a local input directory to Parquet files in a local output directory. It has no users, no authentication, no network access (firewall blocks all inbound/outbound for the job account), no database, no third-party service calls and handles no secrets. The only security-relevant surface is the local filesystem: who can place or modify input files, who can read the output, and what the log records. All threats are consequently local-access threats; remote/network threats are excluded by the stated firewall posture.

## Components
| Component | Kind | Trust zone |
|---|---|---|
| Converter CLI | command-line batch converter (CSV to Parquet) | build server / converter job account |
| Input CSV Directory | local filesystem directory (staging input) | build server / shared local filesystem |
| Output Parquet Directory | local filesystem directory (converted output) | build server / shared local filesystem |
| Converter Log | log file /var/log/converter.log | build server / system log directory |

## Data flows
| From | To | Data | Protocol | Crosses boundary | Encrypted |
|---|---|---|---|---|---|
| Input CSV Directory | Converter CLI | Raw CSV records to be converted (may include business or customer data) | local filesystem read (POSIX open/read) | yes | no |
| Converter CLI | Output Parquet Directory | Converted Parquet dataset | local filesystem write (POSIX write) | yes | no |
| Converter CLI | Converter Log | File names and row counts | local filesystem append | yes | no |

```mermaid
flowchart LR
  subgraph z0["build server / converter job account"]
    n0["Converter CLI"]
  end
  subgraph z1["build server / shared local filesystem"]
    n1["Input CSV Directory"]
    n2["Output Parquet Directory"]
  end
  subgraph z2["build server / system log directory"]
    n3["Converter Log"]
  end
  n1 -.->|"Raw CSV records to be converted may include business or cust (local filesystem read POSIX open/read)"| n0
  n0 -.->|"Converted Parquet dataset (local filesystem write POSIX write)"| n2
  n0 -.->|"File names and row counts (local filesystem append)"| n3
```

**Trust boundaries:** build server local filesystem (files placed by other local accounts) | converter job account; converter process | local filesystem (input directory, output directory, log file); build server | external networks (all inbound and outbound connections blocked for the job's account by the server firewall)

## Assumptions
- The build server is shared with other accounts or processes; only the converter job account is in scope. If the host is dedicated and single-tenant, the likelihood of every local-actor threat drops to low.
- Cron runs the job as a dedicated low-privilege job account, and the crontab, the converter executable and its library search path are writable only by root or that account; the design is silent on this.
- No file-level encryption is described for the local input/output directories, so POSIX mode bits are the only access control on the data at rest.
- The job account runs with a conventional permissive umask (e.g. 022), so newly created files are group- or world-readable; the design states only that files carry the job account's permissions.
- Third-party CSV/Parquet parser libraries are assumed to be used but are not described; a compromised or vulnerable parser dependency is modelled only through the Converter CLI threats below.
- Network-based threats (remote exploitation, network denial of service, eavesdropping) are out of scope because the design states the firewall blocks all inbound and outbound connections for the job's account; the integrity of those firewall rules is managed outside this design.
- Spoofing of a human or service identity does not apply to the Converter CLI itself: the tool has no users, no login and authenticates to nothing. The only spoofable subject is the provenance of an input file (T04).
- Credential and secret disclosure does not apply: the design states the tool does not create or read any secrets.
- Per STRIDE element rules, datastores (Input CSV Directory, Output Parquet Directory, Converter Log) are assessed for Tampering, Information Disclosure and Denial of Service; Spoofing/Elevation of Privilege against the directory contents is expressed on the flows that write to them.
- The Cron Scheduler is treated as host platform rather than a component of this design; its overlap and missed-run risk is modelled against the Converter CLI (T10).
- The log directory's ownership is unknown; it is assumed that only root and the job account can write /var/log/converter.log, making direct log deletion by an unprivileged local actor unlikely and log injection through file names (T06) the realistic path.
- An Information Disclosure threat against the Input CSV Directory is not raised separately because the input files' permissions are set by whoever produces them, not by this design; only the tool's own output permissions are evidenced.
- Reason not accepted for Input CSV Directory -&gt; Converter CLI (Information Disclosure) (no sentence of the design backs it): The read is a same-host local filesystem operation and the design provides no network path, so there is no separate disclosure channel on this flow beyond the input directory datastore.
- No threat identified for Converter CLI -&gt; Output Parquet Directory (Information Disclosure): The output write is constrained by the job account's file permissions, so the flow does not add a separate disclosure channel beyond the output directory itself. \[design: "Output files are written with the permissions of the job account."\]
- No threat identified for Converter CLI -&gt; Converter Log (Information Disclosure): The log flow carries only file names and row counts, not CSV record contents, so it does not disclose the business or customer data being converted. \[design: "Logs go to `/var/log/converter.log` and contain only file names and row counts."\]
- No threat identified for Converter CLI -&gt; Converter Log (Denial of Service): The log append carries only a short file-name and row-count entry per converted file, so it does not provide a bulk-data denial-of-service path distinct from the Converter Log datastore. \[design: "Logs go to `/var/log/converter.log` and contain only file names and row counts."\]
- Reason not accepted for Converter CLI (Repudiation) (no sentence of the design backs it): The tool runs unattended by cron with no users or login, so there is no interactive user action that could be repudiated.
- No threat identified for Converter CLI (Information Disclosure): The process's only stated diagnostic output is the log, which is limited to file names and row counts; it does not log CSV record contents. \[design: "Logs go to `/var/log/converter.log` and contain only file names and row counts."\]
- No threat identified for Output Parquet Directory (Tampering): Output files are written with the permissions of the job account, which restricts other local users from altering the converted Parquet files. \[design: "Output files are written with the permissions of the job account."\]

## Checks by code
- Threat evidence found verbatim in the design: 19/19.
- STRIDE per element (Microsoft SDL, 2006): 18/25 applicable (element, category) cells have a threat, 5 more were explained away by the completeness pass.
  - without a threat: Converter CLI (process) - Repudiation; Input CSV Directory -&gt; Converter CLI (flow) - Information Disclosure
- Structural rules (Threagile-style): 5/5 met.
- Reference ids found in the official CWE/CAPEC/ATLAS/ASVS 5.0 lists: 45/45.

## STRIDE coverage
Threats found per component and category (· = none). A row with no threats is not proof of safety: ask whether the analysis missed it.
| Component | S | T | R | I | D | E | Threats |
|---|---|---|---|---|---|---|---|
| Converter CLI | 1 | 1 | · | · | 1 | 1 | 4 |
| Input CSV Directory | · | 1 | · | 1 | 1 | · | 3 |
| Output Parquet Directory | · | · | · | 1 | 1 | · | 2 |
| Converter Log | · | 1 | 1 | 1 | 1 | · | 4 |

## Threats
| ID | Risk (1-9) | Severity | STRIDE | Component | Title |
|---|---|---|---|---|---|
| T01 | 6 | high | Tampering | Input CSV Directory -&gt; Converter CLI | Input CSV files replaced or altered before the nightly run |
| T02 | 6 | high | Information Disclosure | Output Parquet Directory | Parquet output readable by other local accounts |
| T03 | 6 | high | Elevation of Privilege | Converter CLI | Symlink planted in the output directory hijacks the job account's write |
| T04 | 6 | high | Tampering | Input CSV Directory | Local tampering with staged CSV input |
| T05 | 6 | high | Information Disclosure | Input CSV Directory | Local disclosure of raw CSV records |
| T06 | 4 | medium | Spoofing | Input CSV Directory -&gt; Converter CLI | Any local process can impersonate the legitimate data supplier |
| T07 | 6 | medium | Repudiation | Converter Log | No attribution for who supplied or changed an input file |
| T08 | 4 | medium | Tampering | Converter Log | Log injection through crafted input file names |
| T09 | 4 | medium | Denial of Service | Converter CLI | Unbounded input file exhausts the single build server |
| T10 | 4 | medium | Tampering | Converter CLI -&gt; Output Parquet Directory | Crash mid-conversion leaves a truncated Parquet file that looks complete |
| T11 | 3 | medium | Spoofing | Converter CLI | Converter executable or library shadowed by attacker-controlled code |
| T12 | 4 | medium | Denial of Service | Input CSV Directory | Local deletion or disk exhaustion in input staging directory |
| T13 | 2 | medium | Denial of Service | Input CSV Directory -&gt; Converter CLI | Blocking read from a special file in the input directory |
| T14 | 4 | medium | Denial of Service | Converter CLI -&gt; Output Parquet Directory | Unbounded Parquet output fills shared filesystem |
| T15 | 4 | medium | Tampering | Converter CLI -&gt; Converter Log | Log injection through unsanitized file names |
| T16 | 2 | low | Tampering | Converter CLI | Overlapping cron runs interleave writes to the same output files |
| T17 | 1 | low | Information Disclosure | Converter Log | File names in a shared system log leak business identifiers |
| T18 | 2 | low | Denial of Service | Converter Log | Log growth fills the build server's log filesystem |
| T19 | 2 | low | Denial of Service | Output Parquet Directory | Unbounded accumulation of Parquet output fills the disk |

### T01 - Input CSV files replaced or altered before the nightly run
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** high

A local actor with a user account on the build server and write access to the input directory can replace or modify CSV files before the cron run, leading to falsified or corrupted Parquet output that downstream consumers treat as genuine, negatively impacting the Output Parquet Directory.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Make the input directory owned by a dedicated producer account with mode 0750 and the converter job account as the only group member able to read it; have the converter verify each input file against a producer-written manifest (file name, size, SHA-256, expected row count) and reject files that do not match; on SELinux/AppArmor hosts, label the input directory so only the converter domain can read it.

**References:** CWE-345, CWE-353, CAPEC-153

### T02 - Parquet output readable by other local accounts
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

A local user with any account on the build server and no converter credentials can read the freshly written Parquet files when the job account's umask leaves them group- or world-readable, leading to disclosure of the full converted dataset, negatively impacting the Output Parquet Directory.

> Design evidence: Output files are written with the permissions of the job account.

**Mitigation:** Set an explicit restrictive umask (077) in the job account's profile and pass mode 0600 to every output file creation in the Converter CLI rather than relying on the inherited umask; make the output directory mode 0700 owned by the job account, and grant downstream consumers access only through a separate group-owned copy step; verify with a post-run permission assertion in the job wrapper that fails the run if any output file is not 0600.

**References:** CWE-276, CWE-732

### T03 - Symlink planted in the output directory hijacks the job account's write
**STRIDE:** Elevation of Privilege · **Likelihood:** medium · **Impact:** high · **Severity:** high

A local actor who can create a file or symbolic link in the output directory named like an expected output file can make the converter, running with the job account's permissions, write through that link, leading to overwriting or truncating files the actor could not modify themselves and effective escalation to the job account's file rights, negatively impacting the Converter CLI.

> Design evidence: Output files are written with the permissions of the job account.

**Mitigation:** Open output files with O_CREAT|O_EXCL|O_NOFOLLOW (or the language equivalent) so pre-existing paths and symlinks are refused; create each run's output in a fresh per-run temporary directory with mkdtemp and atomically rename the finished file into place; make the output directory mode 0700 owned by the job account so other local accounts cannot create entries in it at all.

**References:** CWE-59, CWE-367, CAPEC-27

### T04 - Local tampering with staged CSV input
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** high · **Severity:** high

The input CSV directory is a local directory on a build server, and the design does not state restrictive permissions for it; another local account or process on the shared build server could alter, replace or delete CSV files before the cron job reads them, causing tampered Parquet output.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Store staged input in a per-job directory with restrictive permissions, verify file ownership and hashes before conversion, and use atomic file placement.

**References:** CWE-276, CWE-345, CWE-732

### T05 - Local disclosure of raw CSV records
**STRIDE:** Information Disclosure · **Likelihood:** medium · **Impact:** high · **Severity:** high

Raw CSV records may include business or customer data, and the input directory is a local staging directory whose permissions are not stated; another local user on the shared build server could read the staged CSV files before or during conversion.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Restrict input directory and file permissions to the job account, encrypt sensitive staging data at rest where required, and remove input files after successful conversion.

**References:** CWE-276, CWE-732, CWE-311

### T06 - Any local process can impersonate the legitimate data supplier
**STRIDE:** Spoofing · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

Any local process with write access to the input directory can drop a file named like the expected CSV and have it converted as if it came from the legitimate supplier, because the design describes no ownership, path or provenance check, leading to attacker-chosen data entering the trusted output, negatively impacting the Converter CLI.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Restrict write access on the input directory to the single producer account (mode 0750, job account read-only) so provenance is enforced by ownership; before conversion, have the Converter CLI check each file's owning uid/gid against an allowlist and skip and log anything else; pair this with the manifest signature check from T01 so file identity, not just file name, is authenticated.

**References:** CWE-345, CWE-290

### T07 - No attribution for who supplied or changed an input file
**STRIDE:** Repudiation · **Likelihood:** high · **Impact:** medium · **Severity:** medium

A local actor who places or alters an input file can credibly deny it afterwards because the log records only file names and row counts, with no account, source path, creation time or content hash, leading to unattributable data changes, negatively impacting the Converter Log.

> Design evidence: Logs go to `/var/log/converter.log` and contain only file names and row counts.

**Mitigation:** Extend the Converter Log record for every processed file to include owning uid/gid, inode, size, mtime, SHA-256 of the input, the run id and the host clock time; write the log with O_APPEND from the job account only (mode 0600, log directory 0750) and ship it off-host (e.g. to a remote syslog collector the job account cannot rewrite) so records cannot be edited after the fact.

**References:** CWE-778, CWE-223

### T08 - Log injection through crafted input file names
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A local actor who controls an input file name containing newline or control characters can inject forged lines into /var/log/converter.log when that name is written unescaped, leading to falsified records that mask other activity or implicate another party, negatively impacting the Converter Log.

> Design evidence: Logs go to `/var/log/converter.log` and contain only file names and row counts.

**Mitigation:** In the Converter CLI, encode every file name written to the log (JSON-escape or percent-encode non-printable characters, reject names containing CR/LF or control bytes outright) and prefix each line with a fixed structured record so a name can never start a new line; if the log is consumed by a parser, use a structured format (JSON Lines) rather than free text.

**References:** CWE-117, CAPEC-93

### T09 - Unbounded input file exhausts the single build server
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An actor able to place a file in the input directory can supply a very large or deeply malformed CSV, and because the design specifies no file-size, row-count, memory or runtime limit, the conversion exhausts memory, CPU or disk on the single build server, leading to failed runs and disruption of other work on that host, negatively impacting the Converter CLI.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Enforce a maximum input file size and row count in the Converter CLI before parsing, apply RLIMIT_AS/RLIMIT_CPU and a cgroup memory cap to the job (systemd MemoryMax, CPUQuota, RuntimeMaxSec), stream the CSV row-by-row into Parquet instead of loading it whole, and run the job in a systemd slice that cannot starve other services on the build server.

**References:** CWE-400, CWE-770, CAPEC-130

### T10 - Crash mid-conversion leaves a truncated Parquet file that looks complete
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

An actor who can make the job die mid-run, or an ordinary crash or disk-full condition, can leave a partially written Parquet file at the final output path because no atomic write-and-rename step is described, leading to truncated output being consumed as complete, negatively impacting the Output Parquet Directory.

> Design evidence: Output files are written with the permissions of the job account.

**Mitigation:** Write each output to a temporary file in the same directory, fsync it, validate the Parquet footer/row count, then rename() into the final name only on success; delete temporaries on failure; have downstream consumers ignore files that do not have a matching completion marker (e.g. a .done sidecar or manifest entry written after the rename).

**References:** CWE-459, CWE-404

### T11 - Converter executable or library shadowed by attacker-controlled code
**STRIDE:** Spoofing · **Likelihood:** low · **Impact:** high · **Severity:** medium

A local actor with write access to a directory on the job account's command search path or to the tool's install location on the shared build server can replace or shadow the converter binary, so the cron job runs attacker code while appearing to be the nightly converter, leading to arbitrary code execution under the job account's identity and the job account's file permissions on the output directory, negatively impacting the Converter CLI.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Invoke the tool in the crontab by absolute path from a root-owned, mode 0755 directory, set a fixed PATH with no job-account-writable components in the cron environment, and verify the executable's SHA-256 against a root-owned manifest at the start of each run; keep the install directory and its parent chain root-owned and not writable by the job account.

**References:** CWE-426, CWE-427

### T12 - Local deletion or disk exhaustion in input staging directory
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

A local user or runaway process on the shared build server can delete or rename staged CSV files or fill the filesystem, causing the nightly conversion to fail or the host to run out of disk before the cron job reads its input.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Apply filesystem quotas, restrict directory write access, monitor free space, and make input delivery atomic.

**References:** CWE-400, CWE-770, CWE-732

### T13 - Blocking read from a special file in the input directory
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** medium · **Severity:** medium

Because the converter opens entries from a local directory, a local user with write access to that directory could replace a CSV with a FIFO or device file; the POSIX read can then block or behave unexpectedly, hanging the nightly batch job.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Validate that input entries are regular files, avoid following symlinks, use non-blocking opens or timeouts, and restrict write access to the input directory.

**References:** CWE-400, CWE-770, CWE-20

### T14 - Unbounded Parquet output fills shared filesystem
**STRIDE:** Denial of Service · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

The converter writes Parquet output to a local output directory without a stated output size limit or disk quota; large or amplifying inputs, or repeated runs, can fill the shared filesystem and prevent the conversion or other jobs from completing.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Enforce output size limits and filesystem quotas, monitor disk usage, and clean up failed or stale output.

**References:** CWE-400, CWE-770

### T15 - Log injection through unsanitized file names
**STRIDE:** Tampering · **Likelihood:** medium · **Impact:** medium · **Severity:** medium

The converter appends file names and row counts to /var/log/converter.log; a crafted CSV file name containing newline or control characters can forge or corrupt log entries, undermining log integrity and later review.

> Design evidence: Logs go to `/var/log/converter.log` and contain only file names and row counts.

**Mitigation:** Encode or sanitize file names before logging, use structured logging with escaping, and restrict write access to the log file.

**References:** CWE-117, CWE-93

### T16 - Overlapping cron runs interleave writes to the same output files
**STRIDE:** Tampering · **Likelihood:** low · **Impact:** medium · **Severity:** low

A second cron invocation that starts while the previous run is still processing, because the design describes no lock file or overlap guard, can write to the same output file names, leading to interleaved, partially overwritten output that downstream reads as a valid dataset, negatively impacting the Output Parquet Directory.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Wrap the job in an exclusive flock on a lock file in the job account's home (or use systemd with a fixed unit that cannot run twice), and have the converter exit non-zero without writing if it cannot take the lock; include a run id in the temporary output names so two runs can never target the same path.

**References:** CWE-667, CWE-362

### T17 - File names in a shared system log leak business identifiers
**STRIDE:** Information Disclosure · **Likelihood:** low · **Impact:** low · **Severity:** low

A local user with read access to /var/log/converter.log can learn the name of every processed file, which may itself encode customer or business identifiers, because the design keeps file names in a system log path with no retention limit stated, leading to low-volume but persistent information leakage, negatively impacting the Converter Log.

> Design evidence: Logs go to `/var/log/converter.log` and contain only file names and row counts.

**Mitigation:** Create /var/log/converter.log as mode 0600 owned by the job account, log a hash or sequence number instead of the full file name where the name is business-identifying, and configure logrotate with a short retention (e.g. 14 days) and compress/secure old files.

**References:** CWE-532, CWE-200

### T18 - Log growth fills the build server's log filesystem
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** medium · **Severity:** low

A local actor who can cause many runs or supply very long file names can grow /var/log/converter.log without bound because no rotation or size cap is described, leading to the log filesystem filling and further jobs on the build server failing, negatively impacting the Converter Log.

> Design evidence: Logs go to `/var/log/converter.log` and contain only file names and row counts.

**Mitigation:** Add a logrotate stanza for /var/log/converter.log (daily, rotate 14, maxsize 50M, compress) and truncate/limit the file name length written per record; monitor free space on the log filesystem with an alert at 80% used.

**References:** CWE-400, CWE-779

### T19 - Unbounded accumulation of Parquet output fills the disk
**STRIDE:** Denial of Service · **Likelihood:** low · **Impact:** medium · **Severity:** low

The nightly job running with no retention or cleanup step described can accumulate Parquet output indefinitely, leading to the output filesystem filling and subsequent conversions failing, negatively impacting the Output Parquet Directory.

> Design evidence: A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet files in another local directory.

**Mitigation:** Define a retention window for the Output Parquet Directory (e.g. delete converted outputs older than N days after downstream hand-off) in the job wrapper, pre-flight check free space and abort with a clear error below a threshold, and alert on the output filesystem's growth trend.

**References:** CWE-400, CWE-770

## Catalog gaps (OWASP pytm threat library)
30 high-severity catalog threats for these kinds of component do not appear to be addressed by the threats above (matched by shared CAPEC/CWE ids or title words). The catalog is generic: a gap is a prompt to ask whether the design is exposed, not a finding.

| Catalog id | Threat | Severity | Targets | CAPEC |
|---|---|---|---|---|
| AC14 | Catching exception throw/signal from privileged block | Very High | Process | 236 |
| AC18 | Session Hijacking - ClientSide | Very High | Process | 593 |
| AC21 | Cross Site Request Forgery | Very High | Process | 62 |
| AC24 | Use of hardcoded credentials | Very High | Dataflow | - |
| CR02 | Cross Site Tracing | Very High | Dataflow, Server | 107 |
| INP02 | Overflow Buffers | Very High | Process | 100 |
| INP07 | Buffer Manipulation | Very High | Process | 123 |
| INP38 | DOM-Based XSS | Very High | Process | 588 |
| INP39 | Reflected XSS | Very High | Process | 591 |
| INP40 | Stored XSS | Very High | Process | 592 |
| AC04 | XML Schema Poisoning | High | Dataflow | 146 |
| AC12 | Privilege Escalation | High | Process | 233 |
| AC15 | Schema Poisoning | High | Process | 271 |
| AC20 | Reusing Session IDs (aka Session Replay) - ClientSide | High | Process | 60 |
| API01 | Exploit Test APIs | High | Process, Lambda | 121 |
| CR01 | Session Sidejacking | High | Dataflow, Server | 102 |
| CR03 | Dictionary-based Password Attack | High | Process, Server | 16 |
| CR06 | Communication Channel Manipulation | High | Dataflow | 216 |
| INP01 | Buffer Overflow via Environment Variables | High | Lambda, Process | 10 |
| INP08 | Format String Injection | High | Lambda, Process, Server | 135 |
| INP13 | Command Delimiters | High | Lambda, Process | 15 |
| INP20 | iFrame Overlay | High | Process | 222 |
| INP25 | Resource Injection | High | Process, Lambda | 240, 240 |
| INP26 | Code Injection | High | Process, Lambda | 242 |
| INP28 | XSS Targeting URI Placeholders | High | Server, Process | 244 |

*5 more in the JSON report.*
