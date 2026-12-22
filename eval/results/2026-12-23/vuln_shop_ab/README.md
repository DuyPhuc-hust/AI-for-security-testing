# Payload-arsenal A/B on vuln_shop — DIRECTIONAL, N=1 (not powered)

A single-run A/B to peek at whether the secai-own payload-arsenal skills (commit 6895902) change
dynamic recall. Same target (samples/vuln_shop), same mode (agent --skills, default budget), same
model (DeepSeek deepseek-v4.1-flash via AgentRouter). Scored with eval/milestone_scoring.py.

| arm | dynamic /14 | combined /18 | confirmed | llm calls |
|---|---|---|---|---|
| without_arsenal (baseline, payload skills removed) | 9/14 | 13/18 | 11 | 31 |
| with_arsenal (current main) | 10/14 | 14/18 | 10 | 31 |

Delta +1 dynamic in favour of the arsenal. **This is NOT a measured effect**: vuln_shop single-run
recall varies ~8-11/14, so +1 sits inside run-to-run noise at N=1. Read as "no regression, small
positive direction," consistent with but not proof of a real gain. A powered claim needs N>=3 per arm.
Baseline was produced by moving the 8 *_payloads.md files out and reverting policies/scan_categories.yaml
to its pre-arsenal state (f6d62d6), then restoring; the repo is unchanged by this experiment.
