# References (IEEE) — working bibliography

> Draft bibliography for the report, in IEEE style. Entries are grouped by kind for review; in the final
> report they are numbered in **order of first appearance** (IEEEtran) and the inline citations in the
> chapters become `[n]`. Sources and facts trace to `docs/related_work.md`, `docs/open_source_map.md`
> and `THIRD_PARTY_NOTICES.md`. A few preprint author lists are marked **[verify authors]** — fill these
> from the arXiv page before submission; do not invent them.

## Academic literature

[1] Z. Li, S. Dutta, and M. Naik, "IRIS: LLM-Assisted Static Analysis for Detecting Security
Vulnerabilities," *arXiv preprint* arXiv:2405.17238, 2025.

[2] Y. Ding *et al.*, "Vulnerability Detection with Code Language Models: How Far Are We?" in *Proc.
IEEE/ACM Int. Conf. Software Engineering (ICSE)*, 2025. [Online]. arXiv:2403.18624. (PrimeVul.)

[3] G. P. Bhandari, A. Naseer, and L. Moonen, "CVEfixes: Automated Collection of Vulnerabilities and
Their Fixes from Open-Source Software," in *Proc. 17th Int. Conf. Predictive Models and Data Analytics in
Software Engineering (PROMISE)*, 2021. [Online]. arXiv:2107.08760.

[4] [verify authors], "ZeroFalse: Improving Precision in Static Analysis with LLMs," *arXiv preprint*
arXiv:2510.02534, 2025.

[5] [verify authors], "LLM4FPM: Utilizing Precise and Complete Code Context to Guide LLM in Automatic
False Positive Mitigation," *arXiv preprint* arXiv:2411.03079, 2024.

[6] [verify authors], "Reducing False Positives in Static Bug Detection with LLMs: An Empirical Study in
Industry," in *Proc. ICSE Software Engineering in Practice (SEIP)*, 2026. [Online]. arXiv:2601.18844.

[7] M. A. Ullah and A. Serwadda, "Vibe Coding on Trial: Operating Characteristics of Unanimous LLM
Juries," *arXiv preprint* arXiv:2602.18492, 2026.

[8] [verify authors], "SWR-Bench: [verify title] — an evaluation of LLM pull-request review,"
*arXiv preprint* arXiv:2509.01494, 2025.

## Standards and frameworks

[9] OWASP Foundation, "OWASP Top 10." [Online]. Available: https://owasp.org/Top10/

[10] OWASP Foundation, "OWASP Top 10 for LLM Applications." [Online]. Available:
https://genai.owasp.org/

[11] MITRE, "Common Weakness Enumeration (CWE)." [Online]. Available: https://cwe.mitre.org/

[12] OWASP Foundation, "Application Security Verification Standard (ASVS)," versions 4.0.3 and 5.0.
[Online]. Available: https://owasp.org/www-project-application-security-verification-standard/

[13] A. Shostack, *Threat Modeling: Designing for Security*. Indianapolis, IN: Wiley, 2014. (STRIDE.)

[14] National Institute of Standards and Technology, "Secure Software Development Framework (SSDF)
Version 1.1," NIST SP 800-218, 2022.

[15] OASIS, "Static Analysis Results Interchange Format (SARIF) Version 2.1.0," OASIS Standard, 2020.

## Tools and open-source projects

[16] Anthropic, "claude-code-security-review." [Online]. Available:
https://github.com/anthropics/claude-code-security-review

[17] M. Adams, "STRIDE GPT." [Online]. Available: https://github.com/mrwadams/stride-gpt

[18] AWS Labs, "threat-designer." [Online]. Available: https://github.com/awslabs/threat-designer

[19] iris-sast, "IRIS." [Online]. Available: https://github.com/iris-sast/iris

[20] BaaRai, "ARTEX." [Online]. Available: https://github.com/BaaRai/ARTEX

[21] Qodo, "PR-Agent." [Online]. Available: https://github.com/qodo-ai/pr-agent

[22] Gitleaks, "Gitleaks: Detect secrets in code." [Online]. Available:
https://github.com/gitleaks/gitleaks

[23] OWASP Foundation, "pytm: A Pythonic framework for threat modeling." [Online]. Available:
https://github.com/OWASP/pytm

[24] Semgrep, Inc., "Semgrep: Lightweight static analysis." [Online]. Available: https://semgrep.dev/

[25] PyCQA, "Bandit: A tool to find security issues in Python code." [Online]. Available:
https://github.com/PyCQA/bandit

[26] OWASP Foundation, "Threat Dragon." [Online]. Available: https://owasp.org/www-project-threat-dragon/

[27] ProjectDiscovery, "Nuclei," with the DAST tools Nikto, sqlmap and Wapiti used as the external
scanner suite. [Online]. Available: https://github.com/projectdiscovery/nuclei

[28] Ollama, "Ollama: Run large language models locally." [Online]. Available: https://ollama.com/

## Benchmarks and datasets

[29] OWASP Foundation, "OWASP Benchmark Project" (and the Python port used for scoring). [Online].
Available: https://owasp.org/www-project-benchmark/

[30] OWASP Foundation, "OWASP Juice Shop." [Online]. Available: https://owasp.org/www-project-juice-shop/

[31] OpenSSF, "CVE Benchmark." [Online]. Available: https://github.com/ossf-cve-benchmark/ossf-cve-benchmark

[32] "SEVRA-BENCH: reconstructed malicious pull-request benchmark." [Online]. (Diffs recovered from the
published benchmark traces; see `docs/related_work.md` §22 and `eval/sevra/`.)
