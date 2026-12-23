# Report figures

Web-UI screenshots and result charts used in Chapter 4 (Experiments). Captured 2026-12-20 from the
local `secai serve` web app.

| File | Figure | Module | Project |
|---|---|---|---|
| `m2_design.png` | 4.1 | M2 design review | d1_shop_monolith |
| `m3_threat.png` | 4.2 | M3 STRIDE threats | d1_shop_monolith |
| `m3_threat_d2.png` | 4.2b | M3 STRIDE threats | d2_sso |
| `m3_threat_d3.png` | 4.2c | M3 STRIDE threats | d3_api |
| `m3_threat_d4.png` | 4.2d | M3 STRIDE threats | d4_batch |
| `m4_code.png` | 4.3 | M4 code review | vulnerable_flask_app |
| `m5_pentest.png` | 4.4 | M5 dynamic scan | vulnerable_flask_app |
| `m5_pentest_dsvw.png` | 4.4b | M5 dynamic scan | DSVW (10-finding run: 8 confirmed + 2 leads) |
| `fig4_5_stride_recall.png` | 4.5 | M3 STRIDE recall by model/mode (grouped bar) |
| `fig4_6_code_union.png` | 4.6 | M4 SAST/LLM/union recall (N=100) |
| `fig4_7_sevra_vs_frontier.png` | 4.7 | M4 SEVRA recall on reconstructed malicious PRs vs frontier (N = 119) |

Black-box URL scan (M5), for the implementation chapter — the web form that runs an agent scan against a
live URL with no source (captured 2026-12-23, `secai serve`, no scan run):

| File | Figure | Shows |
|---|---|---|
| `web_blackbox_scan_card_light.png` | 3.x | Dynamic-scan card, Options open: live-URL field, authorisation tick, allow-self-signed-TLS tick, seed-login YAML; badge "black-box (live URL)", Run enabled (light) |
| `web_blackbox_scan_card_dark.png` | 3.x | the same card in dark mode |
| `web_blackbox_scan_runtab_light.png` | 3.x | the whole Run-modules tab for context (light) |
| `web_blackbox_scan_runtab_dark.png` | 3.x | the whole Run-modules tab (dark) |

The DSVW screenshot is a crop of the summary header and findings table; the other screenshots show
the wider page and may need cropping before typesetting. All were captured headless via
Playwright (`channel=chrome`) against a read-only `secai serve` on the stored runs.
