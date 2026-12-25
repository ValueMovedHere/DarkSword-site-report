# 0/49646-video.html — Active Reconnaissance & Intelligence Organisation (2026-12-25)

**Status:** staged on new branch `report-0-49646-video-2026-12-25` (staging only; **not committed**). TLP:AMBER (raw console/payload evidence TLP:AMBER+STRICT; detections TLP:GREEN).

## Start here

| Deliverable | Path |
| --- | --- |
| Human-readable main report (scope, chain, graph, timeline, attribution chain, candidates, blocklist/watchlist, gaps, detection mapping, provenance, GB/T 36643 map) | [REPORT.md](REPORT.md) |
| Actor operational patterns & predicted movements (separate Markdown) | [ACTOR-PATTERNS-AND-PREDICTIONS.md](ACTOR-PATTERNS-AND-PREDICTIONS.md) |
| STIX 2.1 machine-readable bundle (TLP 2.0, extension-definition, 1,246 objects) | [stix/oeki-infrastructure-bundle-2026-12-25.json](stix/oeki-infrastructure-bundle-2026-12-25.json) |
| STIX 2.1 unattributed candidates bundle (separate; 0 attribution links to O.E.KI) | [stix/oeki-unattributed-candidates-bundle-2026-12-25.json](stix/oeki-unattributed-candidates-bundle-2026-12-25.json) |
| Infrastructure graph (layered by role, edge confidence) | [SVG](infrastructure-graph.svg) · [PNG](infrastructure-graph.png) · [Mermaid](infrastructure-graph.mmd) · [edge table](infrastructure-graph-edges.csv) |
| Indicator lists (blocklist/watchlist) | [iocs.csv](iocs.csv) (view over STIX indicators; see report §11) |
| Provenance (field-level) and evidence grades | [provenance.csv](provenance.csv) · [evidence-grades.csv](evidence-grades.csv) |
| Detection rules (YARA/Sigma/Suricata + mapping) | [detection/README.md](detection/README.md) |
| STIX notes/validation | [stix/README.md](stix/README.md) · [stix/validation-report.json](stix/validation-report.json) |
| Raw evidence index | [evidence/INDEX.md](evidence/INDEX.md) · sub-reports in [evidence/derived/](evidence/derived/) |
| Reproducible scripts | [scripts/](scripts/) |

## What was done

- Active reconnaissance 2026-12-25 15:36–16:15 UTC against O.E.KI chain anchored at `0/49646-video.html`: DNS/WHOIS/ASN, CT/URLScan/Shodan/public OSINT, HTTP(S)/TLS/JARM/JA3S/favicon, limited port/service probing, headless screenshots, static payload retrieval/analysis, C2 endpoint GET/HEAD/OPTIONS only, operator-console login-page/CSS observation only.
- No exploitation, payload execution, login/credential attempt, form submission, write/delete, brute force or DoS. No target data was written. See report §3 for OPSEC and disclosures.
- Main graph includes **only** nodes linked by an explicit evidence chain to the O.E.KI attack. J.I.N2, `hsylc888[.]com`, adjacent same-kit deployments and the wider adult/gambling network are **excluded** and listed separately (report §10 + candidates STIX bundle).
- Scope ambiguities (“first attack”, “pornographic-page phishing”, two chains, compromised vs operator-aligned) are listed and resolved transparently in report §2.2; no silent interpretation.
- **Repository hygiene:** untracked `k0` (apparent GitHub PAT) was **not read/used/staged**; rotate and remove. See report §3.1/§13.

## Quick validation

```bash
python3 3/stix/validate_bundle.py          # structural + pattern + provenance checks (see stix/README.md)
python3 3/detection/validate_rules.py      # YARA compile/match, Sigma YAML, Suricata structure
python3 3/scripts/compute_metrics.py       # node lifetime / churn / reuse metrics
python3 3/scripts/build_graph.py           # rebuild graph SVG/PNG/Mermaid/edge table
python3 3/scripts/build_stix.py            # rebuild main STIX bundle
python3 3/scripts/build_unattributed_stix.py
```

## Key numbers

- **30 attributed node-level Infrastructure objects** + 5 clusters; **56 indicators** (39 blocklist / 17 watchlist); **47 X509 certs**; **32 payload/landing files**; **897 relationships**; **43 ATT&CK patterns**; 3 Malware; 1 actor/1 intrusion set/1 campaign. STIX validation `ok`.
- **Median active node lifetime:** 57.7 days (right-censored); **churn:** 9 additions : 1 in-window retirement (`sddfgth`) = 9.0 (9:2 including pre-baseline retired `c2-54`); **cross-batch fingerprint reuse:** 9/9 added nodes (100%); **migration pattern:** rolling replacement with parallel redundancy, ASN/host retained.
- **Live core unchanged:** C2 `37ole7no82xtgse[.]icu` / `ryh0o60i5lem3xs[.]icu` → `3.0.239.81`; shared cert renewed 2026-12-22; `pe_worker.js` 1.0.56 (`ba3ff872…`); weifile `cbd2c4cd…`; delivery `tf`/`ttfs` byte-identical; operator console `asfdgf.kjd-ptd[.]com/adm`; beian shell cluster; new `beian.ajhsftee.top` → `95.40.1.80` (JARM/JA3S match).
- **No blocking/cloaking observed**; one transient all-filtered nmap burst result (slow scans succeeded); no persistent adversary response.

## Notes

- Defanged values in human-readable Markdown; actual values in STIX/CSV/raw evidence.
- `kt_ips=194.29.186.134` is our observer egress, not an IOC.
- Screenshots under `3/evidence/screenshots/` are NSFW (adult/gambling lure pages); handle per policy.
- TLP:AMBER+STRICT raw operator-console/backend/payload details; do not publish raw screenshots/CSS/payloads.