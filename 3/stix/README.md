# STIX 2.1 deliverables — O.E.KI / `0/49646-video.html` (2026-12-25)

**TLP:** AMBER (main); AMBER+STRICT on operator/backend/payload objects; GREEN on ATT&CK/detection-related; CLEAR on metadata. Candidate bundle: AMBER. **Staging only — not committed.**

## Files

| File | Purpose |
| --- | --- |
| `oeki-infrastructure-bundle-2026-12-25.json` | **Main bundle** — attributed O.E.KI campaign graph, **1,246 objects**. |
| `oeki-unattributed-candidates-bundle-2026-12-25.json` | **Separate candidates bundle** — 131 objects, every Infrastructure has `x_excluded_from_main_graph: true` and `x_exclusion_reason`; **0 `uses`/`attributed-to`/`indicates` links** to O.E.KI. |
| `oeki-infrastructure-evolution.schema.json` | JSON Schema for the custom property-extension used on Infrastructure. |
| `reference/` | OASIS TLP 2.0 official examples (CLEAR/GREEN/AMBER/AMBER+STRICT/RED + usage) and TLP 2.0 extension schema; copied from `oasis-open/cti-stix-common-objects`. |
| `validate_bundle.py` | Re-runnable validator (IDs, refs, TLP, required fields, evolution schema, indicator patterns, `stix2.parse`, candidate no-attribution check). |
| `validation-report.json` | Latest validator output (`all_ok: true`). |
| `bundle-summary.json`, `candidates-bundle-summary.json` | Counts and top-level summary. |

## Main bundle contents (authoritative graph)

| Type | Count | Notes |
| --- | ---: | --- |
| `infrastructure` | 35 | 5 clusters (`cluster-all`, `cluster-lure`, `cluster-delivery`, `cluster-c2`, `cluster-shell`) + 30 node-level objects; required fields `name`, `infrastructure_types` (controlled values), `first_seen`, `last_seen`, `kill_chain_phases`, `confidence`, `spec_version`; `aliases`, `description`; evolution extension. |
| `relationship` | 897 | `consists-of`, `communicates-with`, `controls`, `uses`, `hosts`, `delivers`, `indicates`, `attributed-to`, `resolves-to`, `belongs-to`, `related-to`; each has `confidence`, `x_admiralty`, `x_evidence_grade`, `x_evidence_refs`, `x_provenance`. |
| `indicator` | 56 | 39 blocklist, 17 watchlist; STIX patterns (validated by `stix2patterns`), `indicates` SRO to target; `x_blocklist_category`, `x_ioc_type`, `x_target_ref`, `x_note`, `x_status`. |
| `domain-name` / `ipv4-addr` / `ipv6-addr` / `url` | 45 / 24 / 3 / 41 | SCOs with `x_first_seen`/`x_last_seen`/`x_blocklist_category`/`x_role`; `resolves-to`/`belongs-to` edges. |
| `x509-certificate` | 47 | C2 old/new, asfdgf, kjd, delivery wildcard, shell/beian, backend, landing certs; `hashes.SHA-256`, serial, issuer, subject, validity, `x_san`, `x_role`, `x_pem_path`. |
| `file` | 32 | Current chain, hidden stages, 13 hashed modules, min.js, landing HTML variants, baselines; SHA-256/size/role/LM. |
| `autonomous-system` | 6 | AS16509 Amazon, AS136907 Huawei Cloud, AS24429 Alibaba/Taobao CDN, AS13335 Cloudflare, AS46844 Sharktech, AS45102 Alibaba (parking). |
| `malware` | 3 | O.E.KI DarkSword chain; pe_worker C2 agent 1.0.56; Coruna-style iOS<18 package (sample_refs → File SCOs). |
| `attack-pattern` | 43 | Enterprise ATT&CK; `external_references` + `kill_chain_phases`; `x_technique_status` used/unconfirmed/not_observed; `x_evidence_refs`. |
| `threat-actor` / `intrusion-set` / `campaign` | 1 / 1 / 1 | O.E.KI tracking labels; **unattributed**; `campaign` → `intrusion-set`/`actor` (attributed-to), uses clusters/malware/ATT&CK; `x_attribution_status`. |
| `email-addr` / `user-account` | 1 / 1 | `477454251@qq.com` shared WHOIS contact/registration identity (not verified human). |
| `marking-definition` | 5 | Official OASIS TLP 2.0 (CLEAR/GREEN/AMBER/AMBER+STRICT/RED) with `extensions.tlp_2_0`. |
| `extension-definition` | 2 | Official TLP 2.0 marking extension (`60a3c5c5…`); O.E.KI infrastructure evolution extension. |
| `identity` / `report` | 1 / 1 | Producer identity; report object references all content objects. |

## Extension-definition: evolution semantics

`extension-definition--<uuid>` (`O.E.KI Infrastructure Evolution Extension`, property-extension) is attached in `extensions` to every attributed Infrastructure object (nodes and clusters):

- `churn_role`: `added` | `replaced` | `reused` | `retired`
- `predecessor_ref` / `successor_ref`: Infrastructure ID or null
- `retired_reason`: `exposed` | `proactive_rotation` | `cost` | `law_enforcement_takedown` | `unknown` | null
- `active_window`: `{first_seen, last_seen, observation_window, status}`
- `reuse_of_fingerprint`: array of `{type, value}` (shared hashes, certs, JARM, template, NS/WHOIS, etc.)

Schema: `oeki-infrastructure-evolution.schema.json`. Validator validates every extension instance against it.

## TLP 2.0 / import notes

- Marking definitions use the official OASIS TLP 2.0 extension IDs (e.g., TLP:AMBER `marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421`) and `extensions['extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d'] = {extension_type:'property-extension', tlp_2_0:'…'}`.
- `stix2` 3.0.1 only natively recognizes TLP 1.0 marking definitions; `validate_bundle.py` validates TLP 2.0 markings structurally and parses all non-marking objects with `stix2.parse(..., allow_custom=True)`. Import into TLP 2.0-aware TIPs (recent OpenCTI/MISP) or map TLP 2.0 → your local TLP 1.0 equivalents (`CLEAR`→`WHITE` if required).
- IDs are deterministic UUIDv5 from the report namespace `https://example.org/oeki/darksword-2026-12-25`, enabling stable `predecessor_ref`/`successor_ref` and reproducible rebuilds; `created`/`modified` fixed to 2026-12-25T16:15:00Z.
- `report` object references all content objects; `object_refs` excludes marking/extension/identity definitions.
- Custom properties are prefixed `x_` and `allow_custom=True`; `x_provenance` per object; field-level provenance in `3/provenance.csv`.

## Candidate bundle

- 21 candidate Infrastructure groups + 47 domains + 4 IPs + 51 `consists-of` relationships + report; all have `x_attribution_scope: 'unattributed_candidate'`, `x_attribution_status: 'not_attributed_to_oeki'`, `x_excluded_from_main_graph: true`, `x_exclusion_reason` and `x_priority`.
- **No** `uses`/`attributed-to`/`indicates` links; validator fails if any appear. The main bundle contains **no** candidate objects. This enforces the exclusion boundary structurally.

## Validation

`python3 3/stix/validate_bundle.py` → `all_ok: true` (main: 1,246 objects; candidates: 131 objects; 0 errors; 0 warnings). Checks: unique IDs/type prefixes; all SRO/report/marking refs resolve; every content object has TLP; Infrastructure required fields; evolution schema; all 56 patterns via `stix2patterns`; `stix2.parse` on every non-marking object; candidate no-attribution invariant.

## Limitations

- STIX expresses the **attributed** graph and evidence grades; it does not replace the human report for caveats/ambiguities (§2.2/§9 of REPORT.md).
- Coruna-style external C2 is unknown/unconfirmed; no fabricated C2 object was added.
- `95.40.1.80` and `18.162.152.59` role/attribution confidence differ (A2/B2 vs shared-host watchlist); `infrastructure_types` reflect primary role observed.
- Attack-pattern `not_observed` items are included only for TA0042 coverage and carry confidence 0; do not read them as used.