# Firewall Policy Intelligence — Detailed Technical Assessment

> **Synthetic Enterprise Notice:** This report assesses the synthetic dataset for **Nexora GmbH**, a **fictional enterprise** maintained in the independent `synthetic-firewall-enterprise` repository. All firewalls, network configurations, telemetry, and change-management logs are synthetic. This is a read-only assessment; no firewall configurations were modified and no production systems were accessed. **Priorities describe simulated scenarios, not findings about a real organization.** **No accuracy claim is made for unlabeled enterprise records.**

## 1. Executive Summary

- **Dataset ID:** `enterprise` (synthetic: `True`)
- **Dataset Assessment Date:** `2026-12-04`
- **Execution Provenance:** `fresh_engine_execution` — Fresh local engine execution
- **Engine Execution Timestamp (UTC):** `2026-12-05T18:25:48Z`
- **Report Generated Timestamp (UTC):** `2026-12-05T18:25:48Z`
- **Category Coverage:** **12 / 12** problem categories genuinely evaluated.
- **Scope Assessed:** **5 firewalls**, **800 firewall rules** (800 enabled, 0 disabled, 2 temporary), **8 network zones**, **25 applications**, **150 assets**, **292,000 daily usage records**, and **500 change requests** (2,037 events).
- **Rule/policy assessment (P01–P11):** 85 records: **11 confirmed**, **43 candidate**, 29 unknown and 2 exceptions.
- **Governance assessment (P12):** **975 records**, including 975 confirmed process/review observations.
- **Combined assessment records:** 1,060, referencing 799 unique subject rules. Governance records dominate this count; it is not the number of packet-filtering defects. A rule can be referenced in several categories. Unknowns and approved exceptions are separate from defects.
- **Unique-rule register:** [rule_summary.csv](rule_summary.csv) lists each referenced rule once with its categories, record counts and evidence roles.
- **Usage Telemetry Completeness (DuckDB):** **99.68%** complete (291,075 / 292,000); **771 / 800** rules (96.38%) have full 365-day coverage.
- **Batfish Packet-Space & Reachability Status:** Batfish execution: completed (`Batfish 2026.08.27.3685`): 5 device configs parsed (`PASSED`), 0 init issues, 0 parse warnings, 10 Layer 3 edges, 141 routes.
- **Total Pipeline Execution Time:** 14.853 s.

## 2. Scope, Architecture, and Engine Attribution

1. **Python + DuckDB:** Operational ingestion, strict IPv4 schema validation, normalization, and SQL usage-telemetry completeness/zero-hit analytics.
2. **Batfish / Pybatfish (`127.0.0.1:9996`):** Cisco IOS device parsing, OSPF routing and Layer 3 topology modeling, `filterLineReachability` (P03), differential `compareFilters` (P02), `findMatchingFilterLines` + `searchFilters` (P04, P05, P07), modeled boundary `reachability` + `testFilters` (P09), and cross-firewall `testFilters` (P10).
3. **Go + Google Mangle (`codeberg.org/TauCeti/mangle-go` v0.7.0):** Declarative policy reasoning with extensional provenance proofs for P01, P06, P08, P11, and approved exceptions.
4. **Open Process Intelligence (`open-process-intelligence` v0.1.0):** Directly-follows process discovery, variants, case throughput, and potential bottleneck transitions.
5. **FPI Custom Governance Checks (`fpi-custom-governance-check`):** Separate deterministic checks for P12 (unapproved implementations, review SLA > 30 d, review interval > 180 d, missing owner/justification).
6. **Supplementary policy logic:** Python selects broad-access candidates for P07, applies a low-to-high-trust baseline for P09, and links shared policy subjects for P10. These components collaborate; they are not independent validators. See [policy-context-checks.md](../../docs/policy-context-checks.md). The P09 trace exits the modeled network toward Database; it does not establish host/service delivery.
7. **Ground-Truth Isolation:** Detection engines never read `*_expected_findings.json`; ground truth is loaded solely by `fpi.benchmarking.compare` when `--benchmark` is passed.

## 3. Engine Availability, Execution Time, and Coverage Matrix

### Engine Availability and Runtime

| Engine | Version | Execution status | Analysis Status | Runtime | Scope |
|---|---|---|---|---:|---|
| Batfish / Pybatfish (`pybatfish`) | `2026.08.27.3685` | Batfish snapshot parsed and verified. | `parsed` | 11.126 s | Cisco IOS ACL parsing, packet-space shadowing/redundancy/conflict, broad-access checks, cross-firewall comparison, and routed reachability (P02, P03, P04, P05, P07, P09, P10). |
| Google Mangle via codeberg.org/TauCeti/mangle-go (`mangle-go`) | `0.7.0` | available | `completed` | 1.644 s | Declarative logic for P01, P06, P08, P11 and approved exceptions with proofs. |
| DuckDB Telemetry Analytics (`duckdb`) | `2.0.1` | available | `completed` | 0.102 s | SQL aggregation of rule usage telemetry completeness and zero-hit windows. |
| Open Process Intelligence (`opi`) | `0.1.0` | available | `completed` | 0.059 s | Change-request process discovery, variants, throughput, and bottlenecks. |
| FPI Custom Governance Checks (`fpi-custom-governance-check`) | `1.0` | available | `completed` | 0.747 s | Deterministic policy checks (separate from OPI) for P12 approval, SLA, review freshness, and required metadata. |

Listed components total 13.679 s; pipeline wall-clock is 14.853 s. The remaining 1.174 s covers work outside component timers, including ingestion, normalization, aggregation and orchestration. Timings were recorded during this assessment execution; report rendering is outside the assessment timer.

### Assessment Coverage Matrix (P01–P12)

| Category | Title | State | Engine | Total | Confirmed | Candidate | Unknown | Exceptions | Detail |
|---|---|---|---|---:|---:|---:|---:|---:|---|
| `P01` | Duplicate rules | `executed` | mangle-go | 1 | 1 | 0 | 0 | 0 | Exact enabled duplicate rule detection on same firewall/ACL with provenance proofs. |
| `P02` | Redundant rules | `executed` | pybatfish | 5 | 0 | 5 | 0 | 0 | Batfish filterLineReachability and differential compareFilters verified removal equivalence for same-action redundant rules. |
| `P03` | Fully shadowed rules | `executed` | pybatfish | 5 | 5 | 0 | 0 | 0 | Batfish filterLineReachability identified unreachable shadowed filter lines. |
| `P04` | Partially shadowed rules | `executed` | pybatfish | 2 | 0 | 2 | 0 | 0 | Batfish findMatchingFilterLines and searchFilters proved intercepted and remaining reachable packet spaces. |
| `P05` | Conflicting rules | `executed` | pybatfish | 2 | 2 | 0 | 0 | 0 | Batfish findMatchingFilterLines and searchFilters proved opposing-action conflicts with concrete witness flows. |
| `P06` | Unused rules | `executed` | mangle-go; duckdb | 33 | 0 | 4 | 29 | 0 | DuckDB SQL telemetry rollup and Mangle logic: complete-window zero-hit as candidate, incomplete telemetry as unknown. |
| `P07` | Overly permissive rules | `executed` | pybatfish+policy-context; mangle-go | 2 | 0 | 1 | 0 | 1 | Python selected broad rules; Batfish supplied a matching permitted witness. This is a scope heuristic, not a comparison with complete business requirements. Mangle surfaced approved exceptions separately. |
| `P08` | Obsolete rules | `executed` | mangle-go | 31 | 0 | 31 | 0 | 0 | Retired-application linkage detection as review candidate with provenance proofs. |
| `P09` | Segmentation violations | `executed` | pybatfish+policy-context | 1 | 1 | 0 | 0 | 0 | Python applied a low-to-high zone-trust baseline; Batfish reachability and testFilters supplied a modeled forwarding witness. EXITS_NETWORK is a boundary result, not proof of destination host/service delivery or authoritative policy intent. |
| `P10` | Cross-firewall inconsistencies | `executed` | pybatfish+policy-context | 1 | 1 | 0 | 0 | 0 | Batfish testFilters compared effective actions across firewalls linked to shared security requirements. |
| `P11` | Expired temporary rules | `executed` | mangle-go | 2 | 1 | 0 | 0 | 1 | Expired temporary rule confirmation and in-date approved temporary exceptions. |
| `P12` | Governance failures | `executed` | fpi-custom-governance-check | 975 | 975 | 0 | 0 | 0 | Deterministic checks for unapproved changes, overdue review SLAs, stale reviews, and missing owner/justification metadata. |

### Batfish Snapshot Parsing, Topology, and Reachability Diagnostics

- **Backend Status:** `available` — **Batfish snapshot parsed and verified.**
- **Analysis Status:** `parsed`
- **Questions Executed:** `fileParseStatus, initIssues, parseWarning, viConversionWarning, interfaceProperties, layer3Edges, routes, filterLineReachability, compareFilters, findMatchingFilterLines, searchFilters, reachability, testFilters`
- **Diagnostics:** `5` files parsed (`PASSED`), `0` init issues, `0` parse warnings, `0` conversion warnings, `28` interfaces, `10` Layer 3 edges, `141` routes.
- **P02 Differential `compareFilters`:** `{'executed': True, 'candidates_tested': 5, 'differing_flow_rows': 0}`

#### Batfish Modeled Segmentation Reachability Checks

| Source Zone | Destination Zone | Reachable | Permitting Rule | Status |
|---|---|---|---|---|
| `GUEST` | `DATABASE` | `True` | `ENT-R015` | `violation_confirmed` |
| `GUEST` | `MANAGEMENT` | `False` | `—` | `blocked_verified` |
| `BACKUP` | `SERVER` | `True` | `ENT-R033` | `approved_requirement_verified` |

#### Batfish Cross-Firewall Policy Consistency Checks (`testFilters`)

| Policy ID | Policy-linked Rules | Witness Actions | Consistent for Probe |
|---|---|---|---|
| `POL-CONSISTENT` | `ENT-R031, ENT-R032` | `FW-03: PERMIT, FW-04: PERMIT` | `True` |
| `POL-CUSTOMER-API` | `ENT-R016, ENT-R017` | `FW-01: PERMIT, FW-02: DENY` | `False` |

## 4. Actual Enterprise Findings

### Findings by Category and Status

| Category | Title | Classification Status | Count |
|---|---|---|---:|
| `P01` | Duplicate rules | `confirmed` | 1 |
| `P02` | Redundant rules | `candidate` | 5 |
| `P03` | Fully shadowed rules | `confirmed` | 5 |
| `P04` | Partially shadowed rules | `candidate` | 2 |
| `P05` | Conflicting rules | `confirmed` | 2 |
| `P06` | Unused rules | `candidate` | 4 |
| `P06` | Unused rules | `unknown` | 29 |
| `P07` | Overly permissive rules | `candidate` | 1 |
| `P07` | Overly permissive rules | `intentional_exception` | 1 |
| `P08` | Obsolete rules | `candidate` | 31 |
| `P09` | Segmentation violations | `confirmed` | 1 |
| `P10` | Cross-firewall inconsistencies | `confirmed` | 1 |
| `P11` | Expired temporary rules | `confirmed` | 1 |
| `P11` | Expired temporary rules | `intentional_exception` | 1 |
| `P12` | Governance failures | `confirmed` | 975 |

### Assessment Records by Firewall

Device counts are not additive: a cross-firewall record appears under every involved device, while the global total counts its finding ID once.

| Firewall | Name | Location | Rules | Affected | Total | Confirmed | Candidate | Unknown | Exceptions |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| `FW-01` | Perimeter Firewall | Dresden | 187 | 186 | 260 | 239 | 12 | 8 | 1 |
| `FW-02` | Internal Firewall | Dresden | 156 | 156 | 200 | 194 | 0 | 5 | 1 |
| `FW-03` | Branch Firewall | Munich | 153 | 153 | 221 | 186 | 30 | 5 | 0 |
| `FW-04` | Data Center Firewall | Frankfurt | 153 | 153 | 190 | 184 | 0 | 6 | 0 |
| `FW-05` | Backup Firewall | Frankfurt | 151 | 151 | 190 | 184 | 1 | 5 | 0 |

### Telemetry Completeness (DuckDB), Obsolete References, and Temporary Rules

- **Telemetry (DuckDB v2.0.1):** 291,075 / 292,000 complete (99.68%); 925 missing rows; 4 complete-window zero-hit rules (`ENT-R002, ENT-R004, ENT-R006, ENT-R011`); 2,751,070 observed hits.
- **Obsolete References:** 1 retired application (`APP-13`), 6 decommissioned assets, 31 rules referencing retired apps (31 have historical 107,110 observed hits); 0 direct /32 CIDR matches; 7 broad CIDR overlaps. Historical window totals do not establish post-retirement use. Validate inventory, retirement timing and dependencies before changes; finding severity does not quantify the disruption risk of removing the rule.
- **Temporary Rules:** 2 total (1 expired `P11 confirmed`, 1 approved in-date exception). Enabled temporary rules are exported to Cisco IOS ACLs with expiry remarks, noting IOS stateless ACLs do not enforce calendar expiry automatically.

### Custom Governance Violations (Separate from OPI)

- **Origin:** `FPI deterministic policy checks (not OPI findings)` | **Total:** 975 across 799 unique rules | Thresholds: SLA = 30 d, review interval = 180 d.

| Governance Violation Reason | Count |
|---|---:|
| Change log explicitly records implementation without approval. | 125 |
| Required ownership or business justification is missing. | 1 |
| Review occurred after the configured review SLA. | 50 |
| Rule review date exceeds the configured review interval. | 799 |

## 5. Process Intelligence (Genuine OPI Results)

- **Engine:** Open Process Intelligence `v0.1.0` (0.059 s) | **Cases:** 500 | **Events:** 2,037
- **Throughput:** Mean **13.88 d**, Median **4.00 d**, P90 **33.60 d**, Max **100.00 d**.

| # | Process Variant | Cases | Share (%) |
|---:|---|---:|---:|
| 1 | `request_submitted` -> `approved` -> `change_implemented` -> `review_completed` | 321 | 64.2% |
| 2 | `request_submitted` -> `change_implemented_without_approval` -> `review_completed` | 125 | 25.0% |
| 3 | `request_submitted` -> `approved` -> `rework_requested` -> `resubmitted` -> `approved` -> `change_implemented` -> `review_completed` | 54 | 10.8% |

| Source Activity | Target Activity | Freq | Mean | Median | P90 | Max |
|---|---|---:|---:|---:|---:|---:|
| `change_implemented_without_approval` | `review_completed` | 125 | 13.04 d | 3.00 d | 46.40 d | 99.00 d |
| `change_implemented` | `review_completed` | 375 | 11.39 d | 2.00 d | 27.40 d | 98.00 d |
| `approved` | `change_implemented` | 375 | 1.00 d | 1.00 d | 1.00 d | 1.00 d |
| `approved` | `rework_requested` | 54 | 1.00 d | 1.00 d | 1.00 d | 1.00 d |
| `request_submitted` | `approved` | 375 | 1.00 d | 1.00 d | 1.00 d | 1.00 d |
| `request_submitted` | `change_implemented_without_approval` | 125 | 1.00 d | 1.00 d | 1.00 d | 1.00 d |
| `resubmitted` | `approved` | 54 | 1.00 d | 1.00 d | 1.00 d | 1.00 d |
| `rework_requested` | `resubmitted` | 54 | 1.00 d | 1.00 d | 1.00 d | 1.00 d |

## 6. Genuine Engine Evidence (Batfish & Mangle)

### `FIND-P02-ENT-R002` — P02 (candidate, `pybatfish`)

- **Subjects:** `ENT-R002`
- **Summary:** Batfish filterLineReachability and differential compareFilters verified that removing same-action rule ENT-R002 produces zero filtering behavior change on FW-01:FW-01-IN. Classified as candidate pending hit-counter, logging, and owner review.
- **Review:** Review the Batfish differential equivalence proof with the ACL owner before scheduling removal of the redundant rule.

```json
[
  {
    "blocking_lines": [
      "10 permit tcp 10.10.0.0 0.0.255.255 10.20.0.0 0.0.255.255 eq 443"
    ],
    "blocking_rule_ids": [
      "ENT-R001"
    ],
    "differential_differences_count": 0,
    "filter": "FW-01-IN",
    "kind": "batfish_differential_compare_filters",
    "node": "fw-01",
    "questions": [
      "filterLineReachability",
      "compareFilters"
    ],
    "redundant_line": "20 permit tcp 10.10.0.0 0.0.255.255 10.20.0.0 0.0.255.255 eq 443"
  }
]
```

### `FIND-P03-ENT-R002` — P03 (confirmed, `pybatfish`)

- **Subjects:** `ENT-R002`
- **Summary:** Batfish filterLineReachability confirmed rule ENT-R002 is completely unreachable on FW-01:FW-01-IN, shadowed by ENT-R001.
- **Review:** Inspect the blocking preceding rule(s) with the firewall engineer to determine whether the shadowed rule should be reordered or retired.

```json
[
  {
    "blocking_lines": [
      "10 permit tcp 10.10.0.0 0.0.255.255 10.20.0.0 0.0.255.255 eq 443"
    ],
    "blocking_rule_ids": [
      "ENT-R001"
    ],
    "different_action": false,
    "filter": "FW-01-IN",
    "kind": "batfish_filter_line_reachability",
    "node": "fw-01",
    "question": "filterLineReachability",
    "reason": "BLOCKING_LINES",
    "unreachable_action": "PERMIT",
    "unreachable_line": "20 permit tcp 10.10.0.0 0.0.255.255 10.20.0.0 0.0.255.255 eq 443"
  }
]
```

### `FIND-P04-ENT-R008` — P04 (candidate, `pybatfish`)

- **Subjects:** `ENT-R008`
- **Summary:** Batfish searchFilters proved partial shadowing on ENT-R008 (FW-01:FW-01-IN): earlier opposing-action rule(s) ENT-R007 intercept part of its match space while remaining packets still reach this rule.
- **Review:** Review both the intercepted packet subset and remaining reachable subset with the service owner to confirm whether the preceding opposing rule is intentional.

```json
[
  {
    "filter": "FW-01-IN",
    "intercepting_rules": [
      {
        "earlier_action": "DENY",
        "earlier_line": "70 deny tcp 10.10.31.0 0.0.0.127 10.20.31.0 0.0.0.255 eq 9443",
        "earlier_rule_id": "ENT-R007",
        "intercepted_witness_flow": "start=fw-01 [10.10.31.0:49152->10.20.31.0:9443 TCP (SYN)]"
      }
    ],
    "kind": "batfish_partial_shadowing",
    "node": "fw-01",
    "questions": [
      "findMatchingFilterLines",
      "searchFilters"
    ],
    "remaining_reachable_witness_flow": "start=fw-01 [10.10.31.128:49152->10.20.31.0:9443 TCP (SYN)]",
    "rule_id": "ENT-R008",
    "rule_line": "80 permit tcp 10.10.31.0 0.0.0.255 10.20.31.0 0.0.0.255 eq 9443"
  }
]
```

### `FIND-P05-ENT-R007-ENT-R008` — P05 (confirmed, `pybatfish`)

- **Subjects:** `ENT-R007`, `ENT-R008`
- **Summary:** Batfish searchFilters confirmed opposing-action conflict between ENT-R007 (deny, seq 70) and ENT-R008 (permit, seq 80) on FW-01:FW-01-IN.
- **Review:** Escalate overlapping permit/deny rules to Security Architecture to resolve policy intent and document any intentional override as an approved exception.

```json
[
  {
    "conflict_witness_flow": "start=fw-01 [10.10.31.0:49152->10.20.31.0:9443 TCP (SYN)]",
    "earlier_action": "DENY",
    "earlier_line": "70 deny tcp 10.10.31.0 0.0.0.127 10.20.31.0 0.0.0.255 eq 9443",
    "earlier_rule_id": "ENT-R007",
    "filter": "FW-01-IN",
    "kind": "batfish_search_filters_conflict",
    "later_action": "PERMIT",
    "later_line": "80 permit tcp 10.10.31.0 0.0.0.255 10.20.31.0 0.0.0.255 eq 9443",
    "later_rule_id": "ENT-R008",
    "node": "fw-01",
    "questions": [
      "findMatchingFilterLines",
      "searchFilters"
    ]
  }
]
```

### `FIND-P07-ENT-R012` — P07 (candidate, `pybatfish+policy-context`)

- **Subjects:** `ENT-R012`
- **Summary:** Batfish found a packet reaching broad permit rule ENT-R012. Python flagged its configured scope and found no linked approved exception. This is a review candidate; excess access against a complete business allowlist has not been proved.
- **Review:** Review the broad permitted scope with the application owner and Security Architecture to narrow source/destination CIDRs and service ports or document a formal approved exception.

```json
[
  {
    "approved_exception_present": false,
    "business_requirement_complement_checked": false,
    "filter": "FW-05-IN",
    "heuristic": "source or destination /0; or protocol ip with both prefix lengths <=16; enabled permit without a linked approved exception",
    "kind": "batfish_overly_permissive_witness",
    "line": "120 permit ip any any",
    "node": "fw-05",
    "policy_basis": "broad_scope_heuristic_with_approved_exception_lookup",
    "questions": [
      "findMatchingFilterLines",
      "searchFilters",
      "filterLineReachability"
    ],
    "shadows_explicit_default_deny": true,
    "supplementary_engine": "fpi-policy-context",
    "witness_flow": "start=fw-05 [10.0.0.0:49152->8.8.8.8:80 TCP (SYN)]"
  }
]
```

### `FIND-P09-ENT-R015` — P09 (confirmed, `pybatfish+policy-context`)

- **Subjects:** `ENT-R015`
- **Summary:** Batfish found a successful modeled forwarding path from low-trust zone GUEST toward high-trust zone DATABASE. The permitting rule has no linked approved policy, violating the implemented trust baseline. This does not verify delivery to a destination host or application service.
- **Review:** Review the modeled low-to-high trust path against the authoritative segmentation policy with Network Security and the application owner.

```json
[
  {
    "authorization_check": "Any linked approved_exception or security_requirement suppresses a finding; the policy record does not define a complete packet-level allowlist.",
    "destination_zone": "DATABASE",
    "host_or_service_delivery_verified": false,
    "kind": "batfish_modeled_reachability",
    "modeled_dispositions": [
      "EXITS_NETWORK"
    ],
    "permitting_filter": "fw-02:FW-02-IN",
    "permitting_line": "150 permit tcp 10.70.0.0 0.0.255.255 10.30.0.0 0.0.255.255 eq 5432",
    "policy_basis": "implemented_zone_trust_baseline",
    "policy_sources": [
      "network_zones.csv: trust_level",
      "firewall_rules.csv: security_policy_id of the permitting rule",
      "security_policies.json: approved policy IDs and types"
    ],
    "questions": [
      "reachability",
      "testFilters"
    ],
    "source_zone": "GUEST",
    "start_location": "@enter(fw-02[GigabitEthernet0/0])",
    "supplementary_engine": "fpi-zone-trust-policy",
    "trace_summary": "['EXITS_NETWORK\\n1. node: fw-02\\n  RECEIVED(GigabitEthernet0/0)\\n  PERMITTED(FW-02-IN (INGRESS_FILTER))\\n  FORWARDED(Forwarded out interface: GigabitEthernet0/1, Routes: [connected (Network: 10.30.0.0/16, Next Hop: interface GigabitEthernet0/1)])\\n  TRANSMITTED(GigabitEthernet0/1)\\n  EXITS_NETWORK(Output Interface: GigabitEthernet0/1, Resolved Next Hop IP: 10.30.0.0)']",
    "witness_flow": "start=fw-02 interface=GigabitEthernet0/0 [10.70.0.0:49152->10.30.0.0:5432 TCP (SYN)]"
  }
]
```

### `FIND-P10-ENT-R016-ENT-R017` — P10 (confirmed, `pybatfish+policy-context`)

- **Subjects:** `ENT-R016`, `ENT-R017`
- **Summary:** Batfish testFilters confirmed cross-firewall policy inconsistency for POL-CUSTOMER-API: FW-01:FW-01-IN effectively PERMITs while FW-02:FW-02-IN effectively DENYs one shared test packet. Policy-linked rules and effective matching rules are identified separately in the evidence.
- **Review:** Review the effective matched rules together with the policy-linked rules. An earlier rule may determine the action before the intended rule can match.

```json
[
  {
    "comparison_scope": "one_shared_test_packet_per_policy_rule_pair",
    "firewall_a": {
      "action": "PERMIT",
      "filter": "FW-01-IN",
      "flow": "start=fw-01 [10.10.50.1:49152->10.20.50.1:443 TCP (SYN)]",
      "mapping_scope": {
        "filter": "FW-01-IN",
        "node": "fw-01",
        "snapshot": "enterprise-v011"
      },
      "mapping_source": "snapshot_config_and_operational_rule_inventory",
      "mapping_status": "matched",
      "matched_line": "10 permit tcp 10.10.0.0 0.0.255.255 10.20.0.0 0.0.255.255 eq 443",
      "matched_rule_id": "ENT-R001",
      "matched_sequence_number": 10,
      "node": "fw-01",
      "policy_rule_id": "ENT-R016"
    },
    "firewall_b": {
      "action": "DENY",
      "filter": "FW-02-IN",
      "flow": "start=fw-02 [10.10.50.1:49152->10.20.50.1:443 TCP (SYN)]",
      "mapping_scope": {
        "filter": "FW-02-IN",
        "node": "fw-02",
        "snapshot": "enterprise-v011"
      },
      "mapping_source": "snapshot_config_and_operational_rule_inventory",
      "mapping_status": "matched",
      "matched_line": "170 deny tcp 10.10.50.0 0.0.0.255 10.20.50.0 0.0.0.255 eq 443",
      "matched_rule_id": "ENT-R017",
      "matched_sequence_number": 170,
      "node": "fw-02",
      "policy_rule_id": "ENT-R017"
    },
    "kind": "batfish_cross_firewall_test_filters",
    "policy_id": "POL-CUSTOMER-API",
    "policy_linkage_assumption": "Rules linked to the same approved security requirement are expected to agree on their overlapping packet scope.",
    "question": "testFilters",
    "supplementary_engine": "fpi-policy-linkage"
  }
]
```

### `EXCEPTION-ENT-R013` — P07 (intentional_exception, `mangle-go`)

- **Subjects:** `ENT-R013`
- **Summary:** Rule has an explicit approved exception; approval does not establish packet reachability.

```text
proof 1 of 1:
  approved_exception("ENT-R013","POL-EXCEPTION","Approved broad management-plane exception in the synthetic fixture.")  (/proof/d2a511b134fd20899c7d56a6df8d3009)
    [EDB]
```

### `EXCEPTION-P11-ENT-R034` — P11 (intentional_exception, `mangle-go`)

- **Subjects:** `ENT-R034`
- **Summary:** Temporary rule is in date and has an approval record.

```text
proof 1 of 1:
  valid_temporary_exception("ENT-R034",740012)  (/proof/7522cf914bc73750752a6db4bf94f70f) [partial]
    by rule /rule/66607ade8293d602392c02ba5f0d3cd7:  valid_temporary_exception(R,ExpirationDay) :- temporary_rule_expiry(R,ExpirationDay), assessment_day(AssessmentDay), :ge(ExpirationDay,AssessmentDay), approval_record(CaseID,R,"approved",Timestamp).
    with AssessmentDay=739954, CaseID="CHG-00323", ExpirationDay=740012, R="ENT-R034", Timestamp="2026-03-18T00:00:00+00:00"
    premises:
      temporary_rule_expiry("ENT-R034",740012)  (/proof/1cbc3dbecb4743e0534ec61fbf1b5ca3)
        [EDB]
      assessment_day(739954)  (/proof/d6961932c200000ff23202a78b47b61c)
        [EDB]
      approval_record("CHG-00323","ENT-R034","approved","2026-03-18T00:00:00+00:00")  (/proof/e069df371cabaed4dd5510e86182bf34)
        [EDB]
```

### `FIND-P01-ENT-R001-ENT-R002` — P01 (confirmed, `mangle-go`)

- **Subjects:** `ENT-R001`, `ENT-R002`
- **Summary:** Enabled rules have identical match fields and action on the same ACL.

```text
proof 1 of 1:
  duplicate_rule("ENT-R001","ENT-R002")  (/proof/3ec610eb862265004fa1158fcc99507f)
    by rule /rule/9505000cd0e6a41063007a2b5de287e9:  duplicate_rule(R1,R2) :- enabled_rule_match(R1,FW,ACL,Direction,Source,Destination,Protocol,PortStart,PortEnd,Action), enabled_rule_match(R2,FW,ACL,Direction,Source,Destination,Protocol,PortStart,PortEnd,Action), R1 != R2.
    with ACL="FW-01-IN", Action="permit", Destination="10.20.0.0/16", Direction="inbound", FW="FW-01", PortEnd="443", PortStart="443", Protocol="tcp", R1="ENT-R001", R2="ENT-R002", Source="10.10.0.0/16"
    premises:
      enabled_rule_match("ENT-R001","FW-01","FW-01-IN","inbound","10.10.0.0/16","10.20.0.0/16","tcp","443","443","permit")  (/proof/975e48e3b3454c326edb8ac6e9cae9a6)
        by rule /rule/ddef099e984ff8e525125b796e4402b9:  enabled_rule_match(R,FW,ACL,Direction,Source,Destination,Protocol,PortStart,PortEnd,Action) :- firewall_rule(R,FW,ACL,Direction,Sequence,Source,Destination,Protocol,PortStart,PortEnd,"true",App,Owner,Created,Reviewed,Temporary,Expiration,Justification,Policy), rule_action(R,Action).
        with ACL="FW-01-IN", Action="permit", App="APP-02", Created="2024-01-15", Destination="10.20.0.0/16", Direction="inbound", Expiration="", FW="FW-01", Justification="Approved broad HTTPS access for employee applications.", Owner="Network-Operations", Policy="", PortEnd="443", PortStart="443", Protocol="tcp", R="ENT-R001", Reviewed="2026-06-01", Sequence="10", Source="10.10.0.0/16", Temporary="false"
        premises:
          firewall_rule("ENT-R001","FW-01","FW-01-IN","inbound","10","10.10.0.0/16","10.20.0.0/16","tcp","443","443","true","APP-02","Network-Operations","2024-01-15","2026-06-01","false","","Approved broad HTTPS access for employee applications.","")  (/proof/bbc0e73828eb2eabb446f987a1370384)
            [EDB]
          rule_action("ENT-R001","permit")  (/proof/148110f2b1574c8d7014759c1d14992a)
            [EDB]
      enabled_rule_match("ENT-R002","FW-01","FW-01-IN","inbound","10.10.0.0/16","10.20.0.0/16","tcp","443","443","permit")  (/proof/66dc7423d87d153868bc8f2c9e195967)
        by rule /rule/ddef099e984ff8e525125b796e4402b9:  enabled_rule_match(R,FW,ACL,Direction,Source,Destination,Protocol,PortStart,PortEnd,Action) :- firewall_rule(R,FW,ACL,Direction,Sequence,Source,Destination,Protocol,PortStart,PortEnd,"true",App,Owner,Created,Reviewed,Temporary,Expiration,Justification,Policy), rule_action(R,Action).
        with ACL="FW-01-IN", Action="permit", App="APP-02", Created="2024-01-15", Destination="10.20.0.0/16", Direction="inbound", Expiration="", FW="FW-01", Justification="Approved broad HTTPS access for employee applications.", Owner="Network-Operations", Policy="", PortEnd="443", PortStart="443", Protocol="tcp", R="ENT-R002", Reviewed="2026-06-01", Sequence="20", Source="10.10.0.0/16", Temporary="false"
        premises:
          firewall_rule("ENT-R002","FW-01","FW-01-IN","inbound","20","10.10.0.0/16","10.20.0.0/16","tcp","443","443","true","APP-02","Network-Operations","2024-01-15","2026-06-01","false","","Approved broad HTTPS access for employee applications.","")  (/proof/38f50413e5bd7acbeba2c74a53050384)
            [EDB]
          rule_action("ENT-R002","permit")  (/proof/43abeecd5e9c9b31ae40354ad5e01e3a)
            [EDB]
```

### `FIND-P06-ENT-R001` — P06 (unknown, `mangle-go`)

- **Subjects:** `ENT-R001`
- **Summary:** Usage observations are incomplete; zero usage cannot be established.

```text
proof 1 of 1:
  unknown_usage("ENT-R001",345,365)  (/proof/1ec070b9479f99ed065d666afc7e5ac5) [partial]
    by rule /rule/fc105ba5ccfb5633d0035a9a7db1867a:  unknown_usage(R,ObservedDays,ExpectedDays) :- usage_observation(R,ObservedDays,ExpectedDays,TotalHits), :lt(ObservedDays,ExpectedDays).
    with ExpectedDays=365, ObservedDays=345, R="ENT-R001", TotalHits=3249
    premises:
      usage_observation("ENT-R001",345,365,3249)  (/proof/e46b430954a56b2ac17d196911ad70e6)
        [EDB]
```

### `FIND-P06-ENT-R002` — P06 (candidate, `mangle-go`)

- **Subjects:** `ENT-R002`
- **Summary:** Complete usage window contains zero observed hits; this is a review candidate, not evidence that removal is safe.

```text
proof 1 of 1:
  unused_rule_candidate("ENT-R002",365,0)  (/proof/72438c441ef949b98896591f778b8c87)
    by rule /rule/442dc183b6ca49ba4757d680618e8bf0:  unused_rule_candidate(R,ObservedDays,TotalHits) :- usage_observation(R,ObservedDays,ObservedDays,TotalHits), TotalHits = 0.
    with ObservedDays=365, R="ENT-R002", TotalHits=0
    premises:
      usage_observation("ENT-R002",365,365,0)  (/proof/12e2f94a96f1eb8b9301d1fbe370def2)
        [EDB]
```

### `FIND-P08-ENT-R0063` — P08 (candidate, `mangle-go`)

- **Subjects:** `ENT-R0063`
- **Summary:** Rule references an application marked retired; verify dependencies and ownership before action.

```text
proof 1 of 1:
  obsolete_rule_candidate("ENT-R0063","APP-13")  (/proof/b46e4396bb8daf8ab2867a308fffe5b8)
    by rule /rule/2ea522f045ccb73a4cf317a86c1cc65a:  obsolete_rule_candidate(R,App) :- rule_application(R,App), application_status(App,"retired").
    with App="APP-13", R="ENT-R0063"
    premises:
      rule_application("ENT-R0063","APP-13")  (/proof/f94d7ca543bea9b5c64cb4002cd13136)
        [EDB]
      application_status("APP-13","retired")  (/proof/2285c4bbaf239f5cd5c54a5e49a648d5)
        [EDB]
```

## 7. Reference Benchmark on Annotated Controls (P01–P12)

Evaluated against `reference_expected_findings.json` (50 rules). Reference controls validate engine behavior and **do not measure accuracy on unlabeled enterprise rules**.

- **Exact classification:** 10/12; **detection only:** 12/12. Exact classification requires the same category, rule set and status; detection accepts confirmed or candidate for the same positive control.
- Negative-control collisions concern annotated negatives only. They are not global false-positive estimates. Unlabeled fixture and enterprise records are not scored as positives or negatives.
- Confirmed truth cases: **9** | Strict confirmed matches: **7** | Conservative candidate-only: **2**
- Candidate truth matches: **3 / 3** | Unknown cases matched: **1 / 1**
- Intentional exceptions: **2 / 2** | Negative-control collisions: **0**

| Cat | Title | Positive (Expected -> Observed) | Negative (Expected -> Observed) | Negative collisions | Strict misses | Detection misses | Engines |
|---|---|---|---|---:|---:|---:|---|
| `P01` | Duplicate rules | `REF-R001,REF-R002: confirmed->confirmed` | `REF-R020,REF-R021: no_finding->not_detected` | 0 | 0 | 0 | `mangle-go` |
| `P02` | Redundant rules | `REF-R004: candidate->candidate` | `REF-R022: no_finding->not_detected` | 0 | 0 | 0 | `pybatfish` |
| `P03` | Fully shadowed rules | `REF-R006: confirmed->confirmed` | `REF-R023: no_finding->not_detected` | 0 | 0 | 0 | `pybatfish` |
| `P04` | Partially shadowed rules | `REF-R008: candidate->candidate` | `REF-R024,REF-R025: no_finding->not_detected` | 0 | 0 | 0 | `pybatfish` |
| `P05` | Conflicting rules | `REF-R009,REF-R010: confirmed->confirmed` | `REF-R026,REF-R027: no_finding->not_detected` | 0 | 0 | 0 | `pybatfish` |
| `P06` | Unused rules | `REF-R011: confirmed->candidate` | `REF-R029: no_finding->not_detected` | 0 | 1 | 0 | `mangle-go` |
| `P07` | Overly permissive rules | `REF-R012: candidate->candidate` | `REF-R013: no_finding->intentional_exception` | 0 | 0 | 0 | `mangle-go, pybatfish+policy-context` |
| `P08` | Obsolete rules | `REF-R014: confirmed->candidate` | `REF-R030: no_finding->not_detected` | 0 | 1 | 0 | `mangle-go` |
| `P09` | Segmentation violations | `REF-R015: confirmed->confirmed` | `REF-R033: no_finding->not_detected` | 0 | 0 | 0 | `pybatfish+policy-context` |
| `P10` | Cross-firewall inconsistencies | `REF-R016,REF-R017: confirmed->confirmed` | `REF-R031,REF-R032: no_finding->not_detected` | 0 | 0 | 0 | `pybatfish+policy-context` |
| `P11` | Expired temporary rules | `REF-R018: confirmed->confirmed` | `REF-R034: no_finding->intentional_exception` | 0 | 0 | 0 | `mangle-go` |
| `P12` | Governance failures | `REF-R019: confirmed->confirmed` | `REF-R035: no_finding->not_detected` | 0 | 0 | 0 | `fpi-custom-governance-check` |

- **Discrepancy `P06` (REF-R011):** Truth `confirmed` vs Engine `candidate` (ground truth unmodified). The fixture describes a confirmed zero-hit observation over the covered window, while the engine returns candidate. Observation certainty and permission to remove a rule are separate questions: human change review does not itself justify this status disagreement. Preserve both labels and count the exact-status mismatch; zero observed hits do not establish that the rule is unnecessary.
- **Discrepancy `P08` (REF-R014):** Truth `confirmed` vs Engine `candidate` (ground truth unmodified). The fixture labels the retired-application reference confirmed, while the engine returns candidate. A retired inventory reference can be observed without proving that access is obsolete or safe to remove. Historical rule hits require checking their dates against retirement and validating application mapping; they do not alone prove post-retirement application activity. Preserve and score the mismatch.

## 8. Prioritized Human Review for the Synthetic Scenario

1. **Access review — Validate the Trust-Baseline Finding (`P09`):** Review and validate low-trust (`GUEST`) to high-trust (`DATABASE`) TCP/5432 forwarding against authoritative policy; the modeled trace reaches a modeled boundary, not a live service.
2. **High — Resolve Conflicts, Cross-Firewall Drift, Expiry & Governance (`P05`, `P10`, `P11`, `P12`, `P01`, `P03`):** Reconcile opposing permit/deny pairs, align `POL-CUSTOMER-API` across `FW-01` and `FW-02`, remediate expired temporary rules, audit unapproved changes, and complete overdue rule attestations.
3. **Review — Assess Candidates (`P02`, `P04`, `P06`, `P07`, `P08`):** Narrow broad wildcard access (`P07`), review differential-equivalent redundant lines (`P02`) and partial shadowing (`P04`), and verify owners/traffic before acting on zero-hit (`P06`) or retired-application (`P08`) candidates.
4. **Operational Hygiene — Restore Telemetry Blind Spots (`P06 unknown`):** Fix incomplete daily hit-counter collection before evaluating utilization.

## 9. Remaining Limitations

- **Fictional Synthetic Data Only:** Nexora GmbH is a fictional enterprise; synthetic results do not establish production accuracy.
- **Unlabeled Enterprise Records:** No accuracy claim is made for unlabeled enterprise rules.
- **Stateless IPv4 ACL Model:** Stateful session tracking, return traffic, NAT, IPv6, object groups, and dynamic time-based ACL expiry are not modeled.
- **Read-Only Assessment:** No automatic firewall modifications are performed; all remediation requires qualified human review and formal change control.
