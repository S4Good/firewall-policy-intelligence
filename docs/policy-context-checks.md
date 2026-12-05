# Policy context and evidence provenance

This document describes the implemented checks in `src/fpi/adapters/batfish.py`.
It is a description of this synthetic proof of concept, not a claim that Batfish
infers business intent. The engines share operational evidence. Only fixture
ground truth is isolated from detection and read separately by the benchmark.

## P07 — broad access candidate

Python selects enabled permit rules with either a source or destination `/0`, or
protocol `ip` and both source and destination prefixes no longer than `/16`.
Rules linked to an approved policy of type `approved_exception` are excluded from
this candidate check. `findMatchingFilterLines` locates the specific ACL line;
`searchFilters` with `matchLine` asks for a packet that reaches that line after
earlier rules. `filterLineReachability` can additionally show that the explicit
default-deny tail is shadowed.

The conclusion is a **reachable broad-rule candidate**. No complete business
allowlist is present, and no subtraction of required traffic from permitted
traffic is performed. A broad permit or a shadowed default deny alone does not
prove excessive business access. The status remains `candidate`; the witness and
the heuristic are separately identified in evidence.

## P09 — modeled segmentation against the implemented trust baseline

Python selects every zone marked `low` and every zone marked `high` in
`network_zones.csv`. It maps a source zone to an interface whose primary IPv4
network exactly matches that zone. Batfish `reachability` queries enter through
that interface, constrain source/destination IPs to the two zone CIDRs, and seek
`SUCCESS` dispositions. For the returned witness, `testFilters` identifies the
source ingress ACL's permitting line. That line is mapped to the operational rule
using node, ACL and IOS sequence.

The implemented baseline disallows low-to-high traffic unless the permitting
rule links an approved `approved_exception` or `security_requirement` policy.
This is a Python trust-level and policy-link check. The policy records contain IDs,
types, statuses and descriptions; they do not contain a complete machine-readable
packet-level authorization scope. Any such approved link currently suppresses
the finding without checking its exact allowed addresses or services. Consequently
this check cannot establish general business-policy compliance or absence of all
segmentation violations. It emits at most one finding per permitting rule and
uses the first returned witness for attribution.

The saved enterprise witness goes from GUEST toward DATABASE via FW-02 and ends
with `EXITS_NETWORK` on `GigabitEthernet0/1`, toward the directly connected database
subnet. It proves a path in the supplied network model. It does **not** prove that
a host accepts the packet or that a database service is running. `confirmed` here
means confirmed relative to the modeled path and implemented trust baseline.
No live packets were sent.

Approved requirement paths are also sampled for audit visibility. The stored
`reachable` boolean is the actual query result; the historical
`approved_requirement_verified` label refers to this limited check and is not
proof of an exhaustive service/path policy. Blocked results concern only the
modeled source-interface and IP constraints in the query.

## P10 — one shared packet across policy-linked ACLs

Python groups enabled rules that refer to the same approved `security_requirement`.
It selects pairs on different firewalls whose source, destination, protocol and
destination-port spaces overlap. From that intersection it selects one source IP,
one destination IP, a protocol, and a destination port. Batfish `testFilters`
evaluates the selected packet independently against each ordered ACL. Differing
actions establish a disagreement for that packet.

The policy-linkage assumption is that these enforcement scopes should agree on
their common packet space. The policy records do not specify an authoritative
permit/deny action or prove that both devices lie on one live traffic path. A
disagreement therefore requires review with the policy owner. An agreeing sample
does not prove complete equivalence. This is ACL comparison, not an end-to-end
reachability test.

### Policy subjects and actual matching rules

| Field | Meaning |
|---|---|
| `subject_ids` | Policy-linked pair that selected the comparison; stable finding identity |
| `subject_role` | `policy_linked_rules` for P10 |
| `policy_rule_id` | Intended rule linked to the shared requirement |
| `matched_rule_id` | Rule that actually handled the packet under first-match order |
| `matched_sequence_number` | IOS ACL sequence, distinct from a zero-based Batfish line index |
| `mapping_scope` | Snapshot name, node, and ACL filter |
| `mapping_status` | Whether saved line, snapshot and inventory agree |
| `effective_rule_ids` | Distinct mapped effective rules, separate from policy subjects |

In the enterprise case, `ENT-R016` is the FW-01 policy-linked rule at sequence
160. The witness is actually permitted by **ENT-R001 at FW-01-IN sequence 10**.
FW-02 denies the packet at **ENT-R017, FW-02-IN sequence 170**. Remediation must
consider the earlier broad permit as well as the intended policy pair; changing
ENT-R016 alone will not change this witness's FW-01 decision.

The original nested `rule_id` field incorrectly presented the policy subject
beside the actual matched line without distinguishing the roles. The corrected
adapter resolves mappings by `(snapshot, hostname, ACL, sequence)` and checks the
full ACL text against both the snapshot and the rendered operational rule. It
leaves a mapping unresolved when evidence disagrees, instead of guessing. Duplicate
sequence keys within one scope are rejected. The exporter manifest identifies the
snapshot/config layout, but supplies no rule-to-line index; the config and rule
inventory are therefore both required for mapping.

## Correcting archived reports

`refresh_saved_batfish_evidence(report, rules, snapshot_directory)` updates
descriptions and P10 attribution from existing saved answers and matching files.
It makes zero Batfish queries. It preserves finding IDs, policy subject IDs,
statuses, actions and saved flow strings. The returned audit records mappings and
the zero-query method. This is a report correction, not a rerun or a fresh backend
verification; timestamps and original runtime measurements retain their original
assessment meaning.
