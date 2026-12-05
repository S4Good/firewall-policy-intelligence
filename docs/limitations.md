# Limitations and boundaries

FPI implements a synthetic proof of concept using Batfish, Go/Mangle, DuckDB, OPI and
separate Python governance checks. Its HTML reports and dashboard describe evidence from
those components. All company data, usage counters and process events are synthetic.
The reference benchmark is **not evidence of production accuracy**.

## Model boundaries

The supported rule schema uses IPv4, ordered first-match stateless ACLs,
source/destination CIDRs, `ip`/TCP/UDP/ICMP, and optional TCP/UDP destination-port
ranges. The external synthetic-data repository exports full Cisco IOS device snapshots
with interfaces, ACL attachments, OSPF routing, connected networks and explicit default
deny. Batfish parses and analyzes that supplied model.

Stateful session inspection, return-traffic inference, IPv6, NAT, object/service groups,
vendor-specific object expansion and time-based ACL activation are outside this model.
The rule schema does not model logging behavior, source-port constraints, TCP-flag
conditions, fragments or ICMP-type conditions. Enabled temporary rules are exported as
static ACL entries with expiry remarks; calendar expiry is assessed from metadata and
is not enforced by the packet-filter model. Disabled rules are omitted by the external
exporter. The older provisional ACL-only exporter retained in FPI is not the producer of
the full device snapshots used by the saved assessment.

An exported manifest remains marked unverified until a separate Batfish run records its
parse and analysis results. A successful parse does not establish production fidelity.
Batfish's modeled success dispositions can end at a subnet or network boundary: the saved
P09 witness ends with `EXITS_NETWORK`. It does not verify destination-host or application
delivery, and the assessment sends no live traffic probes.

## Policy and measurement limits

- P07 combines a broad-scope heuristic with a reachable-line witness, not a complete
  comparison against business requirements.
- P09 applies an implemented low-to-high trust baseline. A linked approved policy can
  suppress a finding without a complete packet-level authorization check.
- P10 compares one shared test packet per policy-linked rule pair. Agreement on that
  sample is not exhaustive equivalence. Policy subjects and actual matching rules can differ.
- Zero observed hits do not establish safe removal. Historical hits on rules referencing
  retired applications do not establish post-retirement use without temporal correlation.
- Governance observations depend on supplied metadata and events. They are reported
  separately from rule/policy findings; multiple records can concern the same rule.

See [policy-context-checks.md](policy-context-checks.md) for the exact supplementary logic.
Finding severity expresses priority within this constructed scenario, not measured risk
to a real organization. Changes require separate dependency and operational review.

## Validation scope and saved evidence

The 50-rule reference fixture contains selected annotated controls. Strict classification
requires the expected status; detection-only matching accepts either confirmed or
candidate for the same category and complete subject-rule set. Status disagreements stay
visible. Zero negative-control collisions is not zero false positives among all emitted
records. The benchmark does not establish accuracy on all reference rules, the 800-rule
enterprise dataset or a real network. See [benchmarking.md](benchmarking.md).

The components collaborate through operational inputs and evidence; they are not
independent validators. Ground-truth expectations are isolated from detection and read
only by the optional benchmark comparison.

Saved component status and runtime describe the recorded assessment. They do not prove
that the local Batfish backend or Go runtime is available now. Offline report corrections
reuse saved answers and identify their provenance; they do not count as a new engine run.
If Batfish is unavailable for a new assessment, dependent analysis is reported as not
assessed rather than substituted with invented output.
