# Mangle fact schema

The Go component evaluates the maintained `codeberg.org/TauCeti/mangle-go` v0.7.0
implementation, pinned in `reasoning/mangle/go.mod`. Python normalizes the external
operational inputs and passes a JSON transport file to the Go executable. Go renders
ground facts as safely quoted Mangle source, parses and analyzes the fixed rule set,
evaluates it with Mangle, then emits JSON findings with proof trees from Mangle's
`provenance.BuildFromRecording`.

All IDs and descriptive fields use Mangle `/string` constants. Day counts are `/number`
values using Python-compatible ordinal days; usage summaries are computed from the
daily source records and retain both observed and expected day counts.

| Predicate | Schema | Source |
|---|---|---|
| `firewall_rule/19` | `(RuleID, FirewallID, ACLID, Direction, Sequence, SourceCIDR, DestinationCIDR, Protocol, PortStart, PortEnd, Enabled, ApplicationID, Owner, CreatedDate, LastReviewDate, Temporary, ExpirationDate, Justification, PolicyID)` | Rule inventory |
| `rule_action/2` | `(RuleID, Action)` | Rule inventory |
| `rule_order/4` | `(FirewallID, ACLID, Sequence, RuleID)` | Ordered rule inventory |
| `rule_application/2` | `(RuleID, ApplicationID)` | Rule inventory |
| `application_status/2` | `(ApplicationID, Status)` | Application inventory |
| `network_zone/3` | `(ZoneID, CIDR, TrustLevel)` | Zone inventory |
| `asset/5` | `(AssetID, ZoneID, CIDR, ApplicationID, Status)` | Asset inventory |
| `business_requirement/4` | `(PolicyID, Name, Status, Owner)` | Security policies |
| `usage_observation/4` | `(RuleID, CompleteDays, ExpectedDays, SumOfObservedHits)` | Deterministic rollup of usage records; missing samples are not converted to zero |
| `temporary_rule_expiry/2` | `(RuleID, ExpirationOrdinalDay)` | Enabled temporary rules with an explicit expiry |
| `assessment_day/1` | `(AssessmentOrdinalDay)` | Dataset manifest |
| `approval_record/4` | `(CaseID, RuleID, Activity, Timestamp)` | Approval and explicit unapproved-implementation events |
| `approved_exception/3` | `(RuleID, PolicyID, Reason)` | Only a policy explicitly typed `approved_exception` |
| `enabled_rule_match/10` | `(RuleID, FirewallID, ACLID, Direction, SourceCIDR, DestinationCIDR, Protocol, PortStart, PortEnd, Action)` | Derived by Mangle from enabled rule/action facts |

Initial Mangle queries:

* **P01:** exact enabled match-field and action equality on one firewall/ACL. Pair IDs are
  canonicalized in the JSON adapter. It does not evaluate address aliases or packet spaces.
* **P06:** a complete observation window with a sum of zero produces `candidate`; fewer
  complete days produce `unknown`. A zero hit count never asserts removal safety.
* **P08:** a rule linked to a retired application produces `candidate`, not a confirmed
  obsolete decision.
* **P11:** expiry before the assessment day is confirmed; an in-date temporary rule with
  an approval event is represented as an intentional exception.

Each derived result includes extensional facts and a rule/binding provenance tree.
Unsupported categories are listed in engine output, not silently approximated. These facts
cannot establish routed network reachability, ACL attachment, intent beyond the supplied
policy records, or removal equivalence.

