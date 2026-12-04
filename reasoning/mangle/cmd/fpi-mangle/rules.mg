Decl firewall_rule(R, FW, ACL, Direction, Sequence, Source, Destination, Protocol, PortStart, PortEnd, Enabled, App, Owner, Created, Reviewed, Temporary, Expiration, Justification, Policy) bound [/string, /string, /string, /string, /string, /string, /string, /string, /string, /string, /string, /string, /string, /string, /string, /string, /string, /string, /string].
Decl rule_action(R, Action) bound [/string, /string].
Decl rule_order(FW, ACL, Sequence, R) bound [/string, /string, /string, /string].
Decl rule_application(R, App) bound [/string, /string].
Decl application_status(App, Status) bound [/string, /string].
Decl network_zone(Zone, CIDR, Trust) bound [/string, /string, /string].
Decl asset(Asset, Zone, CIDR, App, Status) bound [/string, /string, /string, /string, /string].
Decl business_requirement(Policy, Name, Status, Owner) bound [/string, /string, /string, /string].
Decl usage_observation(R, ObservedDays, ExpectedDays, TotalHits) bound [/string, /number, /number, /number].
Decl temporary_rule_expiry(R, ExpirationDay) bound [/string, /number].
Decl assessment_day(Day) bound [/number].
Decl approval_record(CaseID, R, Activity, Timestamp) bound [/string, /string, /string, /string].
Decl approved_exception(R, Policy, Reason) bound [/string, /string, /string].
Decl enabled_rule_match(R, FW, ACL, Direction, Source, Destination, Protocol, PortStart, PortEnd, Action) bound [/string, /string, /string, /string, /string, /string, /string, /string, /string, /string].
Decl duplicate_rule(R1, R2) bound [/string, /string].
Decl unused_rule_candidate(R, ObservedDays, TotalHits) bound [/string, /number, /number].
Decl unknown_usage(R, ObservedDays, ExpectedDays) bound [/string, /number, /number].
Decl obsolete_rule_candidate(R, App) bound [/string, /string].
Decl expired_temporary_rule(R, ExpirationDay) bound [/string, /number].
Decl valid_temporary_exception(R, ExpirationDay) bound [/string, /number].

enabled_rule_match(R, FW, ACL, Direction, Source, Destination, Protocol, PortStart, PortEnd, Action) :-
  firewall_rule(R, FW, ACL, Direction, Sequence, Source, Destination, Protocol, PortStart, PortEnd, "true", App, Owner, Created, Reviewed, Temporary, Expiration, Justification, Policy),
  rule_action(R, Action).

duplicate_rule(R1, R2) :-
  enabled_rule_match(R1, FW, ACL, Direction, Source, Destination, Protocol, PortStart, PortEnd, Action),
  enabled_rule_match(R2, FW, ACL, Direction, Source, Destination, Protocol, PortStart, PortEnd, Action),
  R1 != R2.

unused_rule_candidate(R, ObservedDays, TotalHits) :-
  usage_observation(R, ObservedDays, ObservedDays, TotalHits),
  TotalHits = 0.

unknown_usage(R, ObservedDays, ExpectedDays) :-
  usage_observation(R, ObservedDays, ExpectedDays, TotalHits),
  ObservedDays < ExpectedDays.

obsolete_rule_candidate(R, App) :-
  rule_application(R, App),
  application_status(App, "retired").

expired_temporary_rule(R, ExpirationDay) :-
  temporary_rule_expiry(R, ExpirationDay),
  assessment_day(AssessmentDay),
  ExpirationDay < AssessmentDay.

valid_temporary_exception(R, ExpirationDay) :-
  temporary_rule_expiry(R, ExpirationDay),
  assessment_day(AssessmentDay),
  ExpirationDay >= AssessmentDay,
  approval_record(CaseID, R, "approved", Timestamp).
