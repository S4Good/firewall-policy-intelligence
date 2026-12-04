package main

import (
	"strings"
	"testing"
)

func TestEvidenceBackedFindings(t *testing.T) {
	input := Input{
		AssessmentDate: "2026-12-04",
		Rules: []Rule{
			{ID: "R-DUP-1", FirewallID: "FW-1", ACLID: "IN", Direction: "inbound",
				SourceCIDR: "10.0.0.0/24", DestinationCIDR: "10.1.0.0/24",
				Protocol: "tcp", DestinationPortStart: "443", DestinationPortEnd: "443",
				Action: "permit", Enabled: "true", ApplicationID: "APP-1",
				ApplicationStatus: "active", ObservedDays: 365, ExpectedDays: 365},
			{ID: "R-DUP-2", FirewallID: "FW-1", ACLID: "IN", Direction: "inbound",
				SourceCIDR: "10.0.0.0/24", DestinationCIDR: "10.1.0.0/24",
				Protocol: "tcp", DestinationPortStart: "443", DestinationPortEnd: "443",
				Action: "permit", Enabled: "true", ApplicationID: "APP-1",
				ApplicationStatus: "active", ObservedDays: 365, ExpectedDays: 365},
			{ID: "R-ZERO", FirewallID: "FW-2", ACLID: "IN", Direction: "inbound",
				Action: "deny", Enabled: "true", ApplicationID: "APP-2",
				ObservedDays: 365, ExpectedDays: 365, TotalHits: 0},
			{ID: "R-MISSING", FirewallID: "FW-2", ACLID: "IN", Direction: "inbound",
				Action: "permit", Enabled: "true", ApplicationID: "APP-2",
				ObservedDays: 10, ExpectedDays: 365, TotalHits: 0},
			{ID: "R-RETIRED", FirewallID: "FW-3", ACLID: "IN", Direction: "inbound",
				Action: "permit", Enabled: "true", ApplicationID: "APP-OLD",
				ApplicationStatus: "retired"},
			{ID: "R-EXPIRED", FirewallID: "FW-4", ACLID: "IN", Direction: "inbound",
				Action: "permit", Enabled: "true", Temporary: "true",
				ExpirationDay: 739648, ExpirationDate: "2026-02-01"},
			{ID: "R-CURRENT", FirewallID: "FW-4", ACLID: "IN", Direction: "inbound",
				Action: "permit", Enabled: "true", Temporary: "true",
				ExpirationDay: 740013, ExpirationDate: "2027-02-01"},
			{ID: "R-VALID-EXCEPTION", FirewallID: "FW-5", ACLID: "IN", Direction: "inbound",
				Action: "permit", Enabled: "true", Temporary: "true",
				ExpirationDay: 740013, ExpirationDate: "2027-02-01"},
		},
		Applications: []Application{
			{ID: "APP-1", Status: "active"},
			{ID: "APP-2", Status: "active"},
			{ID: "APP-OLD", Status: "retired"},
		},
		Exceptions: []Exception{
			{RuleID: "R-ZERO", PolicyID: "POL-EX", Reason: "Approved exception."},
		},
		Approvals: []Approval{
			{CaseID: "CASE-1", RuleID: "R-VALID-EXCEPTION", Activity: "approved"},
		},
	}

	got, err := evaluate(input)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, finding := range got.Findings {
		found[finding.CategoryID+":"+finding.Status+":"+strings.Join(finding.SubjectIDs, ",")] = true
		if finding.SourceEngine != "mangle-go" {
			t.Fatalf("unexpected source engine: %s", finding.SourceEngine)
		}
		if finding.Status != "intentional_exception" && len(finding.Evidence) == 0 {
			t.Fatalf("finding has no extensional evidence: %+v", finding)
		}
	}
	if !found["P01:confirmed:R-DUP-1,R-DUP-2"] {
		t.Fatalf("duplicate finding missing: %+v", got.Findings)
	}
	if !found["P06:candidate:R-ZERO"] {
		t.Fatalf("zero-hit candidate missing: %+v", got.Findings)
	}
	if !found["P06:unknown:R-MISSING"] {
		t.Fatalf("incomplete-telemetry unknown missing: %+v", got.Findings)
	}
	if !found["P08:candidate:R-RETIRED"] {
		t.Fatalf("retired-app candidate missing: %+v", got.Findings)
	}
	if !found["P11:confirmed:R-EXPIRED"] || found["P11:confirmed:R-CURRENT"] {
		t.Fatalf("temporary expiry classification incorrect: %+v", got.Findings)
	}
	if !found["P07:intentional_exception:R-ZERO"] {
		t.Fatalf("approved exception not preserved: %+v", got.Findings)
	}
	if !found["P11:intentional_exception:R-VALID-EXCEPTION"] {
		t.Fatalf("valid approved temporary exception not preserved: %+v", got.Findings)
	}
	var duplicateProof string
	for _, finding := range got.Findings {
		if finding.CategoryID == "P01" {
			duplicateProof = finding.Proof
		}
	}
	if !strings.Contains(duplicateProof, "by rule") {
		t.Fatalf("expected genuine Mangle proof tree, got %q", duplicateProof)
	}
}

func TestRejectInvalidAssessmentDate(t *testing.T) {
	_, err := evaluate(Input{AssessmentDate: "not-a-date"})
	if err == nil {
		t.Fatal("expected invalid assessment date to fail")
	}
}
