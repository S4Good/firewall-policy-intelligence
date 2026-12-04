package main

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"codeberg.org/TauCeti/mangle-go/analysis"
	"codeberg.org/TauCeti/mangle-go/ast"
	"codeberg.org/TauCeti/mangle-go/engine"
	"codeberg.org/TauCeti/mangle-go/factstore"
	"codeberg.org/TauCeti/mangle-go/parse"
	"codeberg.org/TauCeti/mangle-go/provenance"
)

const mangleVersion = "0.7.0"

//go:embed rules.mg
var mangleRules string

type Rule struct {
	ID                    string `json:"rule_id"`
	FirewallID            string `json:"firewall_id"`
	ACLID                 string `json:"acl_id"`
	Direction             string `json:"direction"`
	SequenceNumber        string `json:"sequence_number"`
	SourceCIDR            string `json:"source_cidr"`
	DestinationCIDR       string `json:"destination_cidr"`
	Protocol              string `json:"protocol"`
	DestinationPortStart  string `json:"destination_port_start"`
	DestinationPortEnd    string `json:"destination_port_end"`
	Action                string `json:"action"`
	Enabled               string `json:"enabled"`
	BusinessJustification string `json:"business_justification"`
	ApplicationID         string `json:"application_id"`
	ApplicationStatus     string `json:"application_status"`
	Owner                 string `json:"owner"`
	CreatedDate           string `json:"created_date"`
	LastReviewDate        string `json:"last_review_date"`
	Temporary             string `json:"temporary"`
	ExpirationDate        string `json:"expiration_date"`
	ExpirationDay         int64  `json:"expiration_day"`
	AssessmentDay         int64  `json:"assessment_day"`
	ObservedDays          int64  `json:"observed_days"`
	ExpectedDays          int64  `json:"expected_days"`
	TotalHits             int64  `json:"total_hits"`
	PolicyID              string `json:"policy_id"`
	ApprovedException     *struct {
		PolicyID string `json:"policy_id"`
		Reason   string `json:"reason"`
	} `json:"approved_exception"`
}

type Zone struct {
	ID         string `json:"zone_id"`
	CIDR       string `json:"cidr"`
	TrustLevel string `json:"trust_level"`
}

type Asset struct {
	ID            string `json:"asset_id"`
	ZoneID        string `json:"zone_id"`
	CIDR          string `json:"cidr"`
	ApplicationID string `json:"application_id"`
	Status        string `json:"status"`
}

type Application struct {
	ID     string `json:"application_id"`
	Status string `json:"status"`
}

type BusinessRequirement struct {
	ID     string `json:"policy_id"`
	Name   string `json:"name"`
	Status string `json:"status"`
	Owner  string `json:"owner"`
}

type Approval struct {
	CaseID    string `json:"case_id"`
	RuleID    string `json:"rule_id"`
	Activity  string `json:"activity"`
	Timestamp string `json:"timestamp"`
}

type Exception struct {
	RuleID   string `json:"rule_id"`
	PolicyID string `json:"policy_id"`
	Reason   string `json:"reason"`
}

type Input struct {
	AssessmentDate       string                `json:"assessment_date"`
	Rules                []Rule                `json:"rules"`
	Zones                []Zone                `json:"zones"`
	Assets               []Asset               `json:"assets"`
	Applications         []Application         `json:"applications"`
	BusinessRequirements []BusinessRequirement `json:"business_requirements"`
	Approvals            []Approval            `json:"approvals"`
	Exceptions           []Exception           `json:"exceptions"`
}

type Evidence struct {
	Kind string `json:"kind"`
	Fact string `json:"fact"`
}

type Finding struct {
	FindingID    string     `json:"finding_id"`
	CategoryID   string     `json:"category_id"`
	Status       string     `json:"status"`
	Severity     string     `json:"severity"`
	Confidence   float64    `json:"confidence"`
	SubjectIDs   []string   `json:"subject_ids"`
	Summary      string     `json:"summary"`
	Evidence     []Evidence `json:"evidence"`
	Proof        string     `json:"proof"`
	SourceEngine string     `json:"source_engine"`
}

type Output struct {
	Engine                string    `json:"engine"`
	EngineVersion         string    `json:"engine_version"`
	AnalysisStatus        string    `json:"analysis_status"`
	Findings              []Finding `json:"findings"`
	UnsupportedCategories []struct {
		CategoryID string `json:"category_id"`
		Status     string `json:"status"`
		Reason     string `json:"reason"`
	} `json:"unsupported_categories"`
}

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "mangle assessment error:", err)
		os.Exit(1)
	}
}

func run(args []string, out, errOut io.Writer) error {
	flags := flag.NewFlagSet("fpi-mangle", flag.ContinueOnError)
	flags.SetOutput(errOut)
	inputPath := flags.String("input-json", "", "Normalized operational facts JSON")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *inputPath == "" || flags.NArg() != 0 {
		return errors.New("usage: fpi-mangle -input-json FILE")
	}
	content, err := os.ReadFile(*inputPath)
	if err != nil {
		return fmt.Errorf("read fact input: %w", err)
	}
	var input Input
	if err := json.Unmarshal(content, &input); err != nil {
		return fmt.Errorf("decode fact input: %w", err)
	}
	output, err := evaluate(input)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(out)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	return encoder.Encode(output)
}

func evaluate(input Input) (Output, error) {
	facts, err := buildFacts(input)
	if err != nil {
		return Output{}, err
	}
	source := mangleRules + "\n" + facts
	unit, err := parse.Unit(strings.NewReader(source))
	if err != nil {
		return Output{}, fmt.Errorf("parse Mangle rules and evidence facts: %w", err)
	}
	program, err := analysis.AnalyzeOneUnit(unit, nil)
	if err != nil {
		return Output{}, fmt.Errorf("analyze Mangle program: %w", err)
	}
	store := factstore.NewSimpleInMemoryStore()
	recorder := provenance.NewMemoryRecorder()
	if err := engine.EvalProgram(program, store, engine.WithDerivationRecorder(recorder)); err != nil {
		return Output{}, fmt.Errorf("evaluate Mangle program: %w", err)
	}
	output := Output{
		Engine:         "Google Mangle via codeberg.org/TauCeti/mangle-go",
		EngineVersion:  mangleVersion,
		AnalysisStatus: "completed",
		Findings:       []Finding{},
	}
	output.UnsupportedCategories = []struct {
		CategoryID string `json:"category_id"`
		Status     string `json:"status"`
		Reason     string `json:"reason"`
	}{
		{"P02", "not_implemented", "Redundancy and packet-space reachability are not inferred."},
		{"P03", "not_implemented", "Shadowing requires packet-space semantics beyond these facts."},
		{"P04", "not_implemented", "Partial shadowing requires packet-space semantics."},
		{"P05", "not_implemented", "Conflicts and policy intent are not inferred."},
		{"P07", "not_implemented", "Permissiveness is not inferred; approved exceptions are emitted separately."},
		{"P09", "not_implemented", "No reachability or zone-violation analysis is performed."},
		{"P10", "not_implemented", "Cross-firewall policy equivalence is not evaluated."},
		{"P12", "not_implemented", "Governance checks are implemented separately in Python."},
	}

	for _, spec := range []struct {
		predicate string
		category  string
	}{
		{"duplicate_rule", "P01"},
	} {
		results, err := query(store, spec.predicate, 2)
		if err != nil {
			return Output{}, err
		}
		pairs := map[string]bool{}
		for _, result := range results {
			first, second := result.Args[0].(ast.Constant).Symbol, result.Args[1].(ast.Constant).Symbol
			left, right := first, second
			if right < left {
				left, right = right, left
			}
			key := left + "\x00" + right
			if pairs[key] {
				continue
			}
			pairs[key] = true
			finding, err := makeFinding(program, store, recorder, result, spec.category, "confirmed", "high", 0.98,
				[]string{left, right}, "Enabled rules have identical match fields and action on the same ACL.")
			if err != nil {
				return Output{}, err
			}
			finding.FindingID = "FIND-P01-" + safeID(left) + "-" + safeID(right)
			output.Findings = append(output.Findings, finding)
		}
	}
	for _, spec := range []struct {
		predicate  string
		category   string
		status     string
		severity   string
		confidence float64
		summary    string
		arity      int
	}{
		{"unused_rule_candidate", "P06", "candidate", "medium", 0.55,
			"Complete usage window contains zero observed hits; this is a review candidate, not evidence that removal is safe.", 3},
		{"unknown_usage", "P06", "unknown", "informational", 0.0,
			"Usage observations are incomplete; zero usage cannot be established.", 3},
		{"obsolete_rule_candidate", "P08", "candidate", "medium", 0.65,
			"Rule references an application marked retired; verify dependencies and ownership before action.", 2},
		{"expired_temporary_rule", "P11", "confirmed", "high", 0.95,
			"Temporary rule expiry date precedes the assessment date.", 2},
	} {
		results, err := query(store, spec.predicate, spec.arity)
		if err != nil {
			return Output{}, err
		}
		for _, result := range results {
			ruleID := result.Args[0].(ast.Constant).Symbol
			finding, err := makeFinding(program, store, recorder, result, spec.category, spec.status,
				spec.severity, spec.confidence, []string{ruleID}, spec.summary)
			if err != nil {
				return Output{}, err
			}
			finding.FindingID = "FIND-" + spec.category + "-" + safeID(ruleID)
			output.Findings = append(output.Findings, finding)
		}
	}

	exceptionFacts, err := query(store, "approved_exception", 3)
	if err != nil {
		return Output{}, err
	}
	for _, result := range exceptionFacts {
		ruleID := result.Args[0].(ast.Constant).Symbol
		finding, err := makeFinding(program, store, recorder, result, "P07", "intentional_exception",
			"informational", 1.0, []string{ruleID},
			"Rule has an explicit approved exception; approval does not establish packet reachability.")
		if err != nil {
			return Output{}, err
		}
		finding.FindingID = "EXCEPTION-" + safeID(ruleID)
		output.Findings = append(output.Findings, finding)
	}
	validTemporaryExceptions, err := query(store, "valid_temporary_exception", 2)
	if err != nil {
		return Output{}, err
	}
	for _, result := range validTemporaryExceptions {
		ruleID := result.Args[0].(ast.Constant).Symbol
		finding, err := makeFinding(
			program,
			store,
			recorder,
			result,
			"P11",
			"intentional_exception",
			"informational",
			1.0,
			[]string{ruleID},
			"Temporary rule is in date and has an approval record.",
		)
		if err != nil {
			return Output{}, err
		}
		finding.FindingID = "EXCEPTION-P11-" + safeID(ruleID)
		output.Findings = append(output.Findings, finding)
	}
	sort.Slice(output.Findings, func(i, j int) bool {
		return output.Findings[i].FindingID < output.Findings[j].FindingID
	})
	return output, nil
}

func buildFacts(input Input) (string, error) {
	assessment, err := time.Parse("2006-01-02", input.AssessmentDate)
	if err != nil {
		return "", fmt.Errorf("invalid assessment_date %q: %w", input.AssessmentDate, err)
	}
	var facts strings.Builder
	for _, rule := range input.Rules {
		values := []string{
			rule.ID, rule.FirewallID, rule.ACLID, rule.Direction, rule.SequenceNumber,
			rule.SourceCIDR, rule.DestinationCIDR, rule.Protocol,
			rule.DestinationPortStart, rule.DestinationPortEnd, rule.Enabled,
			rule.ApplicationID, rule.Owner, rule.CreatedDate, rule.LastReviewDate,
			rule.Temporary, rule.ExpirationDate, rule.BusinessJustification, rule.PolicyID,
		}
		fmt.Fprintf(&facts, "firewall_rule(%s).\n", stringArguments(values))
		fmt.Fprintf(&facts, "rule_action(%s, %s).\n", quote(rule.ID), quote(rule.Action))
		fmt.Fprintf(&facts, "rule_order(%s, %s, %s, %s).\n",
			quote(rule.FirewallID), quote(rule.ACLID), quote(rule.SequenceNumber), quote(rule.ID))
		fmt.Fprintf(&facts, "rule_application(%s, %s).\n", quote(rule.ID), quote(rule.ApplicationID))
		if rule.Enabled == "true" && rule.Temporary == "true" && rule.ExpirationDay > 0 {
			fmt.Fprintf(&facts, "temporary_rule_expiry(%s, %d).\n", quote(rule.ID), rule.ExpirationDay)
		}
		if rule.ObservedDays >= 0 && rule.ExpectedDays > 0 {
			fmt.Fprintf(&facts, "usage_observation(%s, %d, %d, %d).\n",
				quote(rule.ID), rule.ObservedDays, rule.ExpectedDays, rule.TotalHits)
		}
	}
	for _, app := range input.Applications {
		fmt.Fprintf(&facts, "application_status(%s, %s).\n", quote(app.ID), quote(app.Status))
	}
	for _, zone := range input.Zones {
		fmt.Fprintf(&facts, "network_zone(%s, %s, %s).\n",
			quote(zone.ID), quote(zone.CIDR), quote(zone.TrustLevel))
	}
	for _, asset := range input.Assets {
		fmt.Fprintf(&facts, "asset(%s, %s, %s, %s, %s).\n",
			quote(asset.ID), quote(asset.ZoneID), quote(asset.CIDR),
			quote(asset.ApplicationID), quote(asset.Status))
	}
	for _, requirement := range input.BusinessRequirements {
		fmt.Fprintf(&facts, "business_requirement(%s, %s, %s, %s).\n",
			quote(requirement.ID), quote(requirement.Name), quote(requirement.Status),
			quote(requirement.Owner))
	}
	for _, approval := range input.Approvals {
		fmt.Fprintf(&facts, "approval_record(%s, %s, %s, %s).\n",
			quote(approval.CaseID), quote(approval.RuleID), quote(approval.Activity),
			quote(approval.Timestamp))
	}
	for _, exception := range input.Exceptions {
		fmt.Fprintf(&facts, "approved_exception(%s, %s, %s).\n",
			quote(exception.RuleID), quote(exception.PolicyID), quote(exception.Reason))
	}
	fmt.Fprintf(&facts, "assessment_day(%d).\n", assessment.Unix()/86400+719163)
	return facts.String(), nil
}

func stringArguments(values []string) string {
	quoted := make([]string, len(values))
	for i, value := range values {
		quoted[i] = quote(value)
	}
	return strings.Join(quoted, ", ")
}

func quote(value string) string {
	return strconv.Quote(value)
}

func query(store factstore.SimpleInMemoryStore, predicate string, arity int) ([]ast.Atom, error) {
	args := make([]ast.BaseTerm, arity)
	for index := range args {
		args[index] = ast.Variable{Symbol: fmt.Sprintf("Arg%d", index)}
	}
	result := []ast.Atom{}
	err := store.GetFacts(ast.NewAtom(predicate, args...), func(fact ast.Atom) error {
		result = append(result, fact)
		return nil
	})
	sort.Slice(result, func(i, j int) bool { return result[i].String() < result[j].String() })
	return result, err
}

func makeFinding(
	program *analysis.ProgramInfo,
	store factstore.SimpleInMemoryStore,
	recorder *provenance.MemoryRecorder,
	fact ast.Atom,
	category, status, severity string,
	confidence float64,
	subjectIDs []string,
	summary string,
) (Finding, error) {
	proofs, err := provenance.BuildFromRecording(
		recorder,
		store,
		fact,
		provenance.Options{MaxProofs: 3, MaxDepth: 64},
	)
	if err != nil {
		return Finding{}, fmt.Errorf("build Mangle proof for %s: %w", fact, err)
	}
	var proof bytes.Buffer
	if err := provenance.Print(&proof, proofs); err != nil {
		return Finding{}, fmt.Errorf("render Mangle proof for %s: %w", fact, err)
	}
	evidence := []Evidence{}
	seen := map[string]bool{}
	var visit func(*provenance.ProofNode)
	visit = func(node *provenance.ProofNode) {
		if node == nil {
			return
		}
		if node.Kind == provenance.KindEDB {
			line := node.Fact.String()
			if !seen[line] {
				seen[line] = true
				evidence = append(evidence, Evidence{Kind: "mangle_edb_fact", Fact: line})
			}
		}
		for _, premise := range node.Premises {
			visit(premise)
		}
	}
	for _, item := range proofs {
		visit(item)
	}
	sort.Slice(evidence, func(i, j int) bool { return evidence[i].Fact < evidence[j].Fact })
	return Finding{
		CategoryID:   category,
		Status:       status,
		Severity:     severity,
		Confidence:   confidence,
		SubjectIDs:   subjectIDs,
		Summary:      summary,
		Evidence:     evidence,
		Proof:        proof.String(),
		SourceEngine: "mangle-go",
	}, nil
}

func safeID(value string) string {
	return strings.NewReplacer("/", "-", "\\", "-", " ", "-", ":", "-").Replace(value)
}
