package main

import "time"

type Severity string

const (
	SeverityInfo     Severity = "INFO"
	SeverityLow      Severity = "LOW"
	SeverityMedium   Severity = "MEDIUM"
	SeverityHigh     Severity = "HIGH"
	SeverityCritical Severity = "CRITICAL"
)

type Confidence string

const (
	ConfidenceLow    Confidence = "LOW"
	ConfidenceMedium Confidence = "MEDIUM"
	ConfidenceHigh   Confidence = "HIGH"
)

type Report struct {
	Scanner              string      `json:"scanner"`
	Version              string      `json:"version"`
	Target               string      `json:"target"`
	GeneratedAt          time.Time   `json:"generated_at"`
	FilesAnalyzed        int         `json:"files_analyzed"`
	RulesRun             int         `json:"rules_run"`
	DependenciesScanned  int         `json:"dependencies_scanned"`
	DependencyScanStatus string      `json:"dependency_scan_status"`
	BaselineUsed         bool        `json:"baseline_used"`
	NewFindings          int         `json:"new_findings"`
	Findings             []Finding   `json:"findings"`
	ScanErrors           []ScanError `json:"scan_errors"`
	StatusMessage        string      `json:"status_message"`
}

type OWASPCoverage struct {
	Code        string
	Name        string
	Status      string
	Rules       string
	ReviewItems []string
}

type OWASPCoverageSummary struct {
	Partial      int
	ManualReview int
}

func owaspCoverage() []OWASPCoverage {
	return []OWASPCoverage{
		{Code: "A01:2025", Name: "Broken Access Control", Status: "PARTIAL", Rules: "SSRF, request path traversal, and permissive file modes", ReviewItems: []string{"Verify every protected route enforces authorization on the server.", "Verify tenant and resource ownership checks cannot be bypassed by changing identifiers."}},
		{Code: "A02:2025", Name: "Security Misconfiguration", Status: "PARTIAL", Rules: "TLS verification/version, missing server/client timeouts, and direct default HTTP listeners", ReviewItems: []string{"Review CORS, security headers, server configs initialized outside literals, request-context deadlines, and production debug settings."}},
		{Code: "A03:2025", Name: "Software Supply Chain Failures", Status: "PARTIAL", Rules: "Go dependency versions checked against OSV", ReviewItems: []string{"Review CI workflow permissions, pinned third-party actions, artifact provenance, and release process."}},
		{Code: "A04:2025", Name: "Cryptographic Failures", Status: "PARTIAL", Rules: "MD5/SHA-1 use", ReviewItems: []string{"Verify security-sensitive randomness uses crypto/rand, passwords use a password KDF, and keys have controlled storage and rotation."}},
		{Code: "A05:2025", Name: "Injection", Status: "PARTIAL", Rules: "Dynamic SQL, shell commands, request-derived outbound URLs and file paths", ReviewItems: []string{"Review framework-specific template, LDAP, and other interpreter sinks that are outside the current Go rules."}},
		{Code: "A06:2025", Name: "Insecure Design", Status: "MANUAL REVIEW", ReviewItems: []string{"Review abuse cases, authorization boundaries, rate limits, transaction limits, and business invariants."}},
		{Code: "A07:2025", Name: "Authentication Failures", Status: "PARTIAL", Rules: "JWT none-algorithm and credential-like literals", ReviewItems: []string{"Review token expiry, issuer/audience validation, password hashing, session invalidation, and MFA requirements."}},
		{Code: "A08:2025", Name: "Software or Data Integrity Failures", Status: "MANUAL REVIEW", ReviewItems: []string{"Verify downloaded updates and build artifacts are authenticated before use or release."}},
		{Code: "A09:2025", Name: "Security Logging and Alerting Failures", Status: "PARTIAL", Rules: "Credential-like variables passed to standard log and slog package functions", ReviewItems: []string{"Verify security events are logged, logs are access-controlled, and alerts cover relevant attacks."}},
		{Code: "A10:2025", Name: "Mishandling of Exceptional Conditions", Status: "PARTIAL", Rules: "Discarded results from selected error-returning standard library calls", ReviewItems: []string{"Review remaining error paths, timeouts, resource limits, and failures for data leaks or unsafe fallback behavior."}},
	}
}

func owaspCoverageSummary() OWASPCoverageSummary {
	var summary OWASPCoverageSummary
	for _, category := range owaspCoverage() {
		switch category.Status {
		case "PARTIAL":
			summary.Partial++
		case "MANUAL REVIEW":
			summary.ManualReview++
		}
	}
	return summary
}

type ScanError struct {
	Path    string `json:"path"`
	Message string `json:"message"`
}

type Finding struct {
	RuleID           string     `json:"rule_id"`
	Title            string     `json:"title"`
	Description      string     `json:"description"`
	Severity         Severity   `json:"severity"`
	Confidence       Confidence `json:"confidence"`
	OWASP            []string   `json:"owasp,omitempty"`
	CWE              []string   `json:"cwe,omitempty"`
	CVE              []string   `json:"cve,omitempty"`
	Component        string     `json:"component,omitempty"`
	InstalledVersion string     `json:"installed_version,omitempty"`
	FixedVersion     string     `json:"fixed_version,omitempty"`
	References       []string   `json:"references,omitempty"`
	Fingerprint      string     `json:"fingerprint,omitempty"`
	Baseline         bool       `json:"baseline,omitempty"`
	Location         Location   `json:"location"`
	Evidence         string     `json:"evidence,omitempty"`
	Code             []CodeLine `json:"code,omitempty"`
	Impact           string     `json:"impact,omitempty"`
	Recommendation   string     `json:"recommendation,omitempty"`
}

type CodeLine struct {
	Number int    `json:"number"`
	Text   string `json:"text"`
	Focus  bool   `json:"focus"`
}

type Location struct {
	Path      string `json:"path"`
	StartLine int    `json:"start_line"`
	EndLine   int    `json:"end_line,omitempty"`
}
