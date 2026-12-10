package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

var version = "0.1.0"

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "build-sentry:", err)
		if errors.Is(err, errFindingsThreshold) {
			os.Exit(1)
		}
		os.Exit(2)
	}
}

func run(args []string, stdout io.Writer) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		_, err := fmt.Fprintln(stdout, "Usage: build-sentry scan [--offline] [--fail-on severity] [--baseline report.json] [--format html|json|sarif|text] [--output file] [path]\n       build-sentry version")
		return err
	}
	if args[0] == "version" || args[0] == "--version" {
		_, err := fmt.Fprintln(stdout, version)
		return err
	}
	if args[0] != "scan" {
		return errors.New("unknown command; use `build-sentry help` for usage")
	}
	flags := flag.NewFlagSet("scan", flag.ContinueOnError)
	flags.SetOutput(stdout)
	flags.Usage = func() {
		fmt.Fprintln(stdout, "Usage: build-sentry scan [options] [path]")
		flags.PrintDefaults()
	}
	format := flags.String("format", "html", "Report format: html, json, sarif, or text")
	output := flags.String("output", "", "Write the report to a file instead of stdout")
	offline := flags.Bool("offline", false, "Skip online Go dependency vulnerability checks")
	failOn := flags.String("fail-on", "never", "Fail on new findings at or above: critical, high, medium, low, info, never")
	baselinePath := flags.String("baseline", "", "Compare findings with a previous BuildSentry JSON report")
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() > 1 {
		return errors.New("scan accepts one target directory")
	}
	threshold, err := parseSeverityThreshold(*failOn)
	if err != nil {
		return err
	}

	target := "."
	if flags.NArg() == 1 {
		target = flags.Arg(0)
	}
	absoluteTarget, err := filepath.Abs(target)
	if err != nil {
		return fmt.Errorf("resolve target: %w", err)
	}
	info, err := os.Stat(absoluteTarget)
	if err != nil {
		return fmt.Errorf("open target: %w", err)
	}
	if !info.IsDir() {
		return errors.New("target must be a directory")
	}

	filesAnalyzed, findings, scanErrors, err := analyzeGo(absoluteTarget)
	if err != nil {
		return fmt.Errorf("analyze Go source: %w", err)
	}
	dependenciesScanned, dependencyStatus, dependencyFindings, dependencyErrors := scanGoDependencies(absoluteTarget, *offline)
	findings = append(findings, dependencyFindings...)
	scanErrors = append(scanErrors, dependencyErrors...)
	rulesRun := 0
	if filesAnalyzed > 0 {
		rulesRun = goRuleCount
	}
	if dependencyStatus == "complete" || dependencyStatus == "partial" {
		rulesRun++
	}
	statusMessage := fmt.Sprintf("Go static analysis ran %d rules across %d parsed files. Findings are heuristic; no findings does not prove the target is secure.", rulesRun, filesAnalyzed)
	if filesAnalyzed == 0 {
		statusMessage = "No Go source files were analyzed."
	}
	if len(scanErrors) > 0 {
		statusMessage = fmt.Sprintf("Analysis may be incomplete: %d source or dependency checks reported errors. Review scan errors before relying on these results.", len(scanErrors))
	}
	switch dependencyStatus {
	case "complete":
		statusMessage += fmt.Sprintf(" Checked %d Go module dependencies against OSV.", dependenciesScanned)
	case "partial", "failed":
		statusMessage += " Go dependency vulnerability results are incomplete."
	case "manifest_missing":
		statusMessage += " go.mod was not found; dependency checks were skipped."
	case "skipped_offline":
		statusMessage += " Dependency checks were skipped by --offline."
	}
	sort.Slice(scanErrors, func(i, j int) bool { return scanErrors[i].Path < scanErrors[j].Path })
	report := Report{
		Scanner:              "BuildSentry",
		Version:              version,
		Target:               filepath.Base(absoluteTarget),
		GeneratedAt:          time.Now().UTC(),
		FilesAnalyzed:        filesAnalyzed,
		RulesRun:             rulesRun,
		DependenciesScanned:  dependenciesScanned,
		DependencyScanStatus: dependencyStatus,
		Findings:             findings,
		ScanErrors:           scanErrors,
		StatusMessage:        statusMessage,
	}
	if err := applyBaseline(&report, *baselinePath); err != nil {
		return err
	}
	if report.BaselineUsed {
		report.StatusMessage += fmt.Sprintf(" Baseline comparison found %d new findings.", report.NewFindings)
	}

	var content []byte
	switch strings.ToLower(strings.TrimSpace(*format)) {
	case "html":
		content, err = renderHTML(report)
	case "json":
		content, err = json.MarshalIndent(report, "", "  ")
	case "sarif":
		content, err = renderSARIF(report)
	case "text":
		content = []byte(renderText(report))
	default:
		return fmt.Errorf("unsupported format %q; choose html, json, sarif, or text", *format)
	}
	if err != nil {
		return fmt.Errorf("render report: %w", err)
	}
	content = append(content, '\n')

	if strings.TrimSpace(*output) == "" {
		if _, err := stdout.Write(content); err != nil {
			return fmt.Errorf("write report: %w", err)
		}
	} else {
		if err := os.WriteFile(*output, content, 0o644); err != nil {
			return fmt.Errorf("write report file: %w", err)
		}
		fmt.Fprintf(stdout, "Report written to %s\n", *output)
	}
	if len(report.ScanErrors) > 0 {
		return fmt.Errorf("scan incomplete: %d source or dependency checks reported errors", len(report.ScanErrors))
	}
	if meetsThreshold(report, threshold) {
		return fmt.Errorf("%w: --fail-on %s", errFindingsThreshold, strings.ToLower(string(threshold)))
	}
	return nil
}

func renderText(report Report) string {
	return fmt.Sprintf("%s %s\nTarget: %s\nGenerated: %s\nGo files analyzed: %d\nDependencies checked: %d (%s)\nRules run: %d\nFindings: %d (%d new)\nScan errors: %d\n\n%s\n",
		report.Scanner, report.Version, report.Target, report.GeneratedAt.Format(time.RFC3339), report.FilesAnalyzed, report.DependenciesScanned, report.DependencyScanStatus, report.RulesRun, len(report.Findings), report.NewFindings, len(report.ScanErrors), report.StatusMessage)
}

func renderHTML(report Report) ([]byte, error) {
	var output strings.Builder
	if err := htmlReport.Execute(&output, report); err != nil {
		return nil, err
	}
	return []byte(output.String()), nil
}

type reportCharts struct {
	Severity   []chartCount
	Categories []chartCount
	Donut      template.CSS
}

type chartCount struct {
	Name    string
	Count   int
	Percent int
}

func chartsFor(findings []Finding) reportCharts {
	severityOrder := []Severity{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo}
	severityColors := map[Severity]string{
		SeverityCritical: "#DC2626", SeverityHigh: "#EA580C", SeverityMedium: "#FFD000",
		SeverityLow: "#0066FF", SeverityInfo: "#A855F7",
	}
	severityCounts := make(map[Severity]int)
	categoryCounts := make(map[string]int)
	for _, finding := range findings {
		severityCounts[finding.Severity]++
		category := finding.Title
		if category == "" {
			category = finding.RuleID
		}
		categoryCounts[category]++
	}

	charts := reportCharts{Severity: make([]chartCount, 0, len(severityOrder))}
	var stops []string
	position, seen := 0, 0
	for _, severity := range severityOrder {
		count := severityCounts[severity]
		if count == 0 {
			continue
		}
		percent := count * 100 / len(findings)
		charts.Severity = append(charts.Severity, chartCount{Name: string(severity), Count: count, Percent: percent})
		seen += count
		end := seen * 100 / len(findings)
		stops = append(stops, fmt.Sprintf("%s %d%% %d%%", severityColors[severity], position, end))
		position = end
	}
	if len(findings) == 0 {
		charts.Donut = `conic-gradient(#e4e9f1 0 100%)`
	} else {
		charts.Donut = template.CSS("conic-gradient(" + strings.Join(stops, ", ") + ")")
	}

	for category, count := range categoryCounts {
		charts.Categories = append(charts.Categories, chartCount{Name: category, Count: count, Percent: count * 100 / len(findings)})
	}
	sort.Slice(charts.Categories, func(i, j int) bool {
		if charts.Categories[i].Count != charts.Categories[j].Count {
			return charts.Categories[i].Count > charts.Categories[j].Count
		}
		return charts.Categories[i].Name < charts.Categories[j].Name
	})
	return charts
}

func referenceLabel(raw string) string {
	reference, err := url.Parse(raw)
	if err != nil {
		return "Source link"
	}
	parts := strings.Split(strings.Trim(reference.Path, "/"), "/")
	last := ""
	if len(parts) > 0 {
		last = parts[len(parts)-1]
	}
	switch reference.Hostname() {
	case "osv.dev":
		return "OSV advisory " + last
	case "go.dev":
		if len(parts) >= 2 && parts[0] == "cl" {
			return "Go CL " + parts[1]
		}
		if len(parts) >= 2 && parts[0] == "issue" {
			return "Go issue #" + parts[1]
		}
		return "Go documentation"
	case "groups.google.com":
		return "Go announcement"
	case "github.com":
		for index, part := range parts {
			if index+1 >= len(parts) {
				break
			}
			switch part {
			case "security":
				if index+2 < len(parts) && parts[index+1] == "advisories" {
					return "GitHub advisory " + parts[index+2]
				}
			case "issues":
				return "GitHub issue #" + parts[index+1]
			case "pull":
				return "GitHub PR #" + parts[index+1]
			case "releases":
				return "Release notes"
			}
		}
	}
	return reference.Hostname()
}

var htmlReport = template.Must(template.New("report").Funcs(template.FuncMap{"referenceLabel": referenceLabel, "charts": chartsFor, "owaspCoverage": owaspCoverage, "owaspCoverageSummary": owaspCoverageSummary}).Parse(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{{.Scanner}} security report</title>
  <style>
    :root { color-scheme: light; --ink:#182235; --muted:#68758b; --line:#e4e9f1; --surface:#fff; --bg:#f5f7fb; --blue:#4567e8; --amber:#8b5b04; }
    * { box-sizing:border-box }
    body { margin:0; color:var(--ink); background:var(--bg); font:15px/1.55 ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif }
    main { width:min(100% - 32px,980px); margin:48px auto }
    header,.panel { border:1px solid var(--line); border-radius:16px; background:var(--surface); box-shadow:0 10px 34px #18223508 }
    header { padding:28px 30px; border-top:4px solid var(--blue) }
    .brand { color:var(--blue); font-size:12px; font-weight:800; letter-spacing:.13em; text-transform:uppercase }
    h1 { margin:7px 0 4px; font-size:clamp(26px,4vw,36px); letter-spacing:-.04em }
    .subhead,.muted { color:var(--muted) }
    .summary { display:grid; grid-template-columns:repeat(6,minmax(0,1fr)); gap:12px; margin:16px 0 }
    .panel { padding:18px 20px }
    .metric { font-size:23px; font-weight:800; letter-spacing:-.04em }
    .metric-label { color:var(--muted); font-size:12px }
    .notice { margin-top:16px; padding:15px 17px; border:1px solid #f0d99f; border-radius:11px; color:var(--amber); background:#fff9e9 }
    .notice strong { display:block; margin-bottom:3px }
    .charts { display:grid; grid-template-columns:minmax(0,1fr) minmax(0,1.25fr); gap:16px; margin-top:16px }
    .chart-panel { min-width:0 }
    .chart-title { margin:0 0 4px; font-size:15px }
    .chart-subtitle { margin:0 0 18px; color:var(--muted); font-size:12px }
    .severity-chart { display:flex; align-items:center; justify-content:center; gap:22px; min-height:190px }
    .donut { display:grid; width:154px; height:154px; flex:0 0 auto; place-items:center; border-radius:50%; background:var(--donut); }
    .donut::before { grid-area:1/1; width:102px; height:102px; border-radius:50%; background:var(--surface); content:"" }
    .donut-center { z-index:1; grid-area:1/1; text-align:center }
    .donut-total { display:block; font-size:26px; font-weight:800; line-height:1.1 }
    .donut-label { color:var(--muted); font-size:11px }
    .legend { display:grid; gap:8px; margin:0; padding:0; list-style:none }
    .legend li { display:grid; grid-template-columns:10px minmax(62px,1fr) auto; align-items:center; gap:8px; font-size:12px }
    .legend-dot { width:9px; height:9px; border-radius:50% }
    .legend-count { color:var(--muted); font-variant-numeric:tabular-nums }
    .category-bars { display:grid; gap:14px; padding-top:2px }
    .category-row { display:grid; grid-template-columns:minmax(110px,1fr) auto; gap:4px 12px; align-items:center; font-size:12px }
    .category-name { overflow:hidden; font-weight:650; text-overflow:ellipsis; white-space:nowrap }
    .category-count { color:var(--muted); font-variant-numeric:tabular-nums }
    .bar-track { grid-column:1/-1; height:8px; overflow:hidden; border-radius:999px; background:#edf0f6 }
    .bar-fill { height:100%; border-radius:inherit; background:linear-gradient(90deg,#4567e8,#7c91f1) }
    .chart-empty { display:grid; min-height:160px; place-items:center; color:var(--muted); font-size:13px }
    .coverage-list { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:12px }
    .coverage-item { min-width:0; padding:14px; border:1px solid var(--line); border-radius:11px; background:#fbfcfe }
    .coverage-heading { display:flex; align-items:flex-start; justify-content:space-between; gap:10px }
    .coverage-name { margin:0; font-size:13px }
    .coverage-code { color:var(--muted); font:11px ui-monospace,SFMono-Regular,Menlo,monospace }
    .coverage-status { flex:0 0 auto; padding:3px 7px; border-radius:999px; font-size:9px; font-weight:800; letter-spacing:.04em }
    .coverage-partial { color:#784d00; background:#fff0bc }
    .coverage-manual { color:#6536a0; background:#f1e8ff }
    .coverage-rules { margin:8px 0; color:#48556b; font-size:11px }
    .coverage-item ul { margin:7px 0 0; padding-left:17px; color:var(--muted); font-size:11px }
    .coverage-item li { margin:4px 0 }
    .coverage-disclosure { margin-top:16px; overflow:hidden; border:1px solid var(--line); border-radius:13px; background:var(--surface); box-shadow:0 8px 24px #18223506 }
    .coverage-disclosure summary { display:flex; align-items:center; gap:12px; padding:13px 16px; cursor:pointer; font-size:13px; font-weight:750; list-style:none }
    .coverage-disclosure summary::-webkit-details-marker { display:none }
    .coverage-disclosure summary::after { width:26px; height:26px; display:grid; flex:0 0 auto; place-items:center; border:1px solid var(--line); border-radius:50%; color:var(--blue); content:"+"; font-size:17px; line-height:1 }
    .coverage-disclosure[open] summary::after { content:"−" }
    .coverage-disclosure summary:focus-visible { outline:3px solid #4567e855; outline-offset:-3px }
    .coverage-counts { margin-left:auto; color:var(--muted); font-size:11px; font-weight:600; white-space:nowrap }
    .coverage-content { padding:0 16px 16px }
    .charts-disclosure { margin-top:16px; overflow:hidden; border:1px solid var(--line); border-radius:13px; background:var(--surface); box-shadow:0 8px 24px #18223506 }
    .charts-disclosure summary { display:flex; align-items:center; gap:12px; padding:13px 16px; cursor:pointer; font-size:13px; font-weight:750; list-style:none }
    .charts-disclosure summary::-webkit-details-marker { display:none }
    .charts-disclosure summary::after { width:26px; height:26px; display:grid; flex:0 0 auto; place-items:center; border:1px solid var(--line); border-radius:50%; color:var(--blue); content:"+"; font-size:17px; line-height:1 }
    .charts-disclosure[open] summary::after { content:"−" }
    .charts-disclosure summary:focus-visible { outline:3px solid #4567e855; outline-offset:-3px }
    .charts-disclosure-content { padding:0 16px 16px }
    h2 { margin:0 0 12px; font-size:17px }
    .finding { margin:12px 0; padding:18px; border:1px solid var(--line); border-radius:13px; background:var(--surface) }
    .finding:first-of-type { margin-top:0 }
    .finding-heading { display:flex; align-items:flex-start; justify-content:space-between; gap:12px }
    .finding-title { min-width:0 }
    .finding h3 { margin:0; font-size:16px; line-height:1.35 }
    .finding-path { display:block; margin-top:5px; color:var(--muted); font:11px ui-monospace,SFMono-Regular,Menlo,monospace; overflow-wrap:anywhere }
    .finding-section-label { margin:14px 0 5px; color:var(--muted); font-size:10px; font-weight:800; letter-spacing:.08em; text-transform:uppercase }
    .badge { flex:0 0 auto; padding:3px 8px; border-radius:999px; color:#fff; font-size:10px; font-weight:800 }
    .severity-CRITICAL { background:#DC2626 }
    .severity-HIGH { background:#EA580C }
    .severity-MEDIUM { color:#182235; background:#FFD000 }
    .severity-LOW { background:#0066FF }
    .severity-INFO { background:#A855F7 }
    .badge-baseline { color:#45536b; background:#eef1f6 }
    .finding-meta { display:flex; flex-wrap:wrap; gap:7px; margin:10px 0; color:var(--muted); font-size:11px }
    .finding-meta span,.finding-meta code { padding:4px 7px; border:1px solid var(--line); border-radius:7px; background:#fbfcfe }
    .finding-meta a.reference-link { display:inline-flex; align-items:center; padding:4px 8px; border:1px solid #d8e2f0; border-radius:7px; color:#3155c8; background:#f5f8ff; font-size:11px; font-weight:650; line-height:1.35; text-decoration:none; white-space:nowrap }
    .finding-meta a.reference-link:hover { border-color:#9db3ef; background:#edf2ff; text-decoration:underline }
    .finding p { margin:7px 0; color:#48556b; font-size:13px }
    .evidence { overflow:hidden; border:1px solid #27334a; border-radius:10px; background:#182235 }
    .evidence-heading { display:flex; align-items:center; justify-content:space-between; gap:10px; padding:8px 12px; border-bottom:1px solid #ffffff18; color:#c4cee0; font-size:11px }
    .evidence-heading code { color:#aebfff; font-size:10px }
    .code-evidence { overflow:auto; margin:0; padding:7px 0; color:#e5edff; font:12px/1.65 ui-monospace,SFMono-Regular,Menlo,monospace; tab-size:4 }
    .code-line { display:grid; grid-template-columns:48px minmax(max-content,1fr); min-width:100%; padding:0 12px 0 0; white-space:pre }
    .code-line-focus { border-left:3px solid #7590ff; background:#34446c66 }
    .code-line-number { padding-right:12px; color:#8592aa; text-align:right; user-select:none }
    .code-line-focus .code-line-number { color:#c5d0ff; font-weight:800 }
    .evidence-omitted { padding:11px 12px; border:1px solid #f0d99f; border-radius:9px; color:var(--amber); background:#fff9e9; font-size:12px }
    .impact { padding:11px 13px; border:1px solid #f2dfbd; border-radius:9px; background:#fff9ef }
    .recommendation { padding:11px 13px; border:1px solid #dfe5ff; border-radius:9px; background:#f6f7ff }
    .scan-errors { margin-top:16px; border-color:#f0d99f }
    .scan-errors li { margin:7px 0; color:var(--amber); font-size:12px }
    .empty { padding:28px 10px; color:var(--muted); text-align:center }
    footer { padding:18px 4px; color:var(--muted); font-size:12px }
    code { overflow-wrap:anywhere }
    @media (max-width:640px) { main { margin:20px auto } header { padding:22px 20px } .summary { grid-template-columns:repeat(2,minmax(0,1fr)) } .charts,.coverage-list { grid-template-columns:1fr } .coverage-disclosure summary,.charts-disclosure summary { display:grid; grid-template-columns:minmax(0,1fr) auto; gap:4px 10px } .coverage-counts { grid-column:1; margin-left:0; white-space:normal } .coverage-disclosure summary::after,.charts-disclosure summary::after { grid-column:2; grid-row:1/3 } .severity-chart { justify-content:flex-start; gap:18px } .donut { width:132px; height:132px } .donut::before { width:88px; height:88px } .finding { padding:14px } .finding-heading { gap:8px } .finding h3 { font-size:15px } .finding-meta { gap:5px } }
  </style>
</head>
<body>
<main>
  <header>
    <div class="brand">{{.Scanner}} · {{.Version}}</div>
    <h1>Security scan report</h1>
    <div class="subhead">Target: <strong>{{.Target}}</strong> · Generated {{.GeneratedAt.Format "2006-01-02 15:04:05 UTC"}}</div>
  </header>
  <section class="summary" aria-label="Scan summary">
    <div class="panel"><div class="metric">{{.FilesAnalyzed}}</div><div class="metric-label">Go files analyzed</div></div>
    <div class="panel"><div class="metric">{{.DependenciesScanned}}</div><div class="metric-label">Dependencies checked · {{.DependencyScanStatus}}</div></div>
    <div class="panel"><div class="metric">{{.RulesRun}}</div><div class="metric-label">Rules applied</div></div>
    <div class="panel"><div class="metric">{{len .Findings}}</div><div class="metric-label">Findings</div></div>
    <div class="panel"><div class="metric">{{.NewFindings}}</div><div class="metric-label">New findings</div></div>
    <div class="panel"><div class="metric">{{len .ScanErrors}}</div><div class="metric-label">Scan errors</div></div>
  </section>
  <section class="notice" role="status"><strong>Analysis status</strong>{{.StatusMessage}}</section>
  {{$coverage := owaspCoverage}}
  {{$coverageSummary := owaspCoverageSummary}}
  <details class="coverage-disclosure">
    <summary><span>OWASP Top 10:2025 coverage</span><span class="coverage-counts">{{$coverageSummary.Partial}} Partial · {{$coverageSummary.ManualReview}} Manual review</span></summary>
    <div class="coverage-content">
      <p class="chart-subtitle">Coverage map for the scanner's current Go checks. Partial means only listed patterns are analyzed; manual review items are not scanned automatically. This is not an OWASP compliance result.</p>
      <div class="coverage-list">{{range $coverage}}<article class="coverage-item"><div class="coverage-heading"><div><div class="coverage-code">{{.Code}}</div><h3 class="coverage-name">{{.Name}}</h3></div><span class="coverage-status coverage-{{if eq .Status "PARTIAL"}}partial{{else}}manual{{end}}">{{.Status}}</span></div>{{if .Rules}}<p class="coverage-rules"><strong>Automated:</strong> {{.Rules}}</p>{{end}}<ul>{{range .ReviewItems}}<li>{{.}}</li>{{end}}</ul></article>{{end}}</div>
    </div>
  </details>
  <section class="panel" style="margin-top:16px">
    <h2>Findings</h2>
    {{if .Findings}}
      {{range .Findings}}<article class="finding"><div class="finding-heading"><div class="finding-title"><h3>{{.Title}}</h3><code class="finding-path">{{.Location.Path}}:{{.Location.StartLine}}{{if .Location.EndLine}}–{{.Location.EndLine}}{{end}}</code></div><div><span class="badge severity-{{.Severity}}">{{.Severity}}</span>{{if $.BaselineUsed}}{{if .Baseline}} <span class="badge badge-baseline">BASELINE</span>{{else}} <span class="badge severity-INFO">NEW</span>{{end}}{{end}}</div></div><div class="finding-meta"><code>{{.RuleID}}</code><span>Confidence: {{.Confidence}}</span>{{if .Component}}<code>{{.Component}}@{{.InstalledVersion}}</code>{{end}}{{if .FixedVersion}}<span>Fixed in {{.FixedVersion}}</span>{{end}}{{range .OWASP}}<span>{{.}}</span>{{end}}{{range .CWE}}<span>{{.}}</span>{{end}}{{range .CVE}}<span>{{.}}</span>{{end}}{{range .References}}<a class="reference-link" href="{{.}}" target="_blank" rel="noopener noreferrer">{{referenceLabel .}}</a>{{end}}</div><div class="finding-section-label">Why this was flagged</div><p>{{.Description}}</p>{{if .Code}}<div class="finding-section-label">Code context</div><div class="evidence"><div class="evidence-heading"><span>Source excerpt</span><code>{{.Location.Path}}</code></div><pre class="code-evidence"><code>{{range .Code}}<span class="code-line{{if .Focus}} code-line-focus{{end}}"><span class="code-line-number">{{.Number}}</span><span>{{.Text}}</span></span>{{end}}</code></pre></div>{{else if eq .RuleID "BS-GO-SECRET-001"}}<div class="finding-section-label">Code context</div><div class="evidence-omitted">Source excerpt hidden because it may contain a credential. Review the indicated file and line locally.</div>{{else if .Evidence}}<div class="finding-section-label">Evidence</div><p>{{.Evidence}}</p>{{end}}{{if .Impact}}<div class="finding-section-label">Potential impact</div><p class="impact">{{.Impact}}</p>{{end}}{{if .Recommendation}}<div class="finding-section-label">Suggested fix</div><p class="recommendation">{{.Recommendation}}</p>{{end}}</article>{{end}}
    {{else if eq .FilesAnalyzed 0}}<div class="empty">No Go files were analyzed, so no source-code conclusion can be drawn.</div>{{else}}<div class="empty">No findings matched the enabled rules. This is not proof that the target is secure.</div>{{end}}
  </section>
  {{$charts := charts .Findings}}
  <details class="charts-disclosure">
    <summary><span>Scan charts</span><span class="coverage-counts">Severity distribution · Findings by category</span></summary>
    <div class="charts-disclosure-content">
      <section class="charts" aria-label="Finding charts">
        <div class="panel chart-panel">
          <h2 class="chart-title">Severity distribution</h2>
          <p class="chart-subtitle">Findings grouped by severity</p>
          {{if .Findings}}
            <div class="severity-chart">
              <div class="donut" role="img" aria-label="Severity distribution chart" style="--donut:{{$charts.Donut}}"><div class="donut-center"><span class="donut-total">{{len .Findings}}</span><span class="donut-label">findings</span></div></div>
              <ul class="legend">{{range $charts.Severity}}<li><span class="legend-dot severity-{{.Name}}"></span><span>{{.Name}}</span><strong class="legend-count">{{.Count}}</strong></li>{{end}}</ul>
            </div>
          {{else}}<div class="chart-empty">No findings to chart</div>{{end}}
        </div>
        <div class="panel chart-panel">
          <h2 class="chart-title">Findings by category</h2>
          <p class="chart-subtitle">Grouped by finding type</p>
          {{if .Findings}}<div class="category-bars">{{range $charts.Categories}}<div class="category-row"><span class="category-name" title="{{.Name}}">{{.Name}}</span><strong class="category-count">{{.Count}}</strong><div class="bar-track" role="img" aria-label="{{.Name}}: {{.Count}} findings"><div class="bar-fill" style="width:{{.Percent}}%"></div></div></div>{{end}}</div>{{else}}<div class="chart-empty">No findings to chart</div>{{end}}
        </div>
      </section>
    </div>
  </details>
  {{if .ScanErrors}}<section class="panel scan-errors"><h2>Files not fully analyzed</h2><ul>{{range .ScanErrors}}<li><code>{{.Path}}</code>: {{.Message}}</li>{{end}}</ul></section>{{end}}
  <footer>Generated by {{.Scanner}}. Review findings and verify them in the context of the application.</footer>
</main>
</body>
</html>`))
