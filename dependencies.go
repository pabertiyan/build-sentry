package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const osvAPI = "https://api.osv.dev/v1"
const osvCacheTTL = 7 * 24 * time.Hour

type osvFindingsCache struct {
	Key       string    `json:"key"`
	CreatedAt time.Time `json:"created_at"`
	Findings  []Finding `json:"findings"`
}

type goModule struct {
	Name    string
	Version string
	Line    int
}

type goReplace struct {
	OldName, OldVersion string
	NewName, NewVersion string
	Local               bool
}

type osvQuery struct {
	Package   osvPackage `json:"package"`
	Version   string     `json:"version"`
	PageToken string     `json:"page_token,omitempty"`
}

type osvPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type osvBatchResponse struct {
	Results []struct {
		NextPageToken string `json:"next_page_token"`
		Vulns         []struct {
			ID string `json:"id"`
		} `json:"vulns"`
	} `json:"results"`
}

type osvVulnerability struct {
	ID       string   `json:"id"`
	Summary  string   `json:"summary"`
	Details  string   `json:"details"`
	Aliases  []string `json:"aliases"`
	Severity []struct {
		Score string `json:"score"`
	} `json:"severity"`
	Affected []struct {
		Package osvPackage `json:"package"`
		Ranges  []struct {
			Events []map[string]string `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
	References []struct {
		URL string `json:"url"`
	} `json:"references"`
	DatabaseSpecific struct {
		Severity string   `json:"severity"`
		CWEIDs   []string `json:"cwe_ids"`
	} `json:"database_specific"`
}

type dependencyQueryResult struct {
	module goModule
	ids    []string
}

func scanGoDependencies(root string, offline bool) (int, string, []Finding, []ScanError) {
	manifest := filepath.Join(root, "go.mod")
	if offline {
		return 0, "skipped_offline", nil, nil
	}
	modules, replaces, err := parseGoMod(manifest)
	if os.IsNotExist(err) {
		return 0, "manifest_missing", nil, nil
	}
	if err != nil {
		return 0, "failed", nil, []ScanError{{Path: "go.mod", Message: err.Error()}}
	}
	modules = applyGoReplacements(modules, replaces)
	if len(modules) == 0 {
		return 0, "complete", nil, nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	client := &http.Client{Timeout: 15 * time.Second}
	cachePath, cacheKey := osvCacheLocation(modules)
	results, err := queryOSVBatch(ctx, client, modules)
	if err != nil {
		if cached, createdAt, ok := loadOSVFindingsCache(cachePath, cacheKey); ok {
			message := fmt.Sprintf("OSV lookup failed: %v; showing cached findings from %s. Dependency results may be outdated and this scan is incomplete.", err, createdAt.UTC().Format(time.RFC3339))
			return len(modules), "partial", cached, []ScanError{{Path: "go.mod", Message: message}}
		}
		return len(modules), "failed", nil, []ScanError{{Path: "go.mod", Message: "OSV dependency lookup failed: " + err.Error()}}
	}
	vulnIDs := make(map[string]bool)
	for _, result := range results {
		for _, id := range result.ids {
			vulnIDs[id] = true
		}
	}
	details, errorsFound := fetchOSVDetails(ctx, client, vulnIDs)
	findings := make([]Finding, 0)
	findingIndexes := make(map[string]int)
	scanErrors := make([]ScanError, 0, len(errorsFound))
	for _, result := range results {
		for _, id := range result.ids {
			vulnerability, ok := details[id]
			if !ok {
				continue
			}
			finding := dependencyFinding(root, result.module, vulnerability)
			key := dependencyFindingKey(finding)
			if index, exists := findingIndexes[key]; exists {
				findings[index] = mergeDependencyFinding(findings[index], finding)
				continue
			}
			findingIndexes[key] = len(findings)
			findings = append(findings, finding)
		}
	}
	for _, id := range errorsFound {
		scanErrors = append(scanErrors, ScanError{Path: "go.mod", Message: "Could not retrieve OSV advisory " + id})
	}
	if len(scanErrors) > 0 {
		if cached, createdAt, ok := loadOSVFindingsCache(cachePath, cacheKey); ok {
			scanErrors = append(scanErrors, ScanError{Path: "go.mod", Message: fmt.Sprintf("Some OSV advisory details could not be retrieved; showing cached findings from %s. Dependency results may be outdated and this scan is incomplete.", createdAt.UTC().Format(time.RFC3339))})
			return len(modules), "partial", cached, scanErrors
		}
		return len(modules), "partial", findings, scanErrors
	}
	storeOSVFindingsCache(cachePath, cacheKey, findings)
	return len(modules), "complete", findings, nil
}

func osvCacheLocation(modules []goModule) (string, string) {
	parts := make([]string, 0, len(modules))
	for _, module := range modules {
		parts = append(parts, module.Name+"@"+module.Version)
	}
	sort.Strings(parts)
	key := strings.Join(parts, "\n")
	cacheDir, err := os.UserCacheDir()
	if err != nil {
		return "", key
	}
	digest := sha256.Sum256([]byte(key))
	return filepath.Join(cacheDir, "build-sentry", "osv", hex.EncodeToString(digest[:])+".json"), key
}

func loadOSVFindingsCache(filePath, key string) ([]Finding, time.Time, bool) {
	if filePath == "" {
		return nil, time.Time{}, false
	}
	file, err := os.Open(filePath)
	if err != nil {
		return nil, time.Time{}, false
	}
	defer file.Close()
	var cached osvFindingsCache
	if err := json.NewDecoder(io.LimitReader(file, 16<<20)).Decode(&cached); err != nil || cached.Key != key || cached.CreatedAt.IsZero() {
		return nil, time.Time{}, false
	}
	age := time.Since(cached.CreatedAt)
	if age < 0 || age > osvCacheTTL {
		return nil, time.Time{}, false
	}
	return cached.Findings, cached.CreatedAt, true
}

func storeOSVFindingsCache(filePath, key string, findings []Finding) {
	if filePath == "" {
		return
	}
	directory := filepath.Dir(filePath)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return
	}
	content, err := json.Marshal(osvFindingsCache{Key: key, CreatedAt: time.Now().UTC(), Findings: findings})
	if err != nil {
		return
	}
	temporary, err := os.CreateTemp(directory, ".osv-cache-*.tmp")
	if err != nil {
		return
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := temporary.Chmod(0o600); err != nil {
		temporary.Close()
		return
	}
	if _, err := temporary.Write(content); err != nil {
		temporary.Close()
		return
	}
	if err := temporary.Close(); err != nil {
		return
	}
	if err := os.Rename(temporaryPath, filePath); err != nil {
		if os.Remove(filePath) == nil {
			_ = os.Rename(temporaryPath, filePath)
		}
	}
}

func dependencyFindingKey(finding Finding) string {
	cves := append([]string(nil), finding.CVE...)
	sort.Strings(cves)
	identity := finding.Component + "@" + finding.InstalledVersion
	if len(cves) > 0 {
		return identity + "|" + strings.Join(cves, ",")
	}
	return identity + "|" + finding.Title
}

func mergeDependencyFinding(existing, duplicate Finding) Finding {
	for _, reference := range duplicate.References {
		if !containsString(existing.References, reference) {
			existing.References = append(existing.References, reference)
		}
	}
	for _, cwe := range duplicate.CWE {
		if !containsString(existing.CWE, cwe) {
			existing.CWE = append(existing.CWE, cwe)
		}
	}
	if existing.FixedVersion == "" {
		existing.FixedVersion = duplicate.FixedVersion
	} else if duplicate.FixedVersion != "" && existing.FixedVersion != duplicate.FixedVersion {
		existing.FixedVersion = ""
	}
	if strings.HasPrefix(duplicate.Title, "Vulnerable Go dependency: CVE-") && !strings.Contains(existing.Title, "CVE-") {
		existing.Title = duplicate.Title
	}
	return existing
}

func parseGoMod(filePath string) ([]goModule, []goReplace, error) {
	file, err := os.Open(filePath)
	if err != nil {
		return nil, nil, err
	}
	defer file.Close()

	modules := make([]goModule, 0)
	replaces := make([]goReplace, 0)
	block := ""
	scanner := bufio.NewScanner(file)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(strings.SplitN(scanner.Text(), "//", 2)[0])
		if line == "" {
			continue
		}
		if block != "" {
			if line == ")" {
				block = ""
				continue
			}
			fields := strings.Fields(line)
			if block == "require" && len(fields) >= 2 {
				modules = append(modules, goModule{Name: unquoteModField(fields[0]), Version: unquoteModField(fields[1]), Line: lineNo})
			}
			if block == "replace" {
				if replacement, ok := parseGoReplace(fields); ok {
					replaces = append(replaces, replacement)
				}
			}
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if (fields[0] == "require" || fields[0] == "replace") && len(fields) > 1 && fields[1] == "(" {
			block = fields[0]
			continue
		}
		switch fields[0] {
		case "require":
			if len(fields) >= 3 {
				modules = append(modules, goModule{Name: unquoteModField(fields[1]), Version: unquoteModField(fields[2]), Line: lineNo})
			}
		case "replace":
			if replacement, ok := parseGoReplace(fields[1:]); ok {
				replaces = append(replaces, replacement)
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, nil, fmt.Errorf("read go.mod: %w", err)
	}
	if block != "" {
		return nil, nil, fmt.Errorf("go.mod has an unterminated %s block", block)
	}
	unique := make(map[string]goModule, len(modules))
	for _, module := range modules {
		if module.Name != "" && module.Version != "" {
			unique[module.Name] = module
		}
	}
	modules = modules[:0]
	for _, module := range unique {
		modules = append(modules, module)
	}
	sort.Slice(modules, func(i, j int) bool { return modules[i].Name < modules[j].Name })
	return modules, replaces, nil
}

func parseGoReplace(fields []string) (goReplace, bool) {
	arrow := -1
	for index, field := range fields {
		if field == "=>" {
			arrow = index
			break
		}
	}
	if arrow < 1 || arrow+1 >= len(fields) {
		return goReplace{}, false
	}
	oldName := unquoteModField(fields[0])
	oldVersion := ""
	if arrow > 1 {
		oldVersion = unquoteModField(fields[1])
	}
	newName := unquoteModField(fields[arrow+1])
	newVersion := ""
	if arrow+2 < len(fields) {
		newVersion = unquoteModField(fields[arrow+2])
	}
	return goReplace{OldName: oldName, OldVersion: oldVersion, NewName: newName, NewVersion: newVersion, Local: filepath.IsAbs(newName) || strings.HasPrefix(newName, ".")}, true
}

func applyGoReplacements(modules []goModule, replaces []goReplace) []goModule {
	result := make([]goModule, 0, len(modules))
	for _, module := range modules {
		current := module
		skip := false
		for _, replacement := range replaces {
			if replacement.OldName != module.Name || (replacement.OldVersion != "" && replacement.OldVersion != module.Version) {
				continue
			}
			if replacement.Local || replacement.NewVersion == "" {
				skip = true
				break
			}
			current.Name, current.Version = replacement.NewName, replacement.NewVersion
			break
		}
		if !skip {
			result = append(result, current)
		}
	}
	return result
}

func unquoteModField(value string) string {
	unquoted, err := strconv.Unquote(value)
	if err == nil {
		return unquoted
	}
	return value
}

func queryOSVBatch(ctx context.Context, client *http.Client, modules []goModule) ([]dependencyQueryResult, error) {
	const batchSize = 100
	results := make([]dependencyQueryResult, 0, len(modules))
	for start := 0; start < len(modules); start += batchSize {
		end := start + batchSize
		if end > len(modules) {
			end = len(modules)
		}
		queries := make([]osvQuery, 0, end-start)
		for _, module := range modules[start:end] {
			queries = append(queries, osvQuery{Package: osvPackage{Name: module.Name, Ecosystem: "Go"}, Version: module.Version})
		}
		decoded, err := postOSVBatch(ctx, client, queries)
		if err != nil {
			return nil, err
		}
		if len(decoded.Results) != len(queries) {
			return nil, fmt.Errorf("OSV returned %d results for %d dependencies", len(decoded.Results), len(queries))
		}
		for index, result := range decoded.Results {
			ids := make([]string, 0, len(result.Vulns))
			for _, vulnerability := range result.Vulns {
				if vulnerability.ID != "" {
					ids = append(ids, vulnerability.ID)
				}
			}
			pageToken := result.NextPageToken
			for pageToken != "" {
				pageQuery := queries[index]
				pageQuery.PageToken = pageToken
				page, err := postOSVBatch(ctx, client, []osvQuery{pageQuery})
				if err != nil {
					return nil, err
				}
				if len(page.Results) != 1 {
					return nil, errors.New("OSV returned an invalid paginated result")
				}
				for _, vulnerability := range page.Results[0].Vulns {
					if vulnerability.ID != "" {
						ids = append(ids, vulnerability.ID)
					}
				}
				pageToken = page.Results[0].NextPageToken
			}
			results = append(results, dependencyQueryResult{module: modules[start+index], ids: ids})
		}
	}
	return results, nil
}

func postOSVBatch(ctx context.Context, client *http.Client, queries []osvQuery) (osvBatchResponse, error) {
	body, err := json.Marshal(struct {
		Queries []osvQuery `json:"queries"`
	}{Queries: queries})
	if err != nil {
		return osvBatchResponse{}, err
	}
	response, err := osvRequest(ctx, client, http.MethodPost, osvAPI+"/querybatch", body)
	if err != nil {
		return osvBatchResponse{}, err
	}
	defer response.Body.Close()
	var decoded osvBatchResponse
	err = json.NewDecoder(io.LimitReader(response.Body, 8<<20)).Decode(&decoded)
	if err != nil {
		return osvBatchResponse{}, fmt.Errorf("decode OSV response: %w", err)
	}
	return decoded, nil
}

func fetchOSVDetails(ctx context.Context, client *http.Client, ids map[string]bool) (map[string]osvVulnerability, []string) {
	details := make(map[string]osvVulnerability, len(ids))
	type result struct {
		id            string
		vulnerability osvVulnerability
		err           bool
	}
	jobs := make(chan string)
	results := make(chan result, len(ids))
	var workers sync.WaitGroup
	workerCount := 6
	if len(ids) < workerCount {
		workerCount = len(ids)
	}
	for range workerCount {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for id := range jobs {
				vulnerability, err := getOSVDetails(ctx, client, id)
				results <- result{id: id, vulnerability: vulnerability, err: err != nil}
			}
		}()
	}
	go func() {
		for id := range ids {
			jobs <- id
		}
		close(jobs)
		workers.Wait()
		close(results)
	}()
	failed := make([]string, 0)
	for result := range results {
		if result.err {
			failed = append(failed, result.id)
			continue
		}
		details[result.id] = result.vulnerability
	}
	sort.Strings(failed)
	return details, failed
}

func getOSVDetails(ctx context.Context, client *http.Client, id string) (osvVulnerability, error) {
	response, err := osvRequest(ctx, client, http.MethodGet, osvAPI+"/vulns/"+id, nil)
	if err != nil {
		return osvVulnerability{}, err
	}
	defer response.Body.Close()
	var vulnerability osvVulnerability
	decodeErr := json.NewDecoder(io.LimitReader(response.Body, 4<<20)).Decode(&vulnerability)
	if decodeErr != nil {
		return osvVulnerability{}, decodeErr
	}
	return vulnerability, nil
}

func osvRequest(ctx context.Context, client *http.Client, method, endpoint string, body []byte) (*http.Response, error) {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		var requestBody io.Reader
		if body != nil {
			requestBody = bytes.NewReader(body)
		}
		request, err := http.NewRequestWithContext(ctx, method, endpoint, requestBody)
		if err != nil {
			return nil, err
		}
		request.Header.Set("User-Agent", "BuildSentry/"+version)
		if body != nil {
			request.Header.Set("Content-Type", "application/json")
		}
		response, requestErr := client.Do(request)
		if requestErr == nil && response.StatusCode == http.StatusOK {
			return response, nil
		}
		if requestErr != nil {
			lastErr = requestErr
		} else {
			status := response.StatusCode
			response.Body.Close()
			lastErr = fmt.Errorf("OSV returned HTTP %d", status)
			if status != http.StatusRequestTimeout && status != http.StatusTooManyRequests && status < http.StatusInternalServerError {
				return nil, lastErr
			}
		}
		if attempt == 2 {
			break
		}
		delay := time.Duration(attempt+1) * 250 * time.Millisecond
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
	return nil, lastErr
}

func dependencyFinding(root string, module goModule, vulnerability osvVulnerability) Finding {
	identifier := vulnerability.ID
	cves := make([]string, 0)
	if strings.HasPrefix(identifier, "CVE-") {
		cves = append(cves, identifier)
	}
	for _, alias := range vulnerability.Aliases {
		if strings.HasPrefix(alias, "CVE-") && !containsString(cves, alias) {
			cves = append(cves, alias)
		}
	}
	title := identifier
	if len(cves) > 0 {
		title = cves[0]
	}
	description := vulnerability.Summary
	if description == "" {
		description = "This dependency version is listed as affected by an OSV advisory."
	}
	fixedVersion := fixedVersionFor(vulnerability, module.Name)
	recommendation := "Review the upstream advisory and move to a version that is not affected."
	if fixedVersion != "" {
		recommendation = "Upgrade to " + fixedVersion + " or a later non-affected version."
	}
	references := make([]string, 0, len(vulnerability.References)+1)
	references = append(references, "https://osv.dev/vulnerability/"+identifier)
	for _, reference := range vulnerability.References {
		if strings.HasPrefix(reference.URL, "https://") {
			references = append(references, reference.URL)
		}
	}
	severity := osvSeverity(vulnerability)
	return Finding{
		RuleID: "BS-GO-DEP-001", Title: "Vulnerable Go dependency: " + title,
		Description: description, Severity: severity, Confidence: ConfidenceHigh,
		Impact: "If left unfixed, the project continues to use a version listed as affected by this advisory. When the vulnerable behavior is reached, the consequence described by the advisory is: " + description,
		CVE:    cves, CWE: vulnerability.DatabaseSpecific.CWEIDs,
		Component: module.Name, InstalledVersion: module.Version, FixedVersion: fixedVersion,
		References: references, Location: Location{Path: relativePath(root, "go.mod"), StartLine: module.Line},
		Evidence:       module.Name + "@" + module.Version,
		Recommendation: recommendation,
	}
}

func containsString(values []string, value string) bool {
	for _, existing := range values {
		if existing == value {
			return true
		}
	}
	return false
}

func fixedVersionFor(vulnerability osvVulnerability, moduleName string) string {
	fixedVersions := make(map[string]bool)
	for _, affected := range vulnerability.Affected {
		if affected.Package.Name != moduleName || affected.Package.Ecosystem != "Go" {
			continue
		}
		for _, versionRange := range affected.Ranges {
			for _, event := range versionRange.Events {
				if fixed := event["fixed"]; fixed != "" {
					fixedVersions[fixed] = true
				}
			}
		}
	}
	if len(fixedVersions) == 1 {
		for fixed := range fixedVersions {
			return fixed
		}
	}
	return ""
}

func osvSeverity(vulnerability osvVulnerability) Severity {
	switch strings.ToUpper(vulnerability.DatabaseSpecific.Severity) {
	case "CRITICAL":
		return SeverityCritical
	case "HIGH":
		return SeverityHigh
	case "MEDIUM", "MODERATE":
		return SeverityMedium
	case "LOW":
		return SeverityLow
	}
	for _, severity := range vulnerability.Severity {
		if score, err := strconv.ParseFloat(severity.Score, 64); err == nil {
			switch {
			case score >= 9:
				return SeverityCritical
			case score >= 7:
				return SeverityHigh
			case score >= 4:
				return SeverityMedium
			default:
				return SeverityLow
			}
		}
	}
	return SeverityMedium
}
