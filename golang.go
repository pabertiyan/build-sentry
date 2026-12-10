package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const goRuleCount = 15

var skippedDirectories = map[string]bool{
	".git": true, ".next": true, "node_modules": true, "vendor": true,
	".cache": true, ".scannerwork": true, ".superpower": true,
	"build": true, "dist": true, "coverage": true,
}

func analyzeGo(root string) (int, []Finding, []ScanError, error) {
	filesAnalyzed := 0
	findings := make([]Finding, 0)
	scanErrors := make([]ScanError, 0)
	fset := token.NewFileSet()

	walkErr := filepath.WalkDir(root, func(filePath string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			scanErrors = append(scanErrors, ScanError{Path: relativePath(root, filePath), Message: scanErrorMessage(root, walkErr.Error())})
			return nil
		}
		if entry.IsDir() {
			if filePath != root && skippedDirectories[entry.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if filepath.Ext(filePath) != ".go" {
			return nil
		}

		file, err := parser.ParseFile(fset, filePath, nil, 0)
		if err != nil {
			scanErrors = append(scanErrors, ScanError{Path: relativePath(root, filePath), Message: scanErrorMessage(root, err.Error())})
			return nil
		}
		filesAnalyzed++
		imports := importedPackages(file)
		sqlScopes := collectSQLScopes(file)
		flowScopes := collectRequestFlowScopes(file)
		ast.Inspect(file, func(node ast.Node) bool {
			switch node := node.(type) {
			case *ast.CallExpr:
				assignments := requestFlowAt(flowScopes, node.Pos())
				if finding, ok := missingHTTPListenerTimeoutFinding(node, imports, fset, filePath, root); ok {
					findings = append(findings, finding)
				}
				queryArg, dynamicQuery := dynamicSQLArgument(node, imports, safeSQLSlicesAt(sqlScopes, node.Pos()))
				if dynamicQuery || queryArgumentTainted(node, assignments) {
					if !dynamicQuery {
						queryArg = sqlQueryArgument(node)
					}
					findings = append(findings, goFinding("BS-GO-SQL-001", "Potential SQL injection", "SQL query text is assembled dynamically before execution. Confirm untrusted values cannot affect the SQL syntax.", SeverityHigh, ConfidenceMedium, []string{"A05:2025"}, []string{"CWE-89"}, fset, filePath, root, queryArg, "Pass values as bound parameters instead of formatting them into SQL."))
				}
				if command := shellCommandArgument(node, imports); command != nil && requestDataFlows(command, assignments, make(map[string]bool), 0) {
					findings = append(findings, goFinding("BS-GO-CMD-001", "Dynamic shell command", "A value is passed to a shell through its -c option. If any part is untrusted, shell metacharacters may change the executed command.", SeverityHigh, ConfidenceMedium, []string{"A05:2025"}, []string{"CWE-78"}, fset, filePath, root, command, "Avoid invoking a shell for subprocesses; pass the executable and arguments separately."))
				}
				if sensitiveArg := sensitiveLogArgument(node, imports, assignments); sensitiveArg != nil {
					findings = append(findings, goFinding("BS-GO-LOG-001", "Possible sensitive value in logs", "A credential-like value is passed to a recognized logging function. Confirm it is redacted before it reaches logs.", SeverityMedium, ConfidenceLow, []string{"A09:2025"}, []string{"CWE-532"}, fset, filePath, root, sensitiveArg, "Avoid logging credentials or tokens; log a non-sensitive identifier or a redacted value."))
				}
				if weakHashCall(node, imports) {
					findings = append(findings, goFinding("BS-GO-CRYPTO-001", "Legacy hash algorithm", "MD5 or SHA-1 is used. These algorithms are unsuitable for security-sensitive integrity, signatures, or password storage.", SeverityMedium, ConfidenceMedium, []string{"A04:2025"}, []string{"CWE-327"}, fset, filePath, root, node, "Use a modern, purpose-appropriate algorithm; use a password hashing function for passwords."))
				}
				if urlArg, ok := requestURLArgument(node, imports); ok && requestDataFlows(urlArg, assignments, make(map[string]bool), 0) {
					findings = append(findings, goFinding("BS-GO-SSRF-001", "Request input used as outbound URL", "Request-derived data reaches an HTTP client URL. Without destination validation, this can allow server-side request forgery.", SeverityHigh, ConfidenceMedium, []string{"A01:2025"}, []string{"CWE-918"}, fset, filePath, root, urlArg, "Parse and validate the URL, restrict allowed schemes and destinations, and block private or link-local network ranges."))
				}
				if pathArg, ok := filePathArgument(node, imports); ok && requestDataFlows(pathArg, assignments, make(map[string]bool), 0) {
					findings = append(findings, goFinding("BS-GO-PATH-001", "Request input used in file path", "Request-derived data reaches a filesystem path. Without canonicalization and a trusted base-directory check, this can allow path traversal.", SeverityHigh, ConfidenceMedium, []string{"A01:2025"}, []string{"CWE-22"}, fset, filePath, root, pathArg, "Resolve the final path and verify it remains inside the intended base directory before accessing the file."))
				}
				if permissionArg, ok := filePermissionArgument(node, imports); ok && hasGroupOrOtherWrite(permissionArg) {
					findings = append(findings, goFinding("BS-GO-FILE-001", "File permission allows group or world writes", "A file or directory is created with permission bits that allow group or other users to write it.", SeverityMedium, ConfidenceMedium, []string{"A01:2025"}, []string{"CWE-732"}, fset, filePath, root, permissionArg, "Use the least permissive mode required; avoid group/world write bits for application files and secrets."))
				}
			case *ast.AssignStmt:
				if ignoredErrorAssignment(node, imports) {
					findings = append(findings, goFinding("BS-GO-ERR-001", "Error result discarded", "A known error-returning standard library call has its result discarded, so the failure may be hidden.", SeverityMedium, ConfidenceMedium, []string{"A10:2025"}, []string{"CWE-252"}, fset, filePath, root, node, "Handle the returned error or document why ignoring it is safe."))
				}
				for index, value := range node.Rhs {
					if index < len(node.Lhs) {
						if finding, ok := hardcodedSecretFinding(node.Lhs[index], value, fset, filePath, root); ok {
							findings = append(findings, finding)
						}
					}
				}
			case *ast.ValueSpec:
				for index, value := range node.Values {
					if index < len(node.Names) {
						if finding, ok := hardcodedSecretFinding(node.Names[index], value, fset, filePath, root); ok {
							findings = append(findings, finding)
						}
					}
				}
			case *ast.KeyValueExpr:
				if finding, ok := hardcodedSecretFinding(node.Key, node.Value, fset, filePath, root); ok {
					findings = append(findings, finding)
				}
			case *ast.CompositeLit:
				findings = append(findings, tlsConfigFindings(node, imports, fset, filePath, root)...)
				if finding, ok := missingHTTPTimeoutFinding(node, imports, fset, filePath, root); ok {
					findings = append(findings, finding)
				}
				if finding, ok := missingHTTPClientTimeoutFinding(node, imports, fset, filePath, root); ok {
					findings = append(findings, finding)
				}
			case *ast.SelectorExpr:
				if node.Sel.Name == "UnsafeAllowNoneSignatureType" {
					importPath := importsForSelector(node, imports)
					if strings.HasPrefix(importPath, "github.com/golang-jwt/jwt") || importPath == "github.com/dgrijalva/jwt-go" {
						findings = append(findings, goFinding("BS-GO-AUTH-001", "JWT none-algorithm key enabled", "The JWT library's unsafe none-algorithm key is referenced. Verify that unsigned tokens cannot be accepted.", SeverityHigh, ConfidenceHigh, []string{"A07:2025"}, []string{"CWE-347"}, fset, filePath, root, node, "Reject unsigned JWTs and allow only explicitly configured signing algorithms."))
					}
				}
			}
			return true
		})
		return nil
	})
	if walkErr != nil {
		return 0, nil, nil, walkErr
	}
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Location.Path != findings[j].Location.Path {
			return findings[i].Location.Path < findings[j].Location.Path
		}
		if findings[i].Location.StartLine != findings[j].Location.StartLine {
			return findings[i].Location.StartLine < findings[j].Location.StartLine
		}
		return findings[i].RuleID < findings[j].RuleID
	})
	sort.Slice(scanErrors, func(i, j int) bool { return scanErrors[i].Path < scanErrors[j].Path })
	return filesAnalyzed, findings, scanErrors, nil
}

func importedPackages(file *ast.File) map[string]string {
	imports := make(map[string]string, len(file.Imports))
	for _, spec := range file.Imports {
		importPath, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			continue
		}
		name := path.Base(importPath)
		if len(name) > 1 && name[0] == 'v' {
			if _, err := strconv.Atoi(name[1:]); err == nil {
				name = path.Base(path.Dir(importPath))
			}
		}
		if spec.Name != nil {
			name = spec.Name.Name
		}
		if name != "_" && name != "." {
			imports[name] = importPath
		}
	}
	return imports
}

func dynamicSQLArgument(call *ast.CallExpr, imports map[string]string, safeSlices map[string]bool) (ast.Expr, bool) {
	query := sqlQueryArgument(call)
	if query == nil {
		return nil, false
	}
	dynamicPattern := false
	ast.Inspect(query, func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.BinaryExpr:
			if node.Op == token.ADD && !staticString(node) {
				dynamicPattern = true
			}
		case *ast.CallExpr:
			function, ok := node.Fun.(*ast.SelectorExpr)
			if !ok || function.Sel.Name != "Sprintf" || len(node.Args) < 2 {
				return true
			}
			if identifier, ok := function.X.(*ast.Ident); ok && imports[identifier.Name] == "fmt" {
				dynamicPattern = true
			}
		}
		return !dynamicPattern
	})
	return query, dynamicPattern && !safeSQLExpression(query, safeSlices, imports)
}

func sqlQueryArgument(call *ast.CallExpr) ast.Expr {
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || !isSQLMethod(selector.Sel.Name) || len(call.Args) == 0 {
		return nil
	}
	index := 0
	if strings.HasSuffix(selector.Sel.Name, "Context") {
		index = 1
	}
	if len(call.Args) <= index {
		return nil
	}
	return call.Args[index]
}

func queryArgumentTainted(call *ast.CallExpr, assignments map[string][]ast.Expr) bool {
	return requestDataFlows(sqlQueryArgument(call), assignments, make(map[string]bool), 0)
}

type requestFlowScope struct {
	start, end  token.Pos
	assignments map[string][]ast.Expr
}

func collectRequestFlowScopes(file *ast.File) []requestFlowScope {
	var scopes []requestFlowScope
	ast.Inspect(file, func(node ast.Node) bool {
		var body *ast.BlockStmt
		switch function := node.(type) {
		case *ast.FuncDecl:
			body = function.Body
		case *ast.FuncLit:
			body = function.Body
		}
		if body == nil {
			return true
		}
		assignments := make(map[string][]ast.Expr)
		ast.Inspect(body, func(child ast.Node) bool {
			if _, nestedFunction := child.(*ast.FuncLit); nestedFunction {
				return false
			}
			switch statement := child.(type) {
			case *ast.AssignStmt:
				for index, target := range statement.Lhs {
					if name, ok := target.(*ast.Ident); ok && index < len(statement.Rhs) {
						assignments[name.Name] = append(assignments[name.Name], statement.Rhs[index])
					}
				}
			case *ast.ValueSpec:
				for index, name := range statement.Names {
					if index < len(statement.Values) {
						assignments[name.Name] = append(assignments[name.Name], statement.Values[index])
					}
				}
			}
			return true
		})
		scopes = append(scopes, requestFlowScope{start: body.Pos(), end: body.End(), assignments: assignments})
		return true
	})
	return scopes
}

func requestFlowAt(scopes []requestFlowScope, position token.Pos) map[string][]ast.Expr {
	var selected *requestFlowScope
	for index := range scopes {
		scope := &scopes[index]
		if position >= scope.start && position <= scope.end && (selected == nil || scope.end-scope.start < selected.end-selected.start) {
			selected = scope
		}
	}
	if selected == nil {
		return nil
	}
	return selected.assignments
}

// requestDataFlows follows function-local identifier assignments back to the
// supported request-input expressions. It is conservative across branches.
func requestDataFlows(expression ast.Expr, assignments map[string][]ast.Expr, resolving map[string]bool, depth int) bool {
	if expression == nil || depth > 32 {
		return false
	}
	if containsRequestInput(expression) {
		return true
	}
	found := false
	ast.Inspect(expression, func(node ast.Node) bool {
		identifier, ok := node.(*ast.Ident)
		if !ok || resolving[identifier.Name] {
			return !found
		}
		for _, source := range assignments[identifier.Name] {
			resolving[identifier.Name] = true
			if requestDataFlows(source, assignments, resolving, depth+1) {
				found = true
			}
			delete(resolving, identifier.Name)
		}
		return !found
	})
	return found
}

type sqlScope struct {
	start, end token.Pos
	safe       map[string]bool
}

func collectSQLScopes(file *ast.File) []sqlScope {
	scopes := make([]sqlScope, 0)
	ast.Inspect(file, func(node ast.Node) bool {
		var body *ast.BlockStmt
		switch function := node.(type) {
		case *ast.FuncDecl:
			body = function.Body
		case *ast.FuncLit:
			body = function.Body
		}
		if body != nil {
			safe := constantSQLSlices(body)
			for name := range constantSQLValues(body) {
				safe[name] = true
			}
			scopes = append(scopes, sqlScope{start: body.Pos(), end: body.End(), safe: safe})
		}
		return true
	})
	return scopes
}

func constantSQLValues(body ast.Node) map[string]bool {
	safe, unsafe := make(map[string]bool), make(map[string]bool)
	mark := func(target ast.Expr, value ast.Expr) {
		name, ok := target.(*ast.Ident)
		if !ok {
			return
		}
		if staticString(value) {
			safe[name.Name] = true
			return
		}
		if call, ok := value.(*ast.CallExpr); ok {
			if function, ok := call.Fun.(*ast.Ident); ok && (function.Name == "append" || function.Name == "make") {
				return
			}
		}
		unsafe[name.Name] = true
	}
	ast.Inspect(body, func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.AssignStmt:
			if len(node.Lhs) == len(node.Rhs) {
				for index, target := range node.Lhs {
					mark(target, node.Rhs[index])
				}
			}
		case *ast.ValueSpec:
			if len(node.Names) == len(node.Values) {
				for index, target := range node.Names {
					mark(target, node.Values[index])
				}
			}
		}
		return true
	})
	for name := range unsafe {
		delete(safe, name)
	}
	return safe
}

func safeSQLSlicesAt(scopes []sqlScope, position token.Pos) map[string]bool {
	var selected *sqlScope
	for index := range scopes {
		scope := &scopes[index]
		if position >= scope.start && position <= scope.end && (selected == nil || scope.end-scope.start < selected.end-selected.start) {
			selected = scope
		}
	}
	if selected == nil {
		return nil
	}
	return selected.safe
}

func constantSQLSlices(body ast.Node) map[string]bool {
	safe, unsafe := make(map[string]bool), make(map[string]bool)
	ast.Inspect(body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		function, ok := call.Fun.(*ast.Ident)
		if !ok || function.Name != "append" || len(call.Args) < 2 {
			return true
		}
		name, ok := call.Args[0].(*ast.Ident)
		if !ok {
			return true
		}
		for _, value := range call.Args[1:] {
			if !staticString(value) {
				unsafe[name.Name] = true
				return true
			}
		}
		safe[name.Name] = true
		return true
	})
	for name := range unsafe {
		delete(safe, name)
	}
	return safe
}

func safeSQLExpression(expression ast.Expr, safeSlices map[string]bool, imports map[string]string) bool {
	switch expression := expression.(type) {
	case *ast.BasicLit:
		return expression.Kind == token.STRING
	case *ast.ParenExpr:
		return safeSQLExpression(expression.X, safeSlices, imports)
	case *ast.BinaryExpr:
		return expression.Op == token.ADD && safeSQLExpression(expression.X, safeSlices, imports) && safeSQLExpression(expression.Y, safeSlices, imports)
	case *ast.Ident:
		return safeSlices[expression.Name]
	case *ast.CallExpr:
		selector, ok := expression.Fun.(*ast.SelectorExpr)
		if !ok || selector.Sel.Name != "Join" || len(expression.Args) != 2 {
			return false
		}
		packageName, ok := selector.X.(*ast.Ident)
		if !ok || imports[packageName.Name] != "strings" || !staticString(expression.Args[1]) {
			return false
		}
		sliceName, ok := expression.Args[0].(*ast.Ident)
		return ok && safeSlices[sliceName.Name]
	default:
		return false
	}
}

func isSQLMethod(name string) bool {
	switch name {
	case "Query", "QueryContext", "QueryRow", "QueryRowContext", "Exec", "ExecContext", "Prepare", "PrepareContext":
		return true
	default:
		return false
	}
}

func staticString(expression ast.Expr) bool {
	switch expression := expression.(type) {
	case *ast.BasicLit:
		return expression.Kind == token.STRING
	case *ast.ParenExpr:
		return staticString(expression.X)
	case *ast.BinaryExpr:
		return expression.Op == token.ADD && staticString(expression.X) && staticString(expression.Y)
	default:
		return false
	}
}

func requestURLArgument(call *ast.CallExpr, imports map[string]string) (ast.Expr, bool) {
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || importsForSelector(selector, imports) != "net/http" {
		return nil, false
	}
	index := -1
	switch selector.Sel.Name {
	case "Get", "Head", "Post", "PostForm":
		index = 0
	case "NewRequest":
		index = 1
	case "NewRequestWithContext":
		index = 2
	}
	if index < 0 || len(call.Args) <= index {
		return nil, false
	}
	return call.Args[index], true
}

func containsRequestInput(expression ast.Expr) bool {
	found := false
	ast.Inspect(expression, func(node ast.Node) bool {
		if found {
			return false
		}
		switch node := node.(type) {
		case *ast.CallExpr:
			selector, ok := node.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			switch selector.Sel.Name {
			case "FormValue", "PostFormValue":
				found = true
			case "Get":
				query, ok := selector.X.(*ast.CallExpr)
				if !ok {
					break
				}
				querySelector, ok := query.Fun.(*ast.SelectorExpr)
				if !ok || querySelector.Sel.Name != "Query" {
					break
				}
				if urlSelector, ok := querySelector.X.(*ast.SelectorExpr); ok && urlSelector.Sel.Name == "URL" {
					found = true
				}
			}
		case *ast.SelectorExpr:
			if node.Sel.Name == "Path" {
				if urlSelector, ok := node.X.(*ast.SelectorExpr); ok && urlSelector.Sel.Name == "URL" {
					found = true
				}
			}
		}
		return !found
	})
	return found
}

func filePathArgument(call *ast.CallExpr, imports map[string]string) (ast.Expr, bool) {
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return nil, false
	}
	importPath := importsForSelector(selector, imports)
	if importPath != "os" && importPath != "io/ioutil" {
		return nil, false
	}
	switch selector.Sel.Name {
	case "Open", "Create", "ReadFile", "WriteFile", "Remove", "RemoveAll", "Stat", "Mkdir", "MkdirAll":
		if len(call.Args) > 0 {
			return call.Args[0], true
		}
	case "OpenFile":
		if len(call.Args) > 0 {
			return call.Args[0], true
		}
	}
	return nil, false
}

func filePermissionArgument(call *ast.CallExpr, imports map[string]string) (ast.Expr, bool) {
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || importsForSelector(selector, imports) != "os" {
		return nil, false
	}
	index := -1
	switch selector.Sel.Name {
	case "OpenFile", "WriteFile":
		index = 2
	case "Mkdir", "MkdirAll":
		index = 1
	}
	if index < 0 || len(call.Args) <= index {
		return nil, false
	}
	return call.Args[index], true
}

func missingHTTPTimeoutFinding(literal *ast.CompositeLit, imports map[string]string, fset *token.FileSet, filePath, root string) (Finding, bool) {
	typeName, ok := literal.Type.(*ast.SelectorExpr)
	if !ok || typeName.Sel.Name != "Server" || importsForSelector(typeName, imports) != "net/http" {
		return Finding{}, false
	}
	for _, element := range literal.Elts {
		field, ok := element.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		name, ok := field.Key.(*ast.Ident)
		if ok && (name.Name == "ReadHeaderTimeout" || name.Name == "ReadTimeout" || name.Name == "WriteTimeout" || name.Name == "IdleTimeout") {
			return Finding{}, false
		}
	}
	return goFinding("BS-GO-HTTP-001", "HTTP server has no configured timeouts", "An http.Server literal sets none of its read or write timeouts. Slow clients may hold connections and resources for too long.", SeverityMedium, ConfidenceLow, []string{"A02:2025"}, []string{"CWE-400"}, fset, filePath, root, literal, "Set suitable ReadHeaderTimeout, ReadTimeout, WriteTimeout, and IdleTimeout values for the service."), true
}

func missingHTTPClientTimeoutFinding(literal *ast.CompositeLit, imports map[string]string, fset *token.FileSet, filePath, root string) (Finding, bool) {
	typeName, ok := literal.Type.(*ast.SelectorExpr)
	if !ok || typeName.Sel.Name != "Client" || importsForSelector(typeName, imports) != "net/http" {
		return Finding{}, false
	}
	for _, element := range literal.Elts {
		field, ok := element.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		name, ok := field.Key.(*ast.Ident)
		if ok && name.Name == "Timeout" {
			return Finding{}, false
		}
	}
	return goFinding("BS-GO-HTTP-002", "HTTP client has no configured timeout", "An http.Client literal has no overall timeout. A request context or custom transport may still impose a limit; verify that every request is bounded.", SeverityMedium, ConfidenceLow, []string{"A02:2025"}, []string{"CWE-400"}, fset, filePath, root, literal, "Set a suitable http.Client.Timeout or ensure every request uses a deadline-bound context."), true
}

func missingHTTPListenerTimeoutFinding(call *ast.CallExpr, imports map[string]string, fset *token.FileSet, filePath, root string) (Finding, bool) {
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || importsForSelector(selector, imports) != "net/http" || (selector.Sel.Name != "ListenAndServe" && selector.Sel.Name != "ListenAndServeTLS") {
		return Finding{}, false
	}
	return goFinding("BS-GO-HTTP-003", "HTTP listener uses default server without timeouts", "http.ListenAndServe and ListenAndServeTLS use a default server that does not let this call configure read or write timeouts.", SeverityMedium, ConfidenceMedium, []string{"A02:2025"}, []string{"CWE-400"}, fset, filePath, root, call, "Create an http.Server with suitable ReadHeaderTimeout, ReadTimeout, WriteTimeout, and IdleTimeout values, then call its ListenAndServe method."), true
}

func ignoredErrorAssignment(assignment *ast.AssignStmt, imports map[string]string) bool {
	if len(assignment.Rhs) != 1 {
		return false
	}
	call, ok := assignment.Rhs[0].(*ast.CallExpr)
	if !ok || intentionallyIgnoredError(call, imports) || len(assignment.Lhs) != knownErrorReturnCount(call, imports) {
		return false
	}
	for _, target := range assignment.Lhs {
		identifier, ok := target.(*ast.Ident)
		if !ok || identifier.Name != "_" {
			return false
		}
	}
	return true
}

func intentionallyIgnoredError(call *ast.CallExpr, imports map[string]string) bool {
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || importsForSelector(selector, imports) != "io" || selector.Sel.Name != "Copy" || len(call.Args) == 0 {
		return false
	}
	destination, ok := call.Args[0].(*ast.SelectorExpr)
	if !ok || destination.Sel.Name != "Discard" {
		return false
	}
	packageName, ok := destination.X.(*ast.Ident)
	return ok && imports[packageName.Name] == "io"
}

func knownErrorReturnCount(call *ast.CallExpr, imports map[string]string) int {
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return 0
	}
	packagePath := importsForSelector(selector, imports)
	method := selector.Sel.Name
	switch packagePath {
	case "os":
		switch method {
		case "Chmod", "Chown", "Mkdir", "MkdirAll", "Remove", "RemoveAll", "Rename", "WriteFile":
			return 1
		case "Create", "CreateTemp", "Open", "OpenFile", "ReadFile", "Stat":
			return 2
		}
	case "io", "io/ioutil":
		switch method {
		case "Copy", "CopyN", "ReadAll", "ReadFull", "WriteString":
			return 2
		}
	case "encoding/json":
		switch method {
		case "Unmarshal":
			return 1
		case "Marshal", "MarshalIndent":
			return 2
		}
	case "fmt":
		switch method {
		case "Fprint", "Fprintf", "Fprintln":
			return 2
		}
	case "net/http":
		if method == "ListenAndServe" || method == "ListenAndServeTLS" {
			return 1
		}
	}
	return 0
}

func sensitiveLogArgument(call *ast.CallExpr, imports map[string]string, assignments map[string][]ast.Expr) ast.Expr {
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return nil
	}
	packagePath := importsForSelector(selector, imports)
	method := selector.Sel.Name
	allowed := false
	switch packagePath {
	case "log":
		allowed = strings.HasPrefix(method, "Print") || strings.HasPrefix(method, "Fatal") || strings.HasPrefix(method, "Panic")
	case "log/slog":
		allowed = method == "Debug" || method == "Info" || method == "Warn" || method == "Error"
	}
	if !allowed {
		return nil
	}
	for _, argument := range call.Args {
		if sensitiveLogValue(argument, assignments, make(map[string]bool), 0) {
			return argument
		}
	}
	return nil
}

func sensitiveLogValue(expression ast.Expr, assignments map[string][]ast.Expr, resolving map[string]bool, depth int) bool {
	if expression == nil || depth > 32 {
		return false
	}
	found := false
	ast.Inspect(expression, func(node ast.Node) bool {
		if found {
			return false
		}
		switch node := node.(type) {
		case *ast.SelectorExpr:
			if sensitiveIdentifier(node.Sel.Name) {
				found = true
			}
			// A field access only logs the selected field, not every field on
			// the receiver's struct (e.g. userCtx.UserID is safe).
			return false
		case *ast.BinaryExpr:
			// A comparison commonly turns a secret into a safe presence/validity
			// boolean (e.g. accessKey != ""). Do not trace the original value.
			switch node.Op {
			case token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ:
				return false
			}
		case *ast.Ident:
			if sensitiveIdentifier(node.Name) {
				found = true
				return false
			}
			if resolving[node.Name] {
				return false
			}
			resolving[node.Name] = true
			for _, value := range assignments[node.Name] {
				switch value.(type) {
				case *ast.Ident, *ast.SelectorExpr, *ast.CompositeLit:
				default:
					continue
				}
				if sensitiveLogValue(value, assignments, resolving, depth+1) {
					found = true
					break
				}
			}
			delete(resolving, node.Name)
			return false
		}
		return true
	})
	return found
}

func sensitiveIdentifier(name string) bool {
	name = strings.ToLower(strings.NewReplacer("_", "", "-", "").Replace(name))
	for _, nonSecretName := range []string{"prefix", "hash", "digest", "masked", "redacted", "audience", "claim", "scope", "subject", "issuer", "tokenid", "tokenname", "tokentype"} {
		if strings.Contains(name, nonSecretName) {
			return false
		}
	}
	for _, secretName := range []string{"password", "passwd", "secret", "credential", "accesstoken", "refreshtoken", "apikey", "privatekey", "accesskey", "token"} {
		if strings.Contains(name, secretName) {
			return true
		}
	}
	return false
}

func hasGroupOrOtherWrite(expression ast.Expr) bool {
	literal, ok := expression.(*ast.BasicLit)
	if !ok || literal.Kind != token.INT {
		return false
	}
	mode, err := strconv.ParseUint(literal.Value, 0, 32)
	return err == nil && mode&0o022 != 0
}

func hardcodedSecretFinding(key, value ast.Expr, fset *token.FileSet, filePath, root string) (Finding, bool) {
	var name string
	switch key := key.(type) {
	case *ast.Ident:
		name = key.Name
	case *ast.SelectorExpr:
		name = key.Sel.Name
	case *ast.BasicLit:
		if key.Kind == token.STRING {
			name, _ = strconv.Unquote(key.Value)
		}
	}
	name = strings.ToLower(strings.NewReplacer("_", "", "-", "").Replace(name))
	// Redis key prefixes describe key namespaces; they are not credentials.
	if strings.HasSuffix(name, "prefix") {
		return Finding{}, false
	}
	for _, nonSecretTokenName := range []string{"audience", "claim", "scope", "subject", "issuer", "type", "name"} {
		if strings.Contains(name, nonSecretTokenName) {
			return Finding{}, false
		}
	}
	if !strings.Contains(name, "password") && !strings.Contains(name, "passwd") && !strings.Contains(name, "secret") && !strings.Contains(name, "token") && !strings.Contains(name, "apikey") && !strings.Contains(name, "privatekey") && !strings.Contains(name, "accesskey") {
		return Finding{}, false
	}
	literal, ok := value.(*ast.BasicLit)
	if !ok || literal.Kind != token.STRING {
		return Finding{}, false
	}
	secret, err := strconv.Unquote(literal.Value)
	if err != nil || len(strings.TrimSpace(secret)) < 8 {
		return Finding{}, false
	}
	placeholder := strings.ToLower(secret)
	for _, marker := range []string{"example", "changeme", "change_me", "placeholder", "your_", "dummy", "sample", "<", "${"} {
		if strings.Contains(placeholder, marker) {
			return Finding{}, false
		}
	}

	severity, confidence := SeverityMedium, ConfidenceLow
	if recognizableSecret(secret) {
		severity, confidence = SeverityHigh, ConfidenceHigh
	} else if looksRandom(secret) {
		severity, confidence = SeverityHigh, ConfidenceMedium
	}
	title := "Possible hard-coded secret"
	description := "A string literal is assigned to a credential-like identifier. This is a name-based heuristic; verify whether the value is a live credential. The report omits the literal value."
	recommendation := "Verify whether this literal is a live credential. If it is, move it to a secret manager or environment configuration and rotate it."
	if confidence == ConfidenceHigh {
		title = "Likely hard-coded secret"
		description = "A credential-like literal matches a recognizable secret format. Treat it as exposed until verified. The report omits the literal value."
		recommendation = "Remove the credential from source and rotate it; removing it from the current file does not remove it from repository history."
	}
	if confidence == ConfidenceLow && strings.HasSuffix(filePath, "_test.go") {
		return Finding{}, false
	}
	return goFinding("BS-GO-SECRET-001", title, description, severity, confidence, []string{"A07:2025"}, []string{"CWE-798"}, fset, filePath, root, key, recommendation), true
}

func recognizableSecret(value string) bool {
	if strings.Contains(value, "-----BEGIN ") && strings.Contains(value, "PRIVATE KEY-----") {
		return true
	}
	for _, prefix := range []string{"ghp_", "github_pat_", "gho_", "ghu_", "ghs_", "ghr_", "sk_live_", "sk_test_", "xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-", "AIzaSy"} {
		if strings.HasPrefix(value, prefix) {
			return true
		}
	}
	return false
}

func looksRandom(value string) bool {
	if len(value) < 40 {
		return false
	}
	frequencies := make(map[rune]int)
	classes := map[string]bool{}
	for _, char := range value {
		frequencies[char]++
		switch {
		case char >= 'a' && char <= 'z', char >= 'A' && char <= 'Z':
			classes["letter"] = true
		case char >= '0' && char <= '9':
			classes["digit"] = true
		default:
			classes["symbol"] = true
		}
	}
	if len(classes) < 2 {
		return false
	}
	length := float64(len([]rune(value)))
	entropy := 0.0
	for _, count := range frequencies {
		probability := float64(count) / length
		entropy -= probability * math.Log2(probability)
	}
	return entropy >= 3.5
}

func shellCommandArgument(call *ast.CallExpr, imports map[string]string) ast.Expr {
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || importsForSelector(selector, imports) != "os/exec" {
		return nil
	}
	argumentOffset := 0
	switch selector.Sel.Name {
	case "Command":
	case "CommandContext":
		argumentOffset = 1
	default:
		return nil
	}
	if len(call.Args) < argumentOffset+3 {
		return nil
	}
	program, ok := call.Args[argumentOffset].(*ast.BasicLit)
	if !ok || program.Kind != token.STRING {
		return nil
	}
	programName, err := strconv.Unquote(program.Value)
	if err != nil || (path.Base(programName) != "sh" && path.Base(programName) != "bash" && path.Base(programName) != "zsh") {
		return nil
	}
	shellFlag, ok := call.Args[argumentOffset+1].(*ast.BasicLit)
	if !ok || shellFlag.Kind != token.STRING || shellFlag.Value != `"-c"` {
		return nil
	}
	command := call.Args[argumentOffset+2]
	if _, isLiteral := command.(*ast.BasicLit); isLiteral {
		return nil
	}
	return command
}

func weakHashCall(call *ast.CallExpr, imports map[string]string) bool {
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || (selector.Sel.Name != "New" && selector.Sel.Name != "Sum") {
		return false
	}
	return weakHashPackage(importsForSelector(selector, imports))
}

func weakHashPackage(importPath string) bool {
	return importPath == "crypto/md5" || importPath == "crypto/sha1"
}

func tlsConfigFindings(literal *ast.CompositeLit, imports map[string]string, fset *token.FileSet, filePath, root string) []Finding {
	typeSelector, ok := literal.Type.(*ast.SelectorExpr)
	if !ok || importsForSelector(typeSelector, imports) != "crypto/tls" || typeSelector.Sel.Name != "Config" {
		return nil
	}
	var findings []Finding
	for _, element := range literal.Elts {
		field, ok := element.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		name, ok := field.Key.(*ast.Ident)
		if !ok {
			continue
		}
		if name.Name == "InsecureSkipVerify" && isTrue(field.Value) {
			findings = append(findings, goFinding("BS-GO-TLS-001", "TLS certificate verification disabled", "TLS peer certificates are not verified, which can expose connections to interception.", SeverityHigh, ConfidenceHigh, []string{"A02:2025"}, []string{"CWE-295"}, fset, filePath, root, field, "Keep certificate verification enabled and configure the correct trust roots."))
		}
		if name.Name == "MinVersion" && isLegacyTLSVersion(field.Value, imports) {
			findings = append(findings, goFinding("BS-GO-TLS-002", "Legacy TLS protocol allowed", "The minimum TLS version is set to TLS 1.0 or TLS 1.1, which are obsolete protocol versions.", SeverityHigh, ConfidenceHigh, []string{"A02:2025"}, []string{"CWE-326"}, fset, filePath, root, field, "Require TLS 1.2 or newer, subject to your clients' compatibility requirements."))
		}
	}
	return findings
}

func isTrue(expression ast.Expr) bool {
	identifier, ok := expression.(*ast.Ident)
	return ok && identifier.Name == "true"
}

func isLegacyTLSVersion(expression ast.Expr, imports map[string]string) bool {
	selector, ok := expression.(*ast.SelectorExpr)
	if !ok || importsForSelector(selector, imports) != "crypto/tls" {
		return false
	}
	return selector.Sel.Name == "VersionTLS10" || selector.Sel.Name == "VersionTLS11"
}

func importsForSelector(selector *ast.SelectorExpr, imports map[string]string) string {
	identifier, ok := selector.X.(*ast.Ident)
	if !ok {
		return ""
	}
	return imports[identifier.Name]
}

func goFinding(ruleID, title, description string, severity Severity, confidence Confidence, owasp, cwe []string, fset *token.FileSet, filePath, root string, node ast.Node, recommendation string) Finding {
	line := fset.Position(node.Pos()).Line
	return Finding{
		RuleID:         ruleID,
		Title:          title,
		Description:    description,
		Severity:       severity,
		Confidence:     confidence,
		OWASP:          owasp,
		CWE:            cwe,
		Location:       Location{Path: relativePath(root, filePath), StartLine: line},
		Evidence:       "The analyzer matched a known source-code pattern at this location.",
		Code:           sourceEvidence(filePath, line, ruleID),
		Impact:         impactForRule(ruleID),
		Recommendation: recommendation,
	}
}

func sourceEvidence(filePath string, focusLine int, ruleID string) []CodeLine {
	// Never copy a possible credential into the report itself.
	if ruleID == "BS-GO-SECRET-001" {
		return nil
	}
	source, err := os.ReadFile(filePath)
	if err != nil {
		return nil
	}
	lines := strings.Split(string(source), "\n")
	if focusLine < 1 || focusLine > len(lines) {
		return nil
	}
	first := focusLine - 2
	if first < 1 {
		first = 1
	}
	last := focusLine + 2
	if last > len(lines) {
		last = len(lines)
	}
	result := make([]CodeLine, 0, last-first+1)
	for number := first; number <= last; number++ {
		result = append(result, CodeLine{Number: number, Text: lines[number-1], Focus: number == focusLine})
	}
	return result
}

func impactForRule(ruleID string) string {
	switch ruleID {
	case "BS-GO-SQL-001":
		return "If untrusted input can change the query structure, an attacker may read, alter, or delete database data and may bypass application checks."
	case "BS-GO-CMD-001":
		return "If untrusted input reaches the shell, an attacker may execute arbitrary commands with the service account's privileges."
	case "BS-GO-LOG-001":
		return "If the value is a live credential and logs are exposed, an attacker may reuse it to access the related account or service."
	case "BS-GO-CRYPTO-001":
		return "Where this hash protects security-sensitive data, collisions or weak resistance may let attackers forge values or undermine integrity checks."
	case "BS-GO-SSRF-001":
		return "If the destination is not restricted, an attacker may make the service contact internal systems or cloud metadata endpoints and expose their responses."
	case "BS-GO-PATH-001":
		return "If the resolved path can escape its intended directory, an attacker may read or overwrite files available to the service account."
	case "BS-GO-FILE-001":
		return "On a shared host, another local user may modify or read files that were intended to be restricted, potentially changing service behavior or exposing secrets."
	case "BS-GO-ERR-001":
		return "A failed operation may go unnoticed, leaving incomplete or inconsistent state and allowing later code to proceed as if it succeeded."
	case "BS-GO-SECRET-001":
		return "If the literal is a real credential, anyone who can access the repository or its history may use it to access the associated system."
	case "BS-GO-HTTP-001", "BS-GO-HTTP-002", "BS-GO-HTTP-003":
		return "A slow or unresponsive peer may hold connections and goroutines for too long, exhausting resources and making the service unavailable."
	case "BS-GO-TLS-001":
		return "An attacker able to intercept the connection may impersonate the peer, read traffic, or modify data in transit."
	case "BS-GO-TLS-002":
		return "A connection may negotiate obsolete cryptography that is more vulnerable to interception or downgrade attacks."
	case "BS-GO-AUTH-001":
		return "If unsigned tokens are accepted, an attacker may forge identity or privilege claims and impersonate users."
	default:
		return "The security consequence depends on whether the affected code path is reachable and exploitable in this application."
	}
}

func relativePath(root, filePath string) string {
	relative, err := filepath.Rel(root, filePath)
	if err != nil {
		return filepath.ToSlash(filePath)
	}
	return filepath.ToSlash(relative)
}

func scanErrorMessage(root, message string) string {
	return strings.ReplaceAll(message, root+string(filepath.Separator), "")
}
