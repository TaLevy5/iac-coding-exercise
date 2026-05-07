package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/ast"
	"github.com/open-policy-agent/opa/bundle"
	"github.com/open-policy-agent/opa/loader"
	"github.com/open-policy-agent/opa/rego"
	"github.com/stretchr/testify/assert"
)

// TestFindLineForPath unit-tests the Go line-detection logic in isolation.
// Each case covers a line-detection scenario used by policy output.
func TestFindLineForPath(t *testing.T) {
	tests := []struct {
		name     string
		json     string
		path     string
		wantLine int
	}{
		{
			name:     "key and value on same line",
			json:     `{"key": "value"}`,
			path:     "key",
			wantLine: 1,
		},
		{
			// This is the edge case that ruled out gjson:
			// gjson would return line 3 (the value "Standard"),
			// but the requirement is line 2 (the key "securityType").
			name:     "key and value on different lines - returns key line",
			json:     "{\n  \"securityType\":\n    \"Standard\"\n}",
			path:     "securityType",
			wantLine: 2,
		},
		{
			// Nested object path: properties.hardwareProfile.vmSize.
			name:     "nested object path",
			json:     "{\n  \"properties\": {\n    \"hardwareProfile\": {\n      \"vmSize\": \"Basic_A0\"\n    }\n  }\n}",
			path:     "properties.hardwareProfile.vmSize",
			wantLine: 4,
		},
		{
			// Array index path: resources.0.vmSize.
			name:     "array index in path",
			json:     "{\n  \"resources\": [\n    {\n      \"vmSize\": \"Basic_A0\"\n    }\n  ]\n}",
			path:     "resources.0.vmSize",
			wantLine: 4,
		},
		{
			// Returns the key line when the path points to an object.
			name:     "path ends at object key",
			json:     "{\n  \"properties\": {\n    \"securityProfile\": {\n      \"securityType\": \"Standard\"\n    }\n  }\n}",
			path:     "properties",
			wantLine: 2,
		},
		{
			// Returns the opening '{' line when the path points to an array element.
			name:     "path ends at array element - returns opening brace line",
			json:     "{\n  \"resources\": [\n    {\n      \"type\": \"Microsoft.Compute/virtualMachines\",\n      \"name\": \"vm-without-properties\"\n    }\n  ]\n}",
			path:     "resources.0",
			wantLine: 3,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			line, err := findLineForPath([]byte(tt.json), tt.path)
			assert.NoError(t, err)
			assert.Equal(t, tt.wantLine, line)
		})
	}
}

// Integration test: evaluates the real Rego policy on test_cases.json
// and verifies both risk paths and their line numbers.
func TestAnalyzePolicy(t *testing.T) {
	compiler := compilePolicy(t)
	rawJSON, paths := evaluatePolicy(t, compiler, "../policies/toy_resource/test_cases.json")

	wantPaths := []string{
		// resource 0 (Standard_B1s + TrustedLaunch) is the negative case — no risks expected.
		"resources.1.properties",
		"resources.1.properties.hardwareProfile.vmSize",
		"resources.2.properties.hardwareProfile.vmSize",
		"resources.2.properties.securityProfile",
		"resources.3.properties.securityProfile.securityType",
		"resources.4.properties.hardwareProfile.vmSize",
		"resources.5.properties.securityProfile.securityType",
		"resources.6", // Case D: properties field absent entirely
	}

	assert.Equal(t, wantPaths, paths)

	wantLines := []int{20, 22, 31, 33, 44, 53, 68, 72} // 72 = opening '{' line for resources[6] (Case D)
	for i, p := range paths {
		line, err := findLineForPath(rawJSON, p)
		assert.NoError(t, err, "findLineForPath for path %q", p)
		assert.Equal(t, wantLines[i], line, "line for path %q", p)
	}
}

// TestNegativeCase verifies that a fully compliant ARM template produces no risk paths.
func TestNegativeCase(t *testing.T) {
	compiler := compilePolicy(t)
	_, paths := evaluatePolicy(t, compiler, "../policies/toy_resource/negative.json")
	assert.Empty(t, paths, "negative.json should produce no risks")
}

// compilePolicy loads and compiles the Rego policy for use in tests.
func compilePolicy(t *testing.T) *ast.Compiler {
	t.Helper()
	policyPath, _ := filepath.Abs("../policies/toy_resource/policy.rego")
	policies, err := loader.NewFileLoader().Filtered([]string{policyPath}, func(_ string, info os.FileInfo, _ int) bool {
		return !info.IsDir() && !strings.HasSuffix(info.Name(), bundle.RegoExt)
	})
	if err != nil {
		t.Fatalf("failed to load policy: %v", err)
	}
	compiler := ast.NewCompiler().
		WithStrict(true).
		WithUnsafeBuiltins(map[string]struct{}{
			ast.HTTPSend.Name:   {},
			ast.OPARuntime.Name: {},
		})
	compiler.Compile(policies.ParsedModules())
	if compiler.Failed() {
		t.Fatalf("failed to compile policy: %v", compiler.Errors)
	}
	return compiler
}

// evaluatePolicy evaluates the Rego policy on a JSON file
// and returns the raw JSON with the sorted risk paths.
func evaluatePolicy(t *testing.T, compiler *ast.Compiler, jsonPath string) ([]byte, []string) {
	t.Helper()
	rawJSON, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatalf("failed to read %s: %v", jsonPath, err)
	}
	var input map[string]any
	if err = json.Unmarshal(rawJSON, &input); err != nil {
		t.Fatalf("failed to parse JSON: %v", err)
	}
	preparedQuery, err := rego.New(
		rego.Compiler(compiler),
		rego.Query("risk_path = data.example.analyze"),
		rego.Input(input),
	).PrepareForEval(context.Background())
	if err != nil {
		t.Fatalf("failed to prepare query: %v", err)
	}
	resultSet, err := preparedQuery.Eval(context.Background())
	if err != nil {
		t.Fatalf("failed to evaluate policy: %v", err)
	}
	paths := extractPaths(resultSet[0].Bindings["risk_path"])
	sort.Strings(paths)
	return rawJSON, paths
}
