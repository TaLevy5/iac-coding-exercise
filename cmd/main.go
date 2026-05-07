package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/open-policy-agent/opa/ast"
	"github.com/open-policy-agent/opa/bundle"
	"github.com/open-policy-agent/opa/loader"
	"github.com/open-policy-agent/opa/rego"
	"github.com/open-policy-agent/opa/topdown"
)

const (
	resourceType = "toy_resource"
)

func main() {
	ctx := context.Background()
	// load risk policies
	var err error
	var policies *loader.Result

	policyAbsolutePath, _ := filepath.Abs(fmt.Sprintf("policies/%v/policy.rego", resourceType))
	if policies, err = loader.NewFileLoader().Filtered([]string{policyAbsolutePath}, func(_ string, info os.FileInfo, _ int) bool {
		return !info.IsDir() && !strings.HasSuffix(info.Name(), bundle.RegoExt)
	}); err != nil {
		panic(err)
	}

	compiler :=
		ast.NewCompiler().
			WithEnablePrintStatements(true).
			WithStrict(true).
			WithUnsafeBuiltins(map[string]struct{}{
				ast.HTTPSend.Name:   {},
				ast.OPARuntime.Name: {},
			})

	// compile risk policies
	compiler.Compile(policies.ParsedModules())
	if compiler.Failed() {
		panic(compiler.Errors)
	}

	// read resource declaration file
	resourceDeclarationFileAbsolutePath, _ := filepath.Abs(fmt.Sprintf("policies/%v/positive.json", resourceType))
	resourceFileContent, err := os.ReadFile(resourceDeclarationFileAbsolutePath)
	if err != nil {
		panic(err)
	}

	var resourceFileInput map[string]any
	err = json.Unmarshal(resourceFileContent, &resourceFileInput)
	if err != nil {
		panic(err)
	}

	// query the resource declaration file for risks
	var preparedEvalQuery rego.PreparedEvalQuery
	if preparedEvalQuery, err =
		rego.New(
			rego.Compiler(compiler),
			rego.PrintHook(topdown.NewPrintHook(os.Stdout)),
			rego.Query("risk_path = data.example.analyze"),
			rego.Input(resourceFileInput),
		).PrepareForEval(ctx); err != nil {
		panic(err)
	}

	// print the resultant risks
	var resultSet rego.ResultSet
	if resultSet, err = preparedEvalQuery.Eval(ctx); err != nil {
		panic(err)
	}

	if len(resultSet) == 0 {
		fmt.Println("Risk Paths: []")
		fmt.Println("Risk Lines: []")
		return
	}

	printResults(resourceFileContent, resultSet[0].Bindings["risk_path"])
}

// printResults extracts risk paths from the OPA binding, finds their line numbers,
// and prints both in the required format.
func printResults(rawJSON []byte, binding any) {
	paths := extractPaths(binding)
	sort.Strings(paths)

	lines := make([]int, len(paths))
	for i, p := range paths {
		line, err := findLineForPath(rawJSON, p)
		if err != nil {
			fmt.Fprintf(os.Stderr, "warning: could not find line for path %q: %v\n", p, err)
			line = -1
		}
		lines[i] = line
	}

	fmt.Printf("Risk Paths: [%s]\n", strings.Join(paths, "\n"))
	fmt.Println("Risk Lines:", lines)
}

// extractPaths converts the OPA result binding (a []interface{} of strings) into a []string.
func extractPaths(binding any) []string {
	items, ok := binding.([]interface{})
	if !ok {
		return nil
	}
	paths := make([]string, 0, len(items))
	for _, item := range items {
		if s, ok := item.(string); ok {
			paths = append(paths, s)
		}
	}
	return paths
}

// findLineForPath returns the 1-based line number of the key at the given dot-notated path
// within raw JSON. Always reports the key's line, even when the value is on a different line.
func findLineForPath(raw []byte, dotPath string) (int, error) {
	segments := strings.Split(dotPath, ".")
	dec := json.NewDecoder(bytes.NewReader(raw))
	return walkToSegments(dec, raw, segments)
}

// walkToSegments reads the next JSON container and continues traversal
// according to the remaining dot-path segments.
func walkToSegments(dec *json.Decoder, raw []byte, segments []string) (int, error) {
	tok, err := dec.Token()
	if err != nil {
		return 0, fmt.Errorf("reading token: %w", err)
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return 0, fmt.Errorf("expected JSON delimiter, got %T", tok)
	}
	// InputOffset points after the delimiter, so subtract 1 to get its position.
	delimPos := dec.InputOffset() - 1
	if len(segments) == 0 {
		return lineAt(raw, delimPos), nil
	}
	head, tail := segments[0], segments[1:]
	switch delim {
	case '{':
		return seekInObject(dec, raw, head, tail)
	case '[':
		idx, atoiErr := strconv.Atoi(head)
		if atoiErr != nil {
			return 0, fmt.Errorf("invalid array index %q: %w", head, atoiErr)
		}
		return seekInArray(dec, raw, idx, tail)
	}
	return lineAt(raw, delimPos), nil
}

// seekInObject scans a JSON object for the target key and returns its line number.
// The key position is derived from InputOffset by subtracting its length (including quotes).
func seekInObject(dec *json.Decoder, raw []byte, targetKey string, remaining []string) (int, error) {
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return 0, fmt.Errorf("reading object key: %w", err)
		}
		key, _ := tok.(string)
		// InputOffset() is right after the closing " of the key string.
		// For the expected ARM-style field names, len(key)+2 gives the byte length of "key" in JSON.
		keyStart := dec.InputOffset() - int64(len(key)) - 2
		if key == targetKey {
			if len(remaining) == 0 {
				return lineAt(raw, keyStart), nil
			}
			return walkToSegments(dec, raw, remaining)
		}
		skipValue(dec)
	}
	return 0, fmt.Errorf("key %q not found", targetKey)
}

// seekInArray scans a JSON array and, upon reaching the target index,
// continues traversal using the remaining path segments.
func seekInArray(dec *json.Decoder, raw []byte, targetIdx int, remaining []string) (int, error) {
	for i := 0; dec.More(); i++ {
		if i == targetIdx {
			return walkToSegments(dec, raw, remaining)
		}
		skipValue(dec)
	}
	return 0, fmt.Errorf("index %d out of range", targetIdx)
}

// skipValue consumes one complete JSON value from the decoder.
// For scalars this is a single token; for objects and arrays it reads until
// the matching closing delimiter, tracking nesting depth.
func skipValue(dec *json.Decoder) {
	tok, err := dec.Token()
	if err != nil {
		return
	}
	if _, isDelim := tok.(json.Delim); !isDelim {
		return
	}
	depth := 1
	for depth > 0 {
		t, err := dec.Token()
		if err != nil {
			return
		}
		if d, ok := t.(json.Delim); ok {
			switch d {
			case '{', '[':
				depth++
			case '}', ']':
				depth--
			}
		}
	}
}

// lineAt converts a byte offset into a 1-based line number by counting
// newline characters before that offset in the raw JSON.
func lineAt(raw []byte, offset int64) int {
	return bytes.Count(raw[:offset], []byte("\n")) + 1
}
