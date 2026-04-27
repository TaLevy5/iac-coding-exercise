# IaC Risk Scanner — Tenable Coding Exercise

## Overview

This tool scans Azure ARM template JSON files for infrastructure risks using
[Open Policy Agent (OPA)](https://www.openpolicyagent.org/). Risk detection logic
is written in Rego; the evaluation engine and line-number detection are written in Go.

## How to Run

```bash
go run ./cmd/main.go
```

The engine evaluates `policies/toy_resource/positive.json` and prints the risk paths
and their line numbers.

**Example output:**

```
Risk Paths: [
resources.0.properties
resources.0.properties.hardwareProfile.vmSize
resources.1.properties.hardwareProfile.vmSize
resources.1.properties.securityProfile.securityType
]
Risk Lines: [10 12 50 80]
```

Each path identifies a field that caused a risk. The corresponding line number points
to that field's key in `positive.json`. Where the risky field is absent, the path and
line point to the closest existing parent — for example, `resources.0.properties`
on line 10 because `securityProfile` is missing from that resource entirely.

---

## Task 1 — vmSize Check (Rego)

**Risk:** A virtual machine using a non-Standard_B VM size is a financial risk.

**Policy rule:** `vmSize` must start with `"Standard_B"`. Any other series triggers a risk.

**Design choices:**
- Uses Rego's built-in `startswith()` for the series check.
- Filters by `resource.type == "Microsoft.Compute/virtualMachines"` so non-VM resources
  in the same ARM template are never flagged.
- Output path points directly to the `vmSize` field:
  `resources.N.properties.hardwareProfile.vmSize`

---

## Task 2 — securityType Check (Rego)

**Risk:** A virtual machine without `securityType: "TrustedLaunch"` is vulnerable.
A missing field counts as a risk because its implicit default is `"Standard"`.

**Policy:** when the target field is missing, the output path points to the closest
existing parent element. Four mutually exclusive cases handle every possible state:

| Case | Condition | Output path |
|------|-----------|-------------|
| A | `securityType` exists but ≠ `"TrustedLaunch"` | `resources.N.properties.securityProfile.securityType` |
| B | `securityProfile` exists, `securityType` absent | `resources.N.properties.securityProfile` |
| C | `securityProfile` absent, `properties` present | `resources.N.properties` |
| D | `properties` absent entirely | `resources.N` |

**Edge case — Case D:** The assignment says *"don't assume too much about the resource."*
A VM with no `properties` field at all is still a security risk — `securityType` is
implicitly `"Standard"`. In this case the closest existing parent is the resource
object itself, so the output path is `resources.N`. The `resource.type` check still
works because `type` is a sibling of `properties`, not a child of it.

**Mutual exclusivity:** each case is guarded so that exactly one fires per risky resource,
preventing duplicate paths for the same issue.

---

## Task 3 — Line Detection (Go)

**Goal:** for each risk path returned by Rego, find the 1-based line number of that
field's key in the original JSON file.

### Approach considered: gjson library

The first approach evaluated was the `gjson` library, which provides concise path-based
JSON lookup in two lines of code. However, it has a fundamental limitation for this use
case:

`gjson` reports the byte offset of the **value**, not the **key**. When a key and its
value appear on different lines — a valid and realistic JSON format — this gives the
wrong line number:

```json
"securityType":
  "Standard"
```

`gjson` would report the line of `"Standard"` (line 2).
The requirement is the line of `"securityType"` (line 1).

As clarified in the requirements: the key's line must always be returned.

### Approach considered: gjson + text search (hybrid)

To fix the key-vs-value problem, a hybrid approach was evaluated:
1. Use `gjson.Get(raw, parentPath)` to locate the parent object in the JSON
2. Search within the parent's raw text for the target key name using `bytes.Index`
3. Add the parent's byte offset to get the absolute position → line number

This would correctly return the key's line. However, it has a **critical correctness bug**:
`bytes.Index` is a plain text search — it matches the key name string anywhere inside
the parent object's raw text, including inside value strings:

```json
"securityProfile": {
  "note": "securityType was renamed in API v2",
  "securityType": "ConfidentialVM"
}
```

When searching for `"securityType"` inside this object, `bytes.Index` finds it first
inside the value of `"note"` — returning the wrong line. This cannot be fixed without
actually parsing the JSON structure, which defeats the purpose of the approach.

### Chosen approach: Streaming JSON parser

The solution uses `json.Decoder` from Go's standard library in streaming token mode.
`Token()` reads one JSON token at a time, and `InputOffset()` gives the exact byte
position. Since `InputOffset()` is positioned right after the most recently read token,
the key's start is computed as `InputOffset() - len(key) - 2` (subtracting the key
length plus both surrounding quotes).

Each function has a single, clear responsibility:

| Function | Responsibility |
|----------|----------------|
| `findLineForPath` | Splits the dot path into segments and starts the walk |
| `walkToSegments` | Reads the next `{` or `[`; when path is exhausted returns the delimiter's line |
| `seekInObject` | Scans key-value pairs by name; records `keyStart` after each key token |
| `seekInArray` | Counts elements to reach the target index, then recurses |
| `skipValue` | Consumes a complete JSON value using depth tracking |
| `lineAt` | `bytes.Count(raw[:offset], "\n") + 1` converts offset → line number |

### Code organisation note

The helper functions (`walkToSegments`, `seekInObject`, etc.) would ideally live in a
separate `functions.go` file for cleaner separation of concerns. However, the assignment
explicitly states: *"Make the change in the main.go file, using the Go programming
language."* All code therefore remains in `main.go` as required.

---

## Tests

All tests live in **new, separate files** added alongside the existing code.

Two new files were created for testing:

- **`policies/toy_resource/test_cases.json`** — a dedicated ARM template with 6 VM
  resources, one per edge case. It does not replace or modify the provided example files.
- **`cmd/main_test.go`** — placed in `package main` so it can call all helper functions
  from `main.go` directly, without requiring any changes to `main.go`.

### TestFindLineForPath — unit test

Tests the Go line-detection logic in isolation using small, hand-crafted JSON strings.
Every case maps to a real scenario produced by the policy:

| Case | Maps to |
|------|---------|
| Key and value on the same line | Normal `vmSize` or `securityType` lookup |
| **Key and value on different lines** | The edge case that ruled out gjson — returns key's line |
| Nested object path | `properties.hardwareProfile.vmSize` navigation |
| **Array index in path** | `resources.0.properties...` — used by every risk path |
| Path ends at object key | Case C (`resources.N.properties`), Case B (`resources.N.properties.securityProfile`) |
| Path ends at array element | Case D (`resources.N`) |

### TestAnalyzePolicy — integration test

Loads the real `policy.rego`, runs it against `test_cases.json`, and asserts that both
the risk paths and their line numbers are exactly correct. This single test validates
all three tasks end-to-end and also serves as the Rego policy test.

The 7 resources in `test_cases.json` cover:

| Resource | Tests |
|----------|-------|
| 0 — correct vmSize + TrustedLaunch | No risks are reported (negative case) |
| 1 — bad vmSize, no securityProfile | Task 1 risk + Task 2 Case C |
| 2 — bad vmSize, empty securityProfile | Task 1 risk + Task 2 Case B |
| 3 — good vmSize, wrong securityType | Task 2 Case A |
| 4 — bad vmSize, correct securityType | Task 1 risk only |
| 5 — good vmSize, wrong-casing securityType | Task 2 Case A (proves case-sensitivity) |
| 6 — no properties field at all | Task 2 Case D — path points to `resources.6` |

### How to run

```bash
# Run all tests
go test ./cmd/ -v

# Run a specific test
go test ./cmd/ -v -run TestFindLineForPath
go test ./cmd/ -v -run TestAnalyzePolicy
```
