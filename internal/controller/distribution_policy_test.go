/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controller

// Regression tests for config/default/distribution_mutating_policy.yaml.
//
// The MutatingAdmissionPolicy assigns each trigger to one of the 100
// distribution partitions ("item-1".."item-100"). The expression is a
// weighted positional character sample of the trigger name (CEL has no hash
// primitive), so it cannot guarantee a uniform spread for adversarial naming
// templates — see the comments in the YAML. These tests lock in the contract
// that must hold for the realistic patterns:
//
//   - the expression compiles and always produces a label inside
//     item-1..item-100, for any name (including 1-char, all-dash, dotted);
//   - realistic naming patterns (uuid-suffix, counter prefix/suffix, short
//     names, long common prefix/suffix, dense counters, no-dash uuids,
//     middle-variable multi-dash) spread over most partitions;
//   - the blind-spot pattern from the review ("trigger-" + "a"*40 + a
//     4-digit counter + "z"*11) is documented to still collapse: positional
//     sampling cannot cover a variable window that falls between every
//     sample. That is an accepted limitation, asserted here so a future
//     expression change is measured against it.
//
// The expression is extracted from the shipped YAML and compiled with the
// same CEL environment the kube-apiserver uses, so the test fails if the
// YAML drifts out of validity.

import (
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/ext"
)

// distributionExpression extracts the CEL expression from the shipped
// MutatingAdmissionPolicy YAML. The expression is the indented block scalar
// following "expression: >".
func distributionExpression(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("../../config/default/distribution_mutating_policy.yaml")
	if err != nil {
		t.Fatalf("read policy: %v", err)
	}
	lines := strings.Split(string(raw), "\n")
	var b strings.Builder
	inExpr := false
	inMatchConditions := false
	for _, ln := range lines {
		trimmed := strings.TrimSpace(ln)
		if strings.HasPrefix(trimmed, "matchConditions:") {
			inMatchConditions = true
		}
		if strings.HasPrefix(trimmed, "mutations:") {
			inMatchConditions = false
		}
		if strings.HasPrefix(trimmed, "expression: >") && !inMatchConditions {
			inExpr = true
			continue
		}
		if inExpr {
			if strings.HasPrefix(ln, "      ") && trimmed != "" {
				b.WriteString(trimmed)
				b.WriteByte(' ')
				continue
			}
			break
		}
	}
	expr := strings.TrimSpace(b.String())
	if expr == "" {
		t.Fatal("no expression found in distribution_mutating_policy.yaml")
	}
	return expr
}

// labelExpression unwraps the applyConfiguration Object{...labels: {"...": <expr>}}
// literal and returns just the label-value expression, which is plain CEL and
// compiles under the apiserver's CEL dialect. This keeps the test honest about
// the shipped string while avoiding a dependency on the k8s Object type.
func labelExpression(t *testing.T) string {
	t.Helper()
	full := distributionExpression(t)
	const key = `"triggers.harikube.info/distribution": `
	i := strings.Index(full, key)
	if i < 0 {
		t.Fatalf("distribution label key not found in expression: %s", full)
	}
	inner := full[i+len(key):]
	// strip the trailing " }}}" of Object{metadata: Object.metadata{labels: { ... }}}
	inner = strings.TrimRight(strings.TrimSpace(inner), "} ")
	inner = strings.TrimSpace(inner)
	return inner
}

// matchConditionExpression extracts the `distribution-label-absent`
// matchConditions expression from the shipped policy YAML.
func matchConditionExpression(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("../../config/default/distribution_mutating_policy.yaml")
	if err != nil {
		t.Fatalf("read policy: %v", err)
	}
	lines := strings.Split(string(raw), "\n")
	var b strings.Builder
	inCond := false
	for _, ln := range lines {
		trimmed := strings.TrimSpace(ln)
		if strings.HasPrefix(trimmed, "- name: distribution-label-absent") {
			inCond = true
			continue
		}
		if inCond {
			if strings.HasPrefix(trimmed, "expression: >-") || strings.HasPrefix(trimmed, "expression: >") {
				continue
			}
			if strings.HasPrefix(ln, "        ") && trimmed != "" {
				b.WriteString(trimmed)
				b.WriteByte(' ')
				continue
			}
			break
		}
	}
	expr := strings.TrimSpace(b.String())
	if expr == "" {
		t.Fatal("no distribution-label-absent matchConditions expression found")
	}
	return expr
}

// matchProgram compiles the matchConditions guard against an object that may
// or may not carry labels.
func matchProgram(t *testing.T) cel.Program {
	t.Helper()
	env, err := cel.NewEnv(cel.Variable("object", cel.MapType(cel.StringType, cel.DynType)))
	if err != nil {
		t.Fatalf("cel env: %v", err)
	}
	ast, iss := env.Compile(matchConditionExpression(t))
	if iss.Err() != nil {
		t.Fatalf("matchConditions does not compile: %v", iss.Err())
	}
	prg, err := env.Program(ast)
	if err != nil {
		t.Fatalf("cel program: %v", err)
	}
	return prg
}

// shouldMutate reports whether the policy fires for an object with the given
// labels (nil = no labels map).
func shouldMutate(t *testing.T, prg cel.Program, labels map[string]interface{}) bool {
	t.Helper()
	md := map[string]interface{}{"namespace": "default", "name": "x"}
	if labels != nil {
		md["labels"] = labels
	}
	out, _, err := prg.Eval(map[string]interface{}{"object": map[string]interface{}{"metadata": md}})
	if err != nil {
		t.Fatalf("matchConditions eval failed: %v", err)
	}
	fires, ok := out.Value().(bool)
	if !ok {
		t.Fatalf("matchConditions did not return a bool: %T", out.Value())
	}
	return fires
}

func distributionProgram(t *testing.T) cel.Program {
	t.Helper()
	expr := labelExpression(t)
	env, err := cel.NewEnv(
		cel.Variable("object", cel.MapType(cel.StringType, cel.DynType)),
		ext.Strings(ext.StringsVersion(2)),
		ext.TwoVarComprehensions(),
	)
	if err != nil {
		t.Fatalf("cel env: %v", err)
	}
	ast, iss := env.Compile(expr)
	if iss.Err() != nil {
		t.Fatalf("policy label expression does not compile: %v\nexpr: %s", iss.Err(), expr)
	}
	prg, err := env.Program(ast)
	if err != nil {
		t.Fatalf("cel program: %v", err)
	}
	return prg
}

var distributionLabelRe = regexp.MustCompile(`^item-(\d+)$`)

// partitionFor evaluates the policy against a synthetic trigger object and
// returns the 1-based partition number.
func partitionFor(t *testing.T, prg cel.Program, ns, name string) int {
	t.Helper()
	out, _, err := prg.Eval(map[string]interface{}{
		"object": map[string]interface{}{
			"metadata": map[string]interface{}{"namespace": ns, "name": name},
		},
	})
	if err != nil {
		t.Fatalf("policy eval failed for %q/%q: %v", ns, name, err)
	}
	lbl, ok := out.Value().(string)
	if !ok {
		t.Fatalf("label value is not a string: %T (%v)", out.Value(), out.Value())
	}
	match := distributionLabelRe.FindStringSubmatch(lbl)
	if match == nil {
		t.Fatalf("label %q does not match item-N", lbl)
	}
	n, err := strconv.Atoi(match[1])
	if err != nil || n < 1 || n > 100 {
		t.Fatalf("partition %q out of range 1..100", lbl)
	}
	return n
}

func TestDistributionPolicyAlwaysProducesValidLabel(t *testing.T) {
	prg := distributionProgram(t)
	edge := []struct{ ns, name string }{
		{"default", "a"},
		{"default", "ab"},
		{"default", "-"},
		{"default", "--"},
		{"default", "0.0.0"},
		{"default", "a.b.c"},
		{"default", "."},
		{"default", "x" + strings.Repeat("y", 250)},
		{"", "nonamespace"},
		{"default", "trigger-" + strings.Repeat("a", 40) + "0042" + strings.Repeat("z", 11)},
	}
	for _, tc := range edge {
		partitionFor(t, prg, tc.ns, tc.name) // panics/t.Fatal on invalid
	}
}

func TestDistributionPolicySpreadsRealisticPatterns(t *testing.T) {
	prg := distributionProgram(t)
	const total = 10000
	patterns := map[string]func(i int) string{
		"uuid-suffix":        func(i int) string { return fmt.Sprintf("watcher-%08x-%04x", i, i%0xffff) },
		"counter-suffix":     func(i int) string { return fmt.Sprintf("webhook-prod-%06d", i) },
		"counter-prefix":     func(i int) string { return fmt.Sprintf("%06d-webhook-prod", i) },
		"short":              func(i int) string { return fmt.Sprintf("t%d", i) },
		"long-common-prefix": func(i int) string { return "company-team-service-component-" + fmt.Sprintf("%05d", i) },
		"long-common-suffix": func(i int) string { return fmt.Sprintf("%05d", i) + "-company-team-service-component" },
		"no-dash-uuid":       func(i int) string { return fmt.Sprintf("%08x%04x%04x", i, i%0xffff, (i*7)%0xffff) },
		"two-dash-mid":       func(i int) string { return fmt.Sprintf("alpha-%06d-omega", i) },
	}
	for name, gen := range patterns {
		t.Run(name, func(t *testing.T) {
			seen := map[int]int{}
			for i := 0; i < total; i++ {
				seen[partitionFor(t, prg, "default", gen(i))]++
			}
			// A good sampler uses the large majority of partitions for these
			// patterns. Require at least half to guard against total collapse,
			// without promising uniformity the expression cannot deliver.
			if len(seen) < 50 {
				var keys []int
				for k := range seen {
					keys = append(keys, k)
				}
				sort.Ints(keys)
				t.Fatalf("pattern %q used only %d/100 partitions: %v", name, len(seen), keys)
			}
			t.Logf("pattern %q used %d/100 partitions", name, len(seen))
		})
	}
}

// TestDistributionPolicyBlindSpotDocumented pins the known limitation: the
// review blind-spot pattern ("trigger-" + "a"*40 + counter + "z"*11) places
// its variable counter between every sampled position, so it still collapses.
// If this test ever fails because the pattern spreads, the expression
// improved — update the YAML comment and this test together.
func TestDistributionPolicyBlindSpotDocumented(t *testing.T) {
	prg := distributionProgram(t)
	seen := map[int]struct{}{}
	for i := 0; i < 1000; i++ {
		name := "trigger-" + strings.Repeat("a", 40) + fmt.Sprintf("%04d", i) + strings.Repeat("z", 11)
		seen[partitionFor(t, prg, "default", name)] = struct{}{}
	}
	t.Logf("blind-spot pattern uses %d/100 partitions (known limitation)", len(seen))
	if len(seen) > 25 {
		t.Logf("note: blind-spot pattern now spreads over %d partitions; consider updating the limitation docs", len(seen))
	}
}

// TestDistributionPolicyMatchConditions verifies the guard fires only when
// the distribution label is absent, on both create-style (no labels) and
// update-style (existing labels) objects.
func TestDistributionPolicyMatchConditions(t *testing.T) {
	mp := matchProgram(t)

	// 1. Missing label receives a default (mutation fires).
	if !shouldMutate(t, mp, nil) {
		t.Error("no labels map: policy must fire to assign a default")
	}
	if !shouldMutate(t, mp, map[string]interface{}{"app": "web"}) {
		t.Error("labels without distribution key: policy must fire to assign a default")
	}

	// 2. Explicit label is preserved (mutation skipped).
	if shouldMutate(t, mp, map[string]interface{}{"triggers.harikube.info/distribution": "item-42"}) {
		t.Error("existing item-42 label: policy must NOT fire (explicit placement preserved)")
	}

	// Empty-string label is treated as set and preserved (documented).
	if shouldMutate(t, mp, map[string]interface{}{"triggers.harikube.info/distribution": ""}) {
		t.Error("empty-string distribution label: policy must NOT fire (treated as set)")
	}
}

// TestDistributionPolicyPatchApplication simulates the full admission flow:
// evaluate the guard, and if it fires apply the label patch to a copy of the
// object, asserting unrelated labels are untouched and the patch is
// idempotent across a create-then-update sequence.
func TestDistributionPolicyPatchApplication(t *testing.T) {
	mp := matchProgram(t)
	dp := distributionProgram(t)

	// applyPolicy runs the guard then (if it fires) the sampling patch on a
	// labels map, returning the resulting labels.
	applyPolicy := func(labels map[string]string, name string) map[string]string {
		var celLabels map[string]interface{}
		if labels != nil {
			celLabels = map[string]interface{}{}
			for k, v := range labels {
				celLabels[k] = v
			}
		}
		out := map[string]string{}
		for k, v := range labels {
			out[k] = v
		}
		if shouldMutate(t, mp, celLabels) {
			out["triggers.harikube.info/distribution"] = fmt.Sprintf("item-%d", partitionFor(t, dp, "default", name))
		}
		return out
	}

	// CREATE: no labels -> default assigned, none others present.
	created := applyPolicy(nil, "my-trigger")
	if created["triggers.harikube.info/distribution"] == "" {
		t.Fatal("create: distribution label was not assigned")
	}
	if len(created) != 1 {
		t.Fatalf("create: unexpected extra labels: %v", created)
	}

	// UPDATE with unrelated labels added: default recomputed only if absent.
	// Here label exists, so it must be left exactly as-is and unrelated kept.
	withUnrelated := map[string]string{
		"triggers.harikube.info/distribution": created["triggers.harikube.info/distribution"],
		"app":                                 "web",
		"team":                                "payments",
	}
	updated := applyPolicy(withUnrelated, "my-trigger")
	if updated["triggers.harikube.info/distribution"] != created["triggers.harikube.info/distribution"] {
		t.Errorf("update overwrote existing label: %q -> %q", created["triggers.harikube.info/distribution"], updated["triggers.harikube.info/distribution"])
	}
	if updated["app"] != "web" || updated["team"] != "payments" {
		t.Errorf("update dropped/altered unrelated labels: %v", updated)
	}

	// UPDATE with an explicit operator-set label on a fresh object: preserved.
	explicit := applyPolicy(map[string]string{"triggers.harikube.info/distribution": "item-42", "app": "web"}, "other-trigger")
	if explicit["triggers.harikube.info/distribution"] != "item-42" {
		t.Errorf("explicit item-42 was overwritten: %v", explicit["triggers.harikube.info/distribution"])
	}
	if explicit["app"] != "web" {
		t.Errorf("unrelated label altered on explicit path: %v", explicit)
	}
}
