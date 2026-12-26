// Copyright (c) 2024 aszeszo
// SPDX-License-Identifier: MPL-2.0

package shell

import "testing"

func getOutputMap(stdout string) (map[string]string, map[string]string) {
	out, private, _ := parseOutput(stdout)
	return out, private
}

func TestGetOutputMap_ValidJSON(t *testing.T) {
	stdout := `some debug output
{"id":"abc123","path":"/etc/foo"}`

	output, sensitive := getOutputMap(stdout)
	if output["id"] != "abc123" {
		t.Errorf("expected id=abc123, got %s", output["id"])
	}
	if output["path"] != "/etc/foo" {
		t.Errorf("expected path=/etc/foo, got %s", output["path"])
	}
	if len(sensitive) != 0 {
		t.Errorf("expected empty sensitive, got %v", sensitive)
	}
}

func TestGetOutputMap_WithSensitive(t *testing.T) {
	stdout := `{"id":"abc","_sensitive":{"password":"secret123"}}`

	output, sensitive := getOutputMap(stdout)
	if output["id"] != "abc" {
		t.Errorf("expected id=abc, got %s", output["id"])
	}
	if _, ok := output["_sensitive"]; ok {
		t.Error("_sensitive should not appear in output")
	}
	if sensitive["password"] != "secret123" {
		t.Errorf("expected password=secret123, got %s", sensitive["password"])
	}
}

func TestGetOutputMap_MultipleJSON(t *testing.T) {
	stdout := `{"old":"value"}
some debug
{"final":"result"}`

	output, _ := getOutputMap(stdout)
	if output["final"] != "result" {
		t.Errorf("expected final=result, got %s", output["final"])
	}
	if _, ok := output["old"]; ok {
		t.Error("should use last JSON, not first")
	}
}

func TestGetOutputMap_NoJSON(t *testing.T) {
	stdout := "just plain text\nno json here"
	output, sensitive := getOutputMap(stdout)
	if len(output) != 0 {
		t.Errorf("expected empty output, got %v", output)
	}
	if len(sensitive) != 0 {
		t.Errorf("expected empty sensitive, got %v", sensitive)
	}
}

func TestGetOutputMap_EmptyStdout(t *testing.T) {
	output, sensitive := getOutputMap("")
	if len(output) != 0 {
		t.Errorf("expected empty output, got %v", output)
	}
	if len(sensitive) != 0 {
		t.Errorf("expected empty sensitive, got %v", sensitive)
	}
}

func TestGetOutputMap_BoolAndNumericValues(t *testing.T) {
	stdout := `{"enabled":true,"count":42,"rate":3.14}`
	output, _ := getOutputMap(stdout)
	if output["enabled"] != "true" {
		t.Errorf("expected enabled=true, got %s", output["enabled"])
	}
	if output["count"] != "42" {
		t.Errorf("expected count=42, got %s", output["count"])
	}
}

func TestGetOutputMap_NestedJSON(t *testing.T) {
	stdout := `{"id":"x","_sensitive":{"a":"1","b":"2"}}`
	output, sensitive := getOutputMap(stdout)
	if output["id"] != "x" {
		t.Errorf("expected id=x, got %s", output["id"])
	}
	if sensitive["a"] != "1" || sensitive["b"] != "2" {
		t.Errorf("expected a=1,b=2, got %v", sensitive)
	}
}
