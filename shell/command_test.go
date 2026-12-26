// Copyright (c) 2024 aszeszo
// SPDX-License-Identifier: MPL-2.0

package shell

import "testing"

func TestShellQuote(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"hello", "'hello'"},
		{"", "''"},
		{"it's", "'it'\\''s'"},
		{"a'b'c", "'a'\\''b'\\''c'"},
		{"hello world", "'hello world'"},
		{"$PATH", "'$PATH'"},
		{"`whoami`", "'`whoami`'"},
		{"line1\nline2", "'line1\nline2'"},
	}

	for _, tt := range tests {
		got := shellQuote(tt.input)
		if got != tt.expected {
			t.Errorf("shellQuote(%q) = %q, want %q", tt.input, got, tt.expected)
		}
	}
}

func TestBuildPreamble_Basic(t *testing.T) {
	preamble := buildPreamble("create", map[string]string{"path": "/tmp/x"}, nil, nil, nil, "")
	if len(preamble) == 0 {
		t.Error("preamble should not be empty")
	}
	// Check for key elements
	if !contains(preamble, "SHELL_ACTION='create'") {
		t.Error("preamble should contain SHELL_ACTION=create")
	}
	if !contains(preamble, "SHELL_VAR_path='/tmp/x'") {
		t.Error("preamble should contain SHELL_VAR_path")
	}
	if !contains(preamble, "set -- \"$SHELL_ACTION\"") {
		t.Error("preamble should contain set --")
	}
}

func TestBuildPreamble_PreviousOutput(t *testing.T) {
	preamble := buildPreamble("read", nil, nil, nil, nil, `{"id":"abc"}`)
	if !contains(preamble, "__TFSHELL_EOF__") {
		t.Error("preamble should use heredoc for PREVIOUS_OUTPUT_JSON")
	}
	if !contains(preamble, `{"id":"abc"}`) {
		t.Error("preamble should contain the JSON")
	}
}

func TestBuildPreamble_EmptyPreviousOutput(t *testing.T) {
	preamble := buildPreamble("create", nil, nil, nil, nil, "")
	if !contains(preamble, "PREVIOUS_OUTPUT_JSON=''") {
		t.Error("preamble should have empty PREVIOUS_OUTPUT_JSON")
	}
}

func TestBuildPreamble_EnvVars(t *testing.T) {
	preamble := buildPreamble("create", nil, nil,
		map[string]string{"MY_VAR": "value"}, nil, "")
	if !contains(preamble, "export MY_VAR='value'") {
		t.Error("preamble should contain MY_VAR export")
	}
}

func TestComputeCommandsChecksum(t *testing.T) {
	cs1 := ComputeCommandsChecksum("echo create", "echo read", "echo update", "echo delete")
	cs2 := ComputeCommandsChecksum("echo create", "echo read", "echo update", "echo delete")
	cs3 := ComputeCommandsChecksum("echo create2", "echo read", "echo update", "echo delete")

	if cs1 != cs2 {
		t.Error("identical commands should produce same checksum")
	}
	if cs1 == cs3 {
		t.Error("different commands should produce different checksum")
	}
}

func TestSortedKeys(t *testing.T) {
	m := map[string]string{"c": "3", "a": "1", "b": "2"}
	keys := sortedKeys(m)
	if keys[0] != "a" || keys[1] != "b" || keys[2] != "c" {
		t.Errorf("expected [a b c], got %v", keys)
	}
}

func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(s) > 0 && containsSubstr(s, substr))
}

func containsSubstr(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}
