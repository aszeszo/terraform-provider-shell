// Copyright (c) 2024 aszeszo
// SPDX-License-Identifier: MPL-2.0

package shell

import "testing"

func TestValidateFileMode(t *testing.T) {
	valid := []string{"0644", "0755", "755", "0600", "0700", "777", "0777", "0000"}
	for _, v := range valid {
		if err := ValidateFileMode(v); err != nil {
			t.Errorf("ValidateFileMode(%q) should be valid, got: %v", v, err)
		}
	}

	invalid := []string{"9999", "abc", "", "0888", "12345", "08", "0"}
	for _, v := range invalid {
		if err := ValidateFileMode(v); err == nil {
			t.Errorf("ValidateFileMode(%q) should be invalid", v)
		}
	}
}
