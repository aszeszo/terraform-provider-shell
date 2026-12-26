// Copyright (c) 2024 aszeszo
// SPDX-License-Identifier: MPL-2.0

package shell

import (
	"fmt"
	"regexp"
	"strings"
)

var fileModeRegexp = regexp.MustCompile(`^[0-7]{3,4}$`)

// ValidateFileMode validates an octal file permission string.
func ValidateFileMode(val string) error {
	if !fileModeRegexp.MatchString(val) {
		return fmt.Errorf("invalid file permission %q: must be 3 or 4 octal digits (e.g. 0644, 755)", val)
	}
	return nil
}

// normalizeFileMode normalises a raw octal permission string from stat to the
// canonical 4-digit form used in Terraform state (e.g. "644" → "0644").
func normalizeFileMode(perm string) string {
	stripped := strings.TrimLeft(perm, "0")
	if stripped == "" {
		stripped = "0"
	}
	for len(stripped) < 4 {
		stripped = "0" + stripped
	}
	return stripped
}
