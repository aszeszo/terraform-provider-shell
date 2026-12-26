// Copyright (c) 2024 aszeszo
// SPDX-License-Identifier: MPL-2.0

package shell

import (
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/types"
)

func TestReconcileOwnership(t *testing.T) {
	output := map[string]string{
		"owner":    "alice",
		"group":    "staff",
		"owner_id": "1000",
		"group_id": "20",
	}

	cases := []struct {
		name       string
		configured string
		nameKey    string
		idKey      string
		output     map[string]string
		want       string
	}{
		{"named owner refreshes from name", "alice", "owner", "owner_id", output, "alice"},
		{"named owner picks up drifted name", "bob", "owner", "owner_id", output, "alice"},
		{"numeric owner refreshes from id", "1000", "owner", "owner_id", output, "1000"},
		{"numeric owner picks up drifted id", "1001", "owner", "owner_id", output, "1000"},
		{"named group refreshes from name", "staff", "group", "group_id", output, "staff"},
		{"numeric group refreshes from id", "20", "group", "group_id", output, "20"},
		{"missing id key keeps configured", "1000", "owner", "owner_id", map[string]string{"owner": "alice"}, "1000"},
		{"missing name key keeps configured", "alice", "owner", "owner_id", map[string]string{"owner_id": "1000"}, "alice"},
		{"empty output value keeps configured", "alice", "owner", "owner_id", map[string]string{"owner": ""}, "alice"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := reconcileOwnership(types.StringValue(tc.configured), tc.output, tc.nameKey, tc.idKey)
			if got.ValueString() != tc.want {
				t.Errorf("reconcileOwnership(%q) = %q, want %q", tc.configured, got.ValueString(), tc.want)
			}
		})
	}
}
