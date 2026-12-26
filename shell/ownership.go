// Copyright (c) 2024 aszeszo
// SPDX-License-Identifier: MPL-2.0

package shell

import (
	"regexp"

	"github.com/hashicorp/terraform-plugin-framework/types"
)

var numericIDRegexp = regexp.MustCompile(`^[0-9]+$`)

// reconcileOwnership returns the remote owner/group value from a read result
// in the same representation the practitioner configured, so numeric IDs and
// names can be used interchangeably. A numeric configured value (e.g. "1000")
// is refreshed from idKey ("owner_id"/"group_id"), a named value from nameKey
// ("owner"/"group"). If the matching key is absent from the output (e.g. a
// custom read script that predates the id keys), the configured value is kept.
func reconcileOwnership(configured types.String, output map[string]string, nameKey, idKey string) types.String {
	key := nameKey
	if numericIDRegexp.MatchString(configured.ValueString()) {
		key = idKey
	}
	if val, ok := output[key]; ok && val != "" {
		return types.StringValue(val)
	}
	return configured
}
