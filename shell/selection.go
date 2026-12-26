// SPDX-License-Identifier: MPL-2.0

package shell

import (
	"cmp"
	"fmt"
	"slices"
	"time"
)

var selectionModes = []string{"unique", "first", "last", "oldest", "newest"}

func validateSelection(mode string, named bool) error {
	if mode == "" {
		return nil
	}
	if named {
		return fmt.Errorf("selection only applies to filters. Omit it for an explicit name or ID")
	}
	if !slices.Contains(selectionModes, mode) {
		return fmt.Errorf("selection must be unique, first, last, oldest or newest")
	}
	return nil
}

type candidate struct {
	name    string
	id      string
	created time.Time
}

// Choose in a single pass. API result order can change between requests.
// Creation timestamps may have only second precision, especially in Docker.
func chooseTarget(matches []candidate, mode, kind string) (int, error) {
	if err := validateSelection(mode, false); err != nil {
		return 0, err
	}
	if len(matches) == 0 {
		return 0, fmt.Errorf("no running %s matched the selector", kind)
	}
	if len(matches) > 1 && (mode == "" || mode == "unique") {
		return 0, fmt.Errorf("selector matched multiple running %ss. Narrow the filter or set selection", kind)
	}
	best := 0
	for i, item := range matches {
		if item.id == "" || item.name == "" {
			return 0, fmt.Errorf("missing %s identity", kind)
		}
		prior := matches[best]
		order := cmp.Or(cmp.Compare(item.name, prior.name), cmp.Compare(item.id, prior.id))
		switch mode {
		case "last":
			order = -order
		case "oldest", "newest":
			if item.created.IsZero() {
				return 0, fmt.Errorf("missing %s creation time", kind)
			}
			age := item.created.Compare(prior.created)
			if mode == "newest" {
				age = -age
			}
			order = cmp.Or(age, order)
		}
		if order < 0 {
			best = i
		}
	}
	return best, nil
}
