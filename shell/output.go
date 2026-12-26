// Copyright (c) 2024 aszeszo
// SPDX-License-Identifier: MPL-2.0

package shell

import (
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"
)

// parseOutput accepts a final JSON object, optionally preceded by log lines.
// Limit candidate starts so malformed output cannot trigger unbounded rescanning.
func parseOutput(stdout string) (map[string]string, map[string]string, error) {
	out, private := map[string]string{}, map[string]string{}
	s := strings.TrimSpace(stdout)
	if s == "" {
		return out, private, nil
	}
	if !utf8.ValidString(s) {
		return nil, nil, fmt.Errorf("script output is not valid UTF-8")
	}
	var raw map[string]any
	end := len(s)
	for attempts := 0; attempts < 64 && end > 0; {
		start := strings.LastIndexByte(s[:end], '\n') + 1
		if strings.HasPrefix(strings.TrimSpace(s[start:end]), "{") {
			attempts++
			candidate := s[start:]
			if json.Valid([]byte(candidate)) {
				dec := json.NewDecoder(strings.NewReader(candidate))
				dec.UseNumber()
				if dec.Decode(&raw) == nil {
					break
				}
			}
		}
		end = start - 1
	}
	if raw == nil {
		return nil, nil, fmt.Errorf("expected a final JSON object on stdout")
	}
	for k, v := range raw {
		if k == "_sensitive" {
			m, ok := v.(map[string]any)
			if !ok || len(m) == 0 && len(raw) == 1 {
				return nil, nil, fmt.Errorf("_sensitive must be an object with output values")
			}
			for key, val := range m {
				private[key] = toString(val)
			}
			continue
		}
		out[k] = toString(v)
	}
	return out, private, nil
}

func toString(v any) string {
	switch value := v.(type) {
	case string:
		return value
	case nil:
		return ""
	default:
		b, _ := json.Marshal(v)
		return string(b)
	}
}
