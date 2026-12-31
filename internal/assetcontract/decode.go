package assetcontract

import (
	"bytes"
	"encoding/json"
	"io"
	"time"
	"unicode"
	"unicode/utf8"
)

type Read struct {
	State  string
	Assets []Asset
}

// ConsumeSnapshot returns optional ordinary context, never an executable target
// or a reason to contact another source. Only current or partial carries assets.
func ConsumeSnapshot(now time.Time, grant Grant, data []byte) Read {
	if !validGrant(grant, now) {
		return Read{State: "denied"}
	}
	if len(data) == 0 {
		return Read{State: "unavailable"}
	}
	if len(data) > MaxPayloadBytes || !utf8.Valid(data) || !uniqueJSON(data) {
		return Read{State: "invalid"}
	}
	var s Snapshot
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil || !wireFieldsPresent(fields) || json.Unmarshal(data, &s) != nil {
		return Read{State: "invalid"}
	}
	if s.Scope != grant.Scope || s.Reader != grant.Reader {
		return Read{State: "denied"}
	}
	if s.Major != Major {
		return Read{State: "incompatible"}
	}
	if s.Minor < 0 || !validSnapshot(s, grant, now) {
		return Read{State: "invalid"}
	}
	if !s.ExpiresAt.After(now) {
		return Read{State: "stale"}
	}
	state := "current"
	if s.Coverage == "partial" {
		state = "partial"
	}
	return Read{State: state, Assets: s.Assets}
}

func wireFieldsPresent(root map[string]json.RawMessage) bool {
	if !hasWireFields(root, "major", "minor", "scope", "reader", "observed_at", "expires_at", "coverage", "assets") {
		return false
	}
	var scope, reader map[string]json.RawMessage
	if json.Unmarshal(root["scope"], &scope) != nil || !hasWireFields(scope, "tenant", "space", "environment", "partition") ||
		json.Unmarshal(root["reader"], &reader) != nil || !hasWireFields(reader, "service_id", "grant_revision") {
		return false
	}
	var assets []map[string]json.RawMessage
	if json.Unmarshal(root["assets"], &assets) != nil || len(assets) > MaxAssets {
		return false
	}
	for _, asset := range assets {
		if !hasWireFields(asset, "key", "kind") {
			return false
		}
	}
	return true
}

func hasWireFields(fields map[string]json.RawMessage, required ...string) bool {
	for _, key := range required {
		value, ok := fields[key]
		if !ok || bytes.Equal(value, []byte("null")) {
			return false
		}
	}
	return true
}

// Reject case-equivalent duplicate keys as well: encoding/json otherwise
// accepts aliases for struct tags, enabling a second value to shadow the first.
func uniqueJSON(data []byte) bool {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if !uniqueJSONValue(d, 0) {
		return false
	}
	_, err := d.Token()
	return err == io.EOF
}

func foldWireKey(name string) string {
	out := make([]rune, 0, len(name))
	for _, r := range name {
		for {
			next := unicode.SimpleFold(r)
			if next <= r {
				r = next
				break
			}
			r = next
		}
		out = append(out, r)
	}
	return string(out)
}

func uniqueJSONValue(d *json.Decoder, depth int) bool {
	if depth > 16 {
		return false
	}
	token, err := d.Token()
	if err != nil {
		return false
	}
	switch token {
	case json.Delim('{'):
		seen := make(map[string]bool)
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return false
			}
			name, ok := key.(string)
			if !ok {
				return false
			}
			name = foldWireKey(name)
			if seen[name] || !uniqueJSONValue(d, depth+1) {
				return false
			}
			seen[name] = true
		}
		end, err := d.Token()
		return err == nil && end == json.Delim('}')
	case json.Delim('['):
		for d.More() {
			if !uniqueJSONValue(d, depth+1) {
				return false
			}
		}
		end, err := d.Token()
		return err == nil && end == json.Delim(']')
	default:
		return true
	}
}
