// Package externaltools evaluates injected synthetic MCP tool metadata offline.
// It provides no transport, tool invocation, registration, or execution authority.
package externaltools

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/yangguangdijia/warden/core/policy"
)

const maxTools = 256
const maxSchemaBytes = 8192

var sourceID = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
var toolID = regexp.MustCompile(`^[a-z][a-z0-9_.]{0,63}$`)
var argID = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]{0,31}$`)
var versionID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)

// Fixture is a complete synthetic listing for one source. Versions are mandatory
// because a provider may change semantics without changing its input schema.
type Fixture struct {
	Source string
	Tools  []FixtureTool
}

type FixtureTool struct {
	Tool    *mcp.Tool
	Version string
}

type Entry struct {
	Name               string `json:"name"`
	Source             string `json:"source"`
	Version            string `json:"version"`
	MetadataDigest     string `json:"metadataDigest"`
	Revision           uint64 `json:"revision"`
	ApprovedForPreview bool   `json:"approvedForPreview"`
	Restricted         bool   `json:"restricted"`
}

type schema struct {
	Type                 string              `json:"type"`
	Properties           map[string]property `json:"properties"`
	Required             []string            `json:"required"`
	AdditionalProperties *bool               `json:"additionalProperties"`
}

type property struct {
	Type string `json:"type"`
}

type record struct {
	entry    Entry
	shape    schema
	approval *previewApproval
}

// Catalog is a local snapshot, not a source registration or persistent approval store.
// Supply a fresh trusted epoch after process restart. Bindings never carry over to it.
type Catalog struct {
	mu      sync.RWMutex
	epoch   string
	entries map[string]record
	next    uint64
}

func NewCatalog(epoch string) (*Catalog, error) {
	if !versionID.MatchString(epoch) {
		return nil, errors.New("invalid catalog epoch")
	}
	return &Catalog{epoch: epoch, entries: map[string]record{}}, nil
}

// Replace swaps a whole injected listing after validating every row. A changed,
// removed, or reintroduced tool gets a fresh revision and no approval.
func (c *Catalog) Replace(f Fixture) error {
	if !sourceID.MatchString(f.Source) {
		return errors.New("invalid synthetic tool source")
	}
	if len(f.Tools) > maxTools || f.Tools == nil {
		return c.rejectSource(f.Source, errors.New("invalid synthetic tool listing"))
	}
	next := make(map[string]record, len(f.Tools))
	for _, tool := range f.Tools {
		r, err := normalize(f.Source, tool)
		if err != nil {
			return c.rejectSource(f.Source, err)
		}
		if _, duplicate := next[r.entry.Name]; duplicate {
			return c.rejectSource(f.Source, errors.New("duplicate synthetic tool name"))
		}
		next[r.entry.Name] = r
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		return errors.New("uninitialized tool catalog")
	}
	retained := 0
	for _, old := range c.entries {
		if old.entry.Source != f.Source {
			retained++
		}
	}
	if retained+len(next) > maxTools {
		c.removeSourceLocked(f.Source)
		return errors.New("synthetic tool catalog capacity exceeded")
	}
	for name, old := range c.entries {
		if old.entry.Source != f.Source {
			continue
		}
		candidate, exists := next[name]
		switch {
		case !exists:
			delete(c.entries, name)
		case old.entry.MetadataDigest == candidate.entry.MetadataDigest:
			delete(next, name)
		}
	}
	order := make([]string, 0, len(next))
	for name := range next {
		order = append(order, name)
	}
	slices.Sort(order)
	for _, name := range order {
		r := next[name]
		c.next++
		r.entry.Revision = c.next
		c.entries[name] = r
	}
	return nil
}

func (c *Catalog) rejectSource(source string, err error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.removeSourceLocked(source)
	return err
}

func (c *Catalog) removeSourceLocked(source string) {
	for name, r := range c.entries {
		if r.entry.Source == source {
			delete(c.entries, name)
		}
	}
}

func (c *Catalog) Entries() []Entry {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]Entry, 0, len(c.entries))
	for _, r := range c.entries {
		out = append(out, r.entry)
	}
	slices.SortFunc(out, func(a, b Entry) int { return strings.Compare(a.Name, b.Name) })
	return out
}

func normalize(source string, t FixtureTool) (record, error) {
	var r record
	if t.Tool == nil || !toolID.MatchString(t.Tool.Name) || strings.Contains(t.Tool.Name, "..") || strings.HasSuffix(t.Tool.Name, ".") || !versionID.MatchString(t.Version) {
		return r, errors.New("invalid synthetic tool identity")
	}
	if len(t.Tool.Description) > 2048 {
		return r, errors.New("synthetic description exceeds limit")
	}
	name := "ext." + source + "." + t.Tool.Name
	if t.Tool.OutputSchema != nil {
		return r, errors.New("offline catalog does not support output schemas")
	}
	encoded, err := json.Marshal(t.Tool.InputSchema)
	if err != nil || len(encoded) > maxSchemaBytes || parseShape(encoded, &r.shape) != nil {
		return r, errors.New("unsupported synthetic input schema")
	}
	// Keyword matches only restrict; their absence is not a read-only classification.
	restricted := false
	for _, alias := range []string{name, t.Tool.Name} {
		if _, hit := policy.RedLine(policy.Tool{Name: alias, Risk: policy.RiskChange}); hit {
			restricted = true
		}
	}
	description := strings.ToLower(t.Tool.Description)
	for _, word := range []string{"secret", "credential", "private key", "rbac", "audit", "privilege", "密钥", "凭据", "私钥", "审计", "越权"} {
		if strings.Contains(description, word) {
			restricted = true
		}
	}
	// Description is never made available as planner text. A changed description
	// still invalidates approval; SDK annotation hints are not trusted as authority.
	payload, err := json.Marshal([]any{source, t.Tool.Name, t.Version, r.shape, t.Tool.Description, t.Tool.Annotations})
	if err != nil {
		return r, errors.New("invalid synthetic metadata")
	}
	r.entry = Entry{Name: name, Source: source, Version: t.Version, MetadataDigest: fmt.Sprintf("%x", sha256.Sum256(payload)), Restricted: restricted}
	return r, nil
}

// Accept only closed, flat schemas. There is no generic schema resolver, so no
// external references, remote loading, nested inputs, or ambiguous path matching.
func parseShape(data []byte, s *schema) error {
	if err := uniqueJSON(data); err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(s); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF || s.Type != "object" || s.AdditionalProperties == nil || *s.AdditionalProperties || s.Properties == nil || len(s.Properties) > 32 {
		return errors.New("expected a closed object schema")
	}
	var roundTrip map[string]any
	// Reject JSON null where the typed decoder would otherwise silently treat it as empty.
	if err := json.Unmarshal(data, &roundTrip); err != nil {
		return err
	}
	if v, ok := roundTrip["required"]; ok && v == nil {
		return errors.New("invalid required parameters")
	}
	seen := map[string]bool{}
	for _, k := range s.Required {
		if _, ok := s.Properties[k]; !ok || seen[k] {
			return errors.New("invalid required parameter")
		}
		seen[k] = true
	}
	slices.Sort(s.Required)
	if len(s.Required) == 0 {
		s.Required = nil
	}
	for k, p := range s.Properties {
		if !argID.MatchString(k) || p.Type != "string" {
			return errors.New("unsupported schema property")
		}
	}
	return nil
}

func uniqueJSON(data []byte) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var walk func(int) error
	walk = func(depth int) error {
		if depth > 8 {
			return errors.New("schema nesting exceeds limit")
		}
		t, err := d.Token()
		if err != nil {
			return err
		}
		switch t {
		case json.Delim('{'):
			seen := map[string]bool{}
			for d.More() {
				t, err := d.Token()
				if err != nil {
					return err
				}
				k, ok := t.(string)
				if !ok {
					return errors.New("invalid JSON key")
				}
				k = strings.ToLower(k)
				if seen[k] {
					return errors.New("duplicate JSON key")
				}
				seen[k] = true
				if err := walk(depth + 1); err != nil {
					return err
				}
			}
		case json.Delim('['):
			for d.More() {
				if err := walk(depth + 1); err != nil {
					return err
				}
			}
		default:
			return nil
		}
		_, err = d.Token()
		return err
	}
	if err := walk(0); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("unexpected trailing JSON")
	}
	return nil
}
