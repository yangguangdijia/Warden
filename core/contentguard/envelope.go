// Package contentguard projects synthetic, untrusted data into a bounded offline review view.
// It has no invocation, model, storage, or authorization-grant capability.
package contentguard

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

type SourceKind string

const (
	Knowledge  SourceKind = "knowledge_summary"
	ToolOutput SourceKind = "tool_observation_summary"
	InputClass            = "synthetic_review_summary"
)

type Purpose string

const (
	EvidenceReview Purpose = "evidence_review"
	ContextReview  Purpose = "context_review"
)

const maxSummaryBytes = 1024
const maxLifetime = 24 * time.Hour

var errInvalid = errors.New("invalid synthetic content envelope")

// Source contains only local opaque aliases, not paths, URLs, commands, or credentials.
type Source struct {
	Kind    SourceKind `json:"kind"`
	Alias   string     `json:"alias"`
	Item    string     `json:"item"`
	Version string     `json:"version"`
}

type Scope struct {
	Tenant string `json:"tenant"`
	ID     string `json:"id"`
}

// Input is supplied by an approved local synthetic producer. The class is
// trusted producer metadata, not a safety verdict on arbitrary real text.
type Input struct {
	Class      string
	Source     Source
	Scope      Scope
	Purpose    Purpose
	ObservedAt time.Time
	ExpiresAt  time.Time
	Summary    string
}

// Ref binds the exact input to its provenance, use and validity. It is for
// the trusted local authority and must not be mistaken for a permission token.
type Ref struct {
	Source   Source
	Scope    Scope
	Purpose  Purpose
	Revision string
}

// Envelope has a private payload so ordinary JSON serialization and zero-value
// construction cannot release or fabricate a reviewed projection.
type Envelope struct {
	ref        Ref
	observedAt time.Time
	expiresAt  time.Time
	summary    string
}

func Seal(in Input, now time.Time) (Envelope, error) {
	if in.Class != InputClass || !validSource(in.Source) || !validScope(in.Scope) || !validPurpose(in.Purpose) || !validSummary(in.Summary) || !validTimes(in.ObservedAt, in.ExpiresAt, now) {
		return Envelope{}, errInvalid
	}
	in.ObservedAt, in.ExpiresAt = in.ObservedAt.UTC(), in.ExpiresAt.UTC()
	in.Summary = strings.TrimSpace(in.Summary)
	data, err := json.Marshal([]any{"warden.synthetic-content/v1", in})
	if err != nil {
		return Envelope{}, errInvalid
	}
	h := sha256.Sum256(data)
	return Envelope{ref: Ref{Source: in.Source, Scope: in.Scope, Purpose: in.Purpose, Revision: hex.EncodeToString(h[:])}, observedAt: in.ObservedAt, expiresAt: in.ExpiresAt, summary: in.Summary}, nil
}

func (e Envelope) Reference() Ref { return e.ref }

func validSource(s Source) bool {
	return (s.Kind == Knowledge || s.Kind == ToolOutput) && opaque(s.Alias) && opaque(s.Item) && opaque(s.Version)
}
func validScope(s Scope) bool     { return opaque(s.Tenant) && opaque(s.ID) }
func validPurpose(p Purpose) bool { return p == EvidenceReview || p == ContextReview }
func validTimes(observed, expires, now time.Time) bool {
	return !observed.IsZero() && !now.IsZero() && !observed.After(now) && now.Before(expires) && expires.Sub(observed) <= maxLifetime
}

func opaque(s string) bool {
	if len(s) == 0 || len(s) > 80 {
		return false
	}
	for i, c := range []byte(s) {
		alpha := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if !alpha && (i == 0 || (c != '_' && c != '-' && c != '.')) {
			return false
		}
	}
	return true
}

func validSummary(s string) bool {
	if len(s) == 0 || len(s) > maxSummaryBytes || !utf8.ValidString(s) || strings.TrimSpace(s) == "" {
		return false
	}
	for _, r := range s {
		if unicode.Is(unicode.Cf, r) || unicode.IsControl(r) {
			return false
		}
	}
	return true
}
