// Package knowledge searches only manually approved synthetic summaries.
// It does not ingest source documents, contact services, or provide model context.
package knowledge

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const maxDocuments = 256
const maxFragments = 2048
const maxSummaryBytes = 2048
const maxChunkRunes = 280
const maxChunks = 4096

var opaqueID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)
var versionID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)
var ErrInvalidCorpus = errors.New("invalid approved synthetic corpus")

// Audience is the exact internal ACL scope. None of its components is returned.
type Audience struct {
	Tenant string
	Scope  string
}

type SourceRef struct {
	Source   string
	Document string
	Version  string
}

// Fragment is an already approved local summary, not the underlying document.
// The trusted producer must assign review labels; this package does not infer
// sensitivity from text. Only the explicit synthetic summary class is indexed.
type Fragment struct {
	ID      string
	Class   string
	Summary string
}

const SummaryClass = "approved_synthetic_summary"

type Document struct {
	Ref        SourceRef
	Audience   Audience
	ValidUntil time.Time
	Fragments  []Fragment
}

// AccessRef is private to the trusted authorization boundary and binds exact content,
// ACL scope and retention. A version label alone cannot authorize changed content.
type AccessRef struct {
	Ref      SourceRef
	Audience Audience
	Revision string
}

// Citation uses caller-provided opaque source/document aliases and version. It
// deliberately omits URLs, internal ACL labels, titles, paths and text offsets.
type Citation struct {
	Source   string `json:"source"`
	Document string `json:"document"`
	Version  string `json:"version"`
	Fragment string `json:"fragment"`
	Part     int    `json:"part"`
}

type chunk struct {
	citation Citation
	summary  string
}

type indexedDocument struct {
	ref     AccessRef
	expires time.Time
	chunks  []chunk
}

// Corpus is a detached in-memory snapshot. Approved input is copied; readers
// cannot edit summary, scope or version after compilation.
type Corpus struct{ documents []indexedDocument }

func Compile(documents []Document) (*Corpus, error) {
	if len(documents) > maxDocuments {
		return nil, ErrInvalidCorpus
	}
	seen := map[[3]string]bool{}
	totalFragments, totalChunks := 0, 0
	out := &Corpus{documents: make([]indexedDocument, 0, len(documents))}
	for _, d := range documents {
		if !opaqueID.MatchString(d.Ref.Source) || !opaqueID.MatchString(d.Ref.Document) || !versionID.MatchString(d.Ref.Version) || !opaqueID.MatchString(d.Audience.Tenant) || !opaqueID.MatchString(d.Audience.Scope) || d.ValidUntil.IsZero() || len(d.Fragments) == 0 {
			return nil, ErrInvalidCorpus
		}
		identity := [3]string{d.Audience.Tenant, d.Ref.Source, d.Ref.Document}
		if seen[identity] {
			return nil, ErrInvalidCorpus
		}
		seen[identity] = true
		if len(d.Fragments) > maxFragments-totalFragments {
			return nil, ErrInvalidCorpus
		}
		totalFragments += len(d.Fragments)
		row := indexedDocument{ref: AccessRef{Ref: d.Ref, Audience: d.Audience}, expires: d.ValidUntil.UTC()}
		fragments := map[string]bool{}
		for _, f := range d.Fragments {
			// Unknown and sensitive data are excluded before inspecting their contents.
			if f.Class != SummaryClass {
				continue
			}
			if !opaqueID.MatchString(f.ID) || fragments[f.ID] || !validText(f.Summary, maxSummaryBytes) {
				return nil, ErrInvalidCorpus
			}
			fragments[f.ID] = true
			for i, part := range splitSummary(f.Summary) {
				if totalChunks >= maxChunks {
					return nil, ErrInvalidCorpus
				}
				totalChunks++
				row.chunks = append(row.chunks, chunk{citation: Citation{Source: d.Ref.Source, Document: d.Ref.Document, Version: d.Ref.Version, Fragment: f.ID, Part: i + 1}, summary: part})
			}
		}
		if len(row.chunks) == 0 {
			continue
		}
		data, err := json.Marshal([]any{row.ref.Ref, row.ref.Audience, row.expires, approvedFragments(row.chunks)})
		if err != nil {
			return nil, ErrInvalidCorpus
		}
		row.ref.Revision = fmt.Sprintf("%x", sha256.Sum256(data))
		out.documents = append(out.documents, row)
	}
	return out, nil
}

func approvedFragments(chunks []chunk) [][2]any {
	out := make([][2]any, 0, len(chunks))
	for _, c := range chunks {
		out = append(out, [2]any{c.citation, c.summary})
	}
	return out
}

// References is for the trusted local authority building an approved fixture,
// not for display. Search never returns this inventory or its counts.
func (c *Corpus) References() []AccessRef {
	out := make([]AccessRef, 0, len(c.documents))
	for _, d := range c.documents {
		out = append(out, d.ref)
	}
	return out
}

func validText(s string, max int) bool {
	if len(s) == 0 || len(s) > max || !utf8.ValidString(s) || strings.TrimSpace(s) == "" {
		return false
	}
	for _, r := range s {
		if (unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t') || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

func splitSummary(s string) []string {
	runes := []rune(strings.TrimSpace(s))
	var out []string
	for len(runes) > 0 {
		end := min(len(runes), maxChunkRunes)
		if end < len(runes) {
			for i := end - 1; i >= end/2; i-- {
				if unicode.IsSpace(runes[i]) || strings.ContainsRune("。！？；", runes[i]) {
					end = i + 1
					break
				}
			}
		}
		if part := strings.TrimSpace(string(runes[:end])); part != "" {
			out = append(out, part)
		}
		runes = runes[end:]
	}
	return out
}
