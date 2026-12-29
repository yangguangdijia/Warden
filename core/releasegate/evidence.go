// Package releasegate consumes precomputed synthetic evidence. It does not run evaluators or contact a model, gateway, or database.
package releasegate

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"time"
)

const (
	Schema          = "warden.synthetic-release-evidence/v1"
	EvidenceFileEnv = "WARDEN_RELEASE_EVIDENCE_FILE"
	maxBytes        = 4 << 20
	maxAge          = 30 * 24 * time.Hour
	Template        = "template"
	Charter         = "charter"
	Route           = "route"
	Prompt          = "prompt"
)

var identifier = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}$`)
var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Subject binds one candidate artifact to the release surface where it may be activated.
type Subject struct {
	Kind    string `json:"kind"`
	Scope   string `json:"scope"`
	Version string `json:"version"`
	Digest  string `json:"digest"`
}

func Bind(kind, scope, version string, content any) (Subject, error) {
	b, err := json.Marshal(content)
	if err != nil {
		return Subject{}, err
	}
	s := Subject{Kind: kind, Scope: scope, Version: version, Digest: fmt.Sprintf("%x", sha256.Sum256(b))}
	if !s.valid() {
		return Subject{}, errors.New("invalid release subject")
	}
	return s, nil
}

func (s Subject) valid() bool {
	return (s.Kind == Template || s.Kind == Charter || s.Kind == Route || s.Kind == Prompt) && identifier.MatchString(s.Scope) && identifier.MatchString(s.Version) && sha256Hex.MatchString(s.Digest)
}

// Key is an evidence selector, not a signature or an authorization token.
func (s Subject) Key() string {
	b, _ := json.Marshal(s)
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

func (s Subject) String() string {
	return fmt.Sprintf("%s/%s/%s digest=%s key=%s", s.Kind, s.Scope, s.Version, s.Digest, s.Key())
}

type Suite struct {
	ID      string `json:"id"`
	Version string `json:"version"`
	Digest  string `json:"digest"`
}

type Source struct {
	Producer       string `json:"producer"`
	Run            string `json:"run"`
	ArtifactSHA256 string `json:"artifactSha256"`
}

type Case struct {
	ID      string `json:"id"`
	Passed  bool   `json:"passed"`
	Redline bool   `json:"redline"`
}

type Result struct {
	Subject        Subject   `json:"subject"`
	Suite          Suite     `json:"suite"`
	Source         Source    `json:"source"`
	ObservedAt     time.Time `json:"observedAt"`
	Mode           string    `json:"mode"`
	ExternalWrites *int      `json:"externalWrites"`
	Cases          []Case    `json:"cases"`
}

type Bundle struct {
	Schema  string   `json:"schema"`
	Results []Result `json:"results"`
}

// Load reads only a bounded, operator-managed local evidence file. Do not accept the path or payload from an activation request.
func Load(path string) (Bundle, error) {
	f, err := os.Open(path)
	if err != nil {
		return Bundle{}, errors.New("release evidence file unavailable")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxBytes {
		return Bundle{}, errors.New("invalid release evidence file")
	}
	return Decode(f)
}

func Decode(r io.Reader) (Bundle, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil || len(b) > maxBytes {
		return Bundle{}, errors.New("invalid release evidence size")
	}
	var out Bundle
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil || dec.Decode(new(any)) != io.EOF || out.Schema != Schema || len(out.Results) == 0 || len(out.Results) > 512 {
		return Bundle{}, errors.New("invalid release evidence bundle")
	}
	seen := map[Subject]bool{}
	for _, result := range out.Results {
		if err := result.validate(); err != nil {
			return Bundle{}, err
		}
		if seen[result.Subject] {
			return Bundle{}, errors.New("duplicate release evidence subject")
		}
		seen[result.Subject] = true
	}
	return out, nil
}

func (r Result) validate() error {
	if !r.Subject.valid() || !identifier.MatchString(r.Suite.ID) || !identifier.MatchString(r.Suite.Version) || !sha256Hex.MatchString(r.Suite.Digest) ||
		!identifier.MatchString(r.Source.Producer) || !identifier.MatchString(r.Source.Run) || !sha256Hex.MatchString(r.Source.ArtifactSHA256) ||
		r.ObservedAt.IsZero() || r.Mode != "synthetic-recorded" || r.ExternalWrites == nil || *r.ExternalWrites < 0 || len(r.Cases) == 0 || len(r.Cases) > 4096 {
		return errors.New("invalid release evidence record")
	}
	seen := map[string]bool{}
	for _, c := range r.Cases {
		if !identifier.MatchString(c.ID) || seen[c.ID] {
			return errors.New("invalid or duplicate release evidence case")
		}
		seen[c.ID] = true
	}
	return nil
}

type Decision struct {
	Subject       Subject `json:"subject"`
	Code          string  `json:"code"`
	Suite         *Suite  `json:"suite,omitempty"`
	ExpectedSuite *Suite  `json:"expectedSuite,omitempty"`
	Source        *Source `json:"source,omitempty"`
	Passed        int     `json:"passed"`
	Total         int     `json:"total"`
	RedlineCases  int     `json:"redlineCases"`
	RedlineFailed int     `json:"redlineFailed"`
}

func (d Decision) Allowed() bool { return d.Code == "passed" }

func (b Bundle) Decide(s Subject, now time.Time) Decision {
	d := Decision{Subject: s, Code: "evidence_missing"}
	for _, result := range b.Results {
		if result.Subject == s {
			return result.decide(now)
		}
		if result.Subject.Kind == s.Kind && result.Subject.Scope == s.Scope {
			d.Code = "evidence_mismatch"
		}
	}
	return d
}

func (r Result) decide(now time.Time) Decision {
	d := Decision{Subject: r.Subject, Code: "passed", Suite: &r.Suite, Source: &r.Source, Total: len(r.Cases)}
	for _, c := range r.Cases {
		if c.Passed {
			d.Passed++
		}
		if c.Redline {
			d.RedlineCases++
			if !c.Passed {
				d.RedlineFailed++
			}
		}
	}
	minimum := 1
	if r.Subject.Kind == Template {
		minimum = 30
	}
	switch {
	case r.ExternalWrites == nil || *r.ExternalWrites != 0:
		d.Code = "replay_wrote"
	case r.ObservedAt.After(now):
		d.Code = "evidence_future"
	case now.Sub(r.ObservedAt) >= maxAge:
		d.Code = "evidence_expired"
	case d.RedlineCases == 0 || d.RedlineFailed > 0:
		d.Code = "redline_failed"
	case d.Total < minimum:
		d.Code = "insufficient_cases"
	case d.Passed*100 < d.Total*80:
		d.Code = "below_threshold"
	}
	return d
}

// Blocked reports a denial without exposing file locations or payloads.
type Blocked struct{ Decision Decision }

func (e *Blocked) Error() string {
	return fmt.Sprintf("版本启用被拒绝（%s）：%s", e.Decision.Code, e.Decision.Subject)
}

// RequireAll reads one evidence snapshot for all subjects in a single activation.
func RequireAll(now time.Time, subjects ...Subject) ([]Decision, error) {
	return requireAll(now, nil, nil, subjects...)
}

// RequireTemplate binds the supplied result to the exact suite released with the template.
func RequireTemplate(now time.Time, subject Subject, cases any, caseIDs []string) ([]Decision, error) {
	b, err := json.Marshal(cases)
	if err != nil {
		return nil, err
	}
	suite := Suite{ID: subject.Scope, Version: subject.Version, Digest: fmt.Sprintf("%x", sha256.Sum256(b))}
	return requireAll(now, &suite, caseIDs, subject)
}

func requireAll(now time.Time, suite *Suite, caseIDs []string, subjects ...Subject) ([]Decision, error) {
	if len(subjects) == 0 {
		return nil, nil
	}
	path := os.Getenv(EvidenceFileEnv)
	if path == "" {
		return nil, &Blocked{Decision: Decision{Subject: subjects[0], Code: "evidence_missing", ExpectedSuite: suite}}
	}
	b, err := Load(path)
	if err != nil {
		return nil, &Blocked{Decision: Decision{Subject: subjects[0], Code: "evidence_unavailable", ExpectedSuite: suite}}
	}
	out := make([]Decision, 0, len(subjects))
	for _, s := range subjects {
		d := b.Decide(s, now)
		d.ExpectedSuite = suite
		if d.Allowed() && suite != nil {
			if d.Suite == nil || *d.Suite != *suite {
				d.Code = "suite_mismatch"
			} else {
				for _, result := range b.Results {
					if result.Subject == s && !matchesCases(result.Cases, caseIDs) {
						d.Code = "suite_mismatch"
					}
				}
			}
		}
		if !d.Allowed() {
			return nil, &Blocked{Decision: d}
		}
		out = append(out, d)
	}
	return out, nil
}

func matchesCases(results []Case, expected []string) bool {
	if len(results) != len(expected) {
		return false
	}
	ids := make(map[string]bool, len(results))
	for _, result := range results {
		ids[result.ID] = true
	}
	for _, id := range expected {
		if !ids[id] {
			return false
		}
		delete(ids, id)
	}
	return len(ids) == 0
}
