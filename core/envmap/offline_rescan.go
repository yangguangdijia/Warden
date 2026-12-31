package envmap

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/yangguangdijia/warden/internal/envdisc"
)

var offlineDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// OfflineRescanInput contains an injected, normalized observation and its prior
// review snapshot. Complete describes the supplied batch, not real coverage.
type OfflineRescanInput struct {
	Source      SourceObservation
	BatchID     string
	BaseVersion string
	Complete    bool
	Result      envdisc.Result
	Existing    []Existing
}

type RescanCandidate struct {
	ID           string `json:"id"`
	Kind         string `json:"kind"`
	ResourceID   string `json:"resourceId,omitempty"`
	ObservedID   string `json:"observedId,omitempty"`
	BeforeDigest string `json:"beforeDigest,omitempty"`
	AfterDigest  string `json:"afterDigest,omitempty"`
}

type OfflineRescan struct {
	Source      string            `json:"source"`
	BatchID     string            `json:"batchId"`
	BaseVersion string            `json:"baseVersion"`
	Digest      string            `json:"digest"`
	Partial     bool              `json:"partial"`
	Candidates  []RescanCandidate `json:"candidates"`
}

// PreviewOfflineRescan shares the parent diff's partial-scan rules. Absence is
// evidence of neither deletion nor source retirement, even for a complete batch.
func PreviewOfflineRescan(in OfflineRescanInput, now time.Time) (OfflineRescan, error) {
	if !OfflinePosture(in.Source, now).ReadAllowed || in.Result.Kind != in.Source.Kind || !offlineID.MatchString(in.BatchID) || !offlineID.MatchString(in.BaseVersion) {
		return OfflineRescan{}, errors.New("unavailable synthetic rescan context")
	}
	if len(in.Result.Resources) > offlineResourceLimit || len(in.Existing) > offlineResourceLimit {
		return OfflineRescan{}, errors.New("synthetic batch exceeds limit")
	}
	out := OfflineRescan{Source: in.Source.Name, BatchID: in.BatchID, BaseVersion: in.BaseVersion, Partial: !in.Complete || in.Result.Resources == nil || len(in.Result.Errors) > 0, Candidates: []RescanCandidate{}}
	keys := map[string]bool{}
	ids := map[string]bool{}
	for _, e := range in.Existing {
		if e.MergeKey == "" || len(e.MergeKey) > 1024 || keys[e.MergeKey] || !offlineID.MatchString(e.ID) || ids[e.ID] || !slices.Contains([]string{"confirmed", "draft", "retired"}, e.Status) {
			return OfflineRescan{}, errors.New("invalid synthetic prior snapshot")
		}
		keys[e.MergeKey], ids[e.ID] = true, true
		if src, ok := e.Sources[in.Source.Name]; ok && src.Hash != "" && !offlineDigest.MatchString(src.Hash) {
			return OfflineRescan{}, errors.New("invalid prior source digest")
		}
	}
	observedIDs := map[string]bool{}
	observedKeys := map[string]bool{}
	for _, r := range in.Result.Resources {
		if !offlineResource(r) || !offlineID.MatchString(r.ExternalID) || observedIDs[r.ExternalID] {
			return OfflineRescan{}, errors.New("invalid or duplicate synthetic observation")
		}
		key := envdisc.MergeKey(in.Source.Name, r)
		if observedKeys[key] {
			return OfflineRescan{}, errors.New("ambiguous synthetic resource identity")
		}
		observedKeys[key], observedIDs[r.ExternalID] = true, true
	}
	for _, op := range diffResources(in.Source.Name, Dedup(in.Source.Name, in.Result.Resources), in.Existing, !out.Partial) {
		c := RescanCandidate{}
		if op.Existing != nil {
			c.ResourceID = op.Existing.ID
			c.BeforeDigest = op.Existing.Sources[in.Source.Name].Hash
		}
		switch op.Kind {
		case OpInsert:
			c.Kind = "add_draft"
		case OpModified:
			c.Kind = "review_change"
		case OpRefreshDraft:
			if c.BeforeDigest == op.Hash {
				continue
			}
			c.Kind = "review_draft_change"
		case OpReappeared:
			c.Kind = "review_reappearance"
		case OpDropSource, OpRemoved, OpRetireDraft:
			c.Kind = "absence_only"
		default:
			continue
		}
		if c.Kind != "absence_only" {
			c.ObservedID = op.Res.ExternalID
			data, err := json.Marshal([]any{op.Res.Type, op.Res.Name, op.Res.Cluster, op.Res.Namespace, op.Res.ExternalID, op.Res.Attributes})
			if err != nil {
				return OfflineRescan{}, err
			}
			c.AfterDigest = fmt.Sprintf("%x", sha256.Sum256(data))
		}
		b, err := json.Marshal([]any{in.Source.Name, in.BatchID, in.BaseVersion, op.MergeKey, c})
		if err != nil {
			return OfflineRescan{}, err
		}
		c.ID = fmt.Sprintf("%x", sha256.Sum256(b))
		out.Candidates = append(out.Candidates, c)
	}
	slices.SortFunc(out.Candidates, func(a, b RescanCandidate) int { return strings.Compare(a.ID, b.ID) })
	b, err := json.Marshal([]any{in.Source.Kind, in.Source.ObservedAt.UTC(), out})
	if err != nil {
		return OfflineRescan{}, err
	}
	out.Digest = fmt.Sprintf("%x", sha256.Sum256(b))
	return out, nil
}

func offlineResource(r envdisc.Resource) bool {
	if !offlineID.MatchString(r.Name) || (r.Cluster != "" && !offlineID.MatchString(r.Cluster)) || (r.Namespace != "" && !offlineID.MatchString(r.Namespace)) || len(r.Attributes) > 64 {
		return false
	}
	switch r.Type {
	case envdisc.TypeCluster, envdisc.TypeNamespace, envdisc.TypeWorkload, envdisc.TypeService, envdisc.TypeIngress, envdisc.TypeHost, envdisc.TypeDatabase, envdisc.TypeRepo, envdisc.TypeAlertTarget, envdisc.TypeAlertRule:
	default:
		return false
	}
	// Only scalar fixture metadata is needed for stable hashing; discard richer payloads at the boundary.
	for k, v := range r.Attributes {
		if !offlineID.MatchString(k) {
			return false
		}
		switch v := v.(type) {
		case nil, bool:
		case string:
			if len(v) > 512 {
				return false
			}
		case int, int64, float64, json.Number:
			if _, err := json.Marshal(v); err != nil {
				return false
			}
		default:
			return false
		}
	}
	return true
}

type OfflineReviewer struct {
	ID            string
	Administrator bool
	Security      bool
}

type OfflineRescanReview struct {
	ExpectedDigest string
	CandidateID    string
	Decision       string
}

type OfflineReceipt struct {
	Source      string `json:"source"`
	BaseVersion string `json:"baseVersion"`
	BatchDigest string `json:"batchDigest"`
	CandidateID string `json:"candidateId"`
	ReviewedBy  string `json:"reviewedBy"`
	Decision    string `json:"decision"`
	Mode        string `json:"mode"`
}

// ReviewOfflineRescan recomputes the reviewable projection from current inputs.
// It records intent in a returned receipt, never in the map or in a source.
func ReviewOfflineRescan(current OfflineRescanInput, reviewer OfflineReviewer, request OfflineRescanReview, now time.Time) (OfflineReceipt, error) {
	if !offlineID.MatchString(reviewer.ID) || (!reviewer.Administrator && !reviewer.Security) {
		return OfflineReceipt{}, errors.New("trusted reviewer required")
	}
	if request.Decision != "accept" && request.Decision != "reject" {
		return OfflineReceipt{}, errors.New("invalid review decision")
	}
	out, err := PreviewOfflineRescan(current, now)
	if err != nil {
		return OfflineReceipt{}, err
	}
	if out.Digest != request.ExpectedDigest {
		return OfflineReceipt{}, errors.New("synthetic review snapshot changed")
	}
	for _, c := range out.Candidates {
		if c.ID != request.CandidateID {
			continue
		}
		if c.Kind == "absence_only" && request.Decision == "accept" {
			return OfflineReceipt{}, errors.New("absence cannot confirm removal")
		}
		return OfflineReceipt{Source: out.Source, BaseVersion: out.BaseVersion, BatchDigest: out.Digest, CandidateID: c.ID, ReviewedBy: reviewer.ID, Decision: request.Decision, Mode: "review_only"}, nil
	}
	return OfflineReceipt{}, errors.New("review candidate unavailable")
}
