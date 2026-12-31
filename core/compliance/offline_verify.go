package compliance

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"time"

	"github.com/yangguangdijia/warden/internal/audit"
)

const ManifestFormat = "warden.synthetic_compliance.v1"

// VerificationManifest describes only the reviewed, redacted synthetic
// projection. Its chain head is not a checkpoint of the actual audit store.
// A supplied signature covers the JSON encoding of this exact struct.
type VerificationManifest struct {
	Format                              string `json:"format"`
	RequestID                           string `json:"request_id"`
	Scope                               Scope  `json:"scope"`
	Requester, Reviewer                 string
	RequesterRevision, ReviewerRevision string
	From, To, ReviewedAt                time.Time
	Rows                                int
	ProjectionHead                      string
}

// VerificationEvidence comes from an independently trusted synthetic key
// and checkpoint source, not from the manifest or a production key store.
type VerificationEvidence struct {
	PublicKey              [ed25519.PublicKeySize]byte
	Signature              [ed25519.SignatureSize]byte
	ExpectedProjectionHead string
}

type VerificationResult struct {
	ProjectionChainConfirmed bool
	SignatureConfirmed       bool
}

// Verify verifies an already supplied signature without signing, packaging,
// or releasing anything. Errors never return a partially confirmed result.
func (r Review) Verify(ctx context.Context, authorize Authorize, manifest VerificationManifest, evidence VerificationEvidence, now time.Time) (VerificationResult, error) {
	if err := r.recheck(ctx, authorize, now); err != nil {
		return VerificationResult{}, err
	}
	p := r.projection
	entries := make([]audit.Entry, 0, len(p.rows))
	for _, row := range p.rows {
		entries = append(entries, audit.Entry{At: row.At, Action: row.Kind, Target: row.ID})
	}
	head, ok := audit.ProjectionHead(entries)
	if !ok || evidence.ExpectedProjectionHead != head || len(p.rows) == 0 {
		return VerificationResult{}, ErrUnavailable
	}
	expected := VerificationManifest{Format: ManifestFormat, RequestID: p.request.ID, Scope: p.request.Scope,
		Requester: p.request.Requester, Reviewer: r.reviewer.Subject, RequesterRevision: p.requester.Revision, ReviewerRevision: r.reviewer.Revision,
		From: p.request.From, To: p.request.To, ReviewedAt: r.reviewedAt, Rows: len(p.rows), ProjectionHead: head}
	manifest.From, manifest.To, manifest.ReviewedAt = manifest.From.UTC(), manifest.To.UTC(), manifest.ReviewedAt.UTC()
	if manifest != expected || evidence.PublicKey == ([ed25519.PublicKeySize]byte{}) {
		return VerificationResult{}, ErrUnavailable
	}
	b, err := json.Marshal(expected)
	if err != nil || !ed25519.Verify(ed25519.PublicKey(evidence.PublicKey[:]), b, evidence.Signature[:]) {
		return VerificationResult{}, ErrUnavailable
	}
	if err := r.recheck(ctx, authorize, now); err != nil {
		return VerificationResult{}, err
	}
	return VerificationResult{ProjectionChainConfirmed: true, SignatureConfirmed: true}, nil
}

// RevocationAudit projects only already recorded synthetic grant revocations.
// It cannot revoke privileges or write an audit entry.
func (r Review) RevocationAudit(ctx context.Context, authorize Authorize, now time.Time) ([]LedgerRow, error) {
	rows, err := r.Rows(ctx, authorize, now)
	if err != nil {
		return nil, err
	}
	out := make([]LedgerRow, 0)
	for _, row := range rows {
		if row.Kind == "grant_revoked" {
			out = append(out, row)
		}
	}
	if err := r.recheck(ctx, authorize, now); err != nil {
		return nil, err
	}
	return out, nil
}
