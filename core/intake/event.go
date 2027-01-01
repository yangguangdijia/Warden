// Package intake handles explicitly supplied synthetic intake events offline.
// It is not a channel listener, scheduler, dispatcher or store.
package intake

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/yangguangdijia/warden/core/im"
)

type Channel string

const (
	Schedule       Channel = "schedule"
	Watch          Channel = "watch"
	Webhook        Channel = "webhook"
	Feishu         Channel = "feishu"
	SyntheticClass         = "warden.synthetic-intake/v1"
)

const maxAge = 24 * time.Hour
const maxInputBytes = 16 << 10
const maxActive = 1024

var ErrUnavailable = errors.New("synthetic intake unavailable")
var ErrConflict = errors.New("synthetic source key already bound to different content")
var eventID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}$`)

type Source struct {
	Tenant    string
	Channel   Channel
	ID        string
	Principal string
}

type Event struct {
	Class        string
	Source       Source
	ExternalID   string
	Slot         time.Time
	ObservedAt   time.Time
	ExpiresAt    time.Time
	Text         string
	ChatType     string
	MentionedBot bool
}

type normalizedEvent struct {
	source      Source
	key         string
	digest      string
	description string
	expires     time.Time
}

func normalize(e Event, now time.Time) (normalizedEvent, error) {
	if e.Class != SyntheticClass || !eventID.MatchString(e.Source.Tenant) || !eventID.MatchString(e.Source.ID) || !eventID.MatchString(e.Source.Principal) ||
		e.ObservedAt.IsZero() || e.ObservedAt.After(now) || !now.Before(e.ExpiresAt) || e.ExpiresAt.Sub(e.ObservedAt) > maxAge || !safeText(e.Text) {
		return normalizedEvent{}, ErrUnavailable
	}
	var occurrence string
	desc := strings.TrimSpace(e.Text)
	switch e.Source.Channel {
	case Schedule:
		if e.ExternalID != "" || e.Slot.IsZero() || e.Slot.After(e.ObservedAt) || e.ObservedAt.Sub(e.Slot) >= maxAge || e.Slot.Nanosecond() != 0 || e.ChatType != "" || e.MentionedBot {
			return normalizedEvent{}, ErrUnavailable
		}
		occurrence = e.Slot.UTC().Format(time.RFC3339)
	case Watch, Webhook, Feishu:
		if !eventID.MatchString(e.ExternalID) || !e.Slot.IsZero() {
			return normalizedEvent{}, ErrUnavailable
		}
		occurrence = e.ExternalID
		if e.Source.Channel == Feishu {
			if e.ChatType != "p2p" && (e.ChatType != "group" || !e.MentionedBot) {
				return normalizedEvent{}, ErrUnavailable
			}
			var ok bool
			desc, ok = im.ParseTaskCommand(desc)
			if !ok {
				return normalizedEvent{}, ErrUnavailable
			}
		} else if e.ChatType != "" || e.MentionedBot {
			return normalizedEvent{}, ErrUnavailable
		}
	default:
		return normalizedEvent{}, ErrUnavailable
	}
	if len([]rune(desc)) > 4000 {
		return normalizedEvent{}, ErrUnavailable
	}
	// Tenant/channel/source/occurrence identify a delivery. Do not key by actor or
	// source revision: a changed identity on replay must conflict, not create work.
	key := fingerprint([]any{SyntheticClass, e.Source.Tenant, e.Source.Channel, e.Source.ID, occurrence})
	digest := fingerprint([]any{key, e.Source.Principal, e.ObservedAt.UTC(), e.ExpiresAt.UTC(), desc})
	return normalizedEvent{source: e.Source, key: key, digest: digest, description: desc, expires: e.ExpiresAt.UTC()}, nil
}

func safeText(s string) bool {
	if len(s) > maxInputBytes || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.Is(unicode.Cf, r) || (unicode.IsControl(r) && r != '\t' && r != '\r' && r != '\n') {
			return false
		}
	}
	return true
}

func fingerprint(v any) string {
	// Callers use fixed JSON-compatible values only.
	data, _ := json.Marshal(v)
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}
