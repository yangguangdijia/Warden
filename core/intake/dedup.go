package intake

import (
	"sync"
	"time"
)

type recordedEvent struct {
	digest      string
	scope       string
	version     string
	retainUntil time.Time
}

// Ledger is process-local and bounded. Live entries are not evicted to make
// room for a new item, because that would reopen the replay window.
type Ledger struct {
	mu     sync.Mutex
	events map[string]recordedEvent
}

func (l *Ledger) remember(e normalizedEvent, scope, version string, now time.Time) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.events == nil {
		l.events = make(map[string]recordedEvent)
	}
	for key, v := range l.events {
		if !now.Before(v.retainUntil) {
			delete(l.events, key)
		}
	}
	if old, exists := l.events[e.key]; exists {
		if old.digest != e.digest || old.scope != scope || old.version != version {
			return false, ErrConflict
		}
		return true, nil
	}
	if len(l.events) >= maxActive {
		return false, ErrUnavailable
	}
	// Retain beyond the declared event expiry so altered expiry cannot reopen it
	// during the maximum accepted delivery lifetime.
	l.events[e.key] = recordedEvent{digest: e.digest, scope: scope, version: version, retainUntil: now.Add(maxAge)}
	return false, nil
}
