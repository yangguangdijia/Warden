package httpx

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
)

const HeaderTraceID = "X-Trace-Id"

const TraceHeader = HeaderTraceID

type traceKey struct{}

// ValidTraceID accepts only bounded ASCII identifiers safe for logs and headers.
func ValidTraceID(id string) bool {
	if len(id) < 1 || len(id) > 128 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

// WithTraceID attaches a valid identifier to ctx; invalid values are discarded.
func WithTraceID(ctx context.Context, id string) context.Context {
	if !ValidTraceID(id) {
		id = ""
	}
	return context.WithValue(ctx, traceKey{}, id)
}

// TraceID retrieves the validated identifier in ctx, or an empty string.
func TraceID(ctx context.Context) string {
	id, _ := ctx.Value(traceKey{}).(string)
	return id
}

// TraceIDFromContext retrieves the identifier in ctx.
func TraceIDFromContext(ctx context.Context) string { return TraceID(ctx) }

// SetTraceHeader propagates a context identifier to an outgoing request.
func SetTraceHeader(req *http.Request) {
	if id := TraceID(req.Context()); id != "" {
		req.Header.Set(TraceHeader, id)
	}
}

// GenerateTraceID returns a cryptographically random trace identifier.
func GenerateTraceID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// InjectTraceHeader propagates the identifier from ctx to req.
func InjectTraceHeader(ctx context.Context, req *http.Request) {
	if id := TraceID(ctx); id != "" {
		req.Header.Set(HeaderTraceID, id)
	}
}

// WithTrace wraps an inbound handler.
func WithTrace(next http.Handler) http.Handler { return Trace(next) }

// Trace wraps an HTTP handler with trace ID extraction and response propagation.
func Trace(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		values := r.Header.Values(TraceHeader)
		id := ""
		if len(values) == 1 && ValidTraceID(values[0]) {
			id = values[0]
		}
		if id == "" {
			var err error
			id, err = GenerateTraceID()
			if err != nil {
				http.Error(w, "trace ID generation failed", http.StatusInternalServerError)
				return
			}
		}
		w.Header().Set(TraceHeader, id)
		r = r.Clone(WithTraceID(r.Context(), id))
		r.Header.Set(TraceHeader, id)
		next.ServeHTTP(w, r)
	})
}
