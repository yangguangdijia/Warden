// Package redact masks secrets in text before it reaches models, logs or users.
package redact

import (
	"encoding/json"
	"regexp"
)

const Mask = "[REDACTED]"

var patterns = []*regexp.Regexp{
	regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----`),
	regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
	regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{30,}\b`),
	regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{40,}\b`),
	regexp.MustCompile(`\bglpat-[A-Za-z0-9_\-]{20,}\b`),
	regexp.MustCompile(`\bsk-[A-Za-z0-9_\-]{20,}\b`),
	regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9\-]{10,}\b`),
	regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b`),
	regexp.MustCompile(`(?i)(authorization\s*[:=]\s*(?:bearer|basic)\s+)[A-Za-z0-9._~+/=\-]{8,}`),
	regexp.MustCompile(`(?i)((?:password|passwd|secret|token|api[_-]?key|access[_-]?key)["']?\s*[:=]\s*["']?)[^\s"',;]{6,}`),
}

// String masks known secret patterns and reports whether anything was masked.
func String(s string) (string, bool) {
	hit := false
	for _, p := range patterns {
		if p.NumSubexp() > 0 {
			s2 := p.ReplaceAllString(s, "${1}"+Mask)
			if s2 != s {
				hit = true
				s = s2
			}
			continue
		}
		if p.MatchString(s) {
			hit = true
			s = p.ReplaceAllString(s, Mask)
		}
	}
	return s, hit
}

// JSON masks secrets inside any JSON-serialisable value.
func JSON(v any) (any, bool) {
	b, err := json.Marshal(v)
	if err != nil {
		return v, false
	}
	s, hit := String(string(b))
	if !hit {
		return v, false
	}
	var out any
	if json.Unmarshal([]byte(s), &out) != nil {
		return Mask, true
	}
	return out, true
}
