package policy

import (
	"slices"
	"strings"

	"github.com/yangguangdijia/warden/core/charter"
)

// PreservesRestrictions deliberately requires the old entries verbatim. Guessing
// that a rewritten wildcard is equivalent can silently widen a security boundary.
func PreservesRestrictions(previous, next []string) bool {
	for _, restriction := range previous {
		if !slices.Contains(next, restriction) {
			return false
		}
	}
	return true
}

// RequestsRedline checks explicit release permissions. Invocation still checks
// the concrete tool and its actual risk through RedLine, including wildcard grants.
func RequestsRedline(tools, denied []string, risk string) bool {
	for _, name := range tools {
		if slices.Contains(denied, name) || (!strings.Contains(name, "*") && charter.MatchAny(denied, name)) {
			continue
		}
		if _, denied := RedLine(Tool{Name: name, Risk: risk}); denied {
			return true
		}
	}
	return false
}
