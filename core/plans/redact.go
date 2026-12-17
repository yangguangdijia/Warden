package plans

import (
	"regexp"
	"strings"
)

// Redaction runs on every path where requirement text or attachment content leaves the
// database for a model or a reader: task input, attachment reads and previews. It replaces
// password / token / private-key / access-key shaped values with ***. It is a best-effort
// shape filter, not a guarantee; credentials still never belong in requirements.
const redacted = "***"

var redactRules = []struct {
	pattern *regexp.Regexp
	replace string
}{
	// PEM private keys (RSA/EC/OPENSSH/PKCS#8, encrypted or not).
	{regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`), redacted},
	// Credentials embedded in URLs: scheme://user:pass@host.
	{regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@`), "${1}" + redacted + "@"},
	// Authorization headers.
	{regexp.MustCompile(`(?i)\b(bearer|basic|token)\s+[A-Za-z0-9._~+/=-]{8,}`), "${1} " + redacted},
	// JWTs.
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}`), redacted},
	// Cloud access keys: AWS, Aliyun, Tencent, generic provider tokens.
	{regexp.MustCompile(`\b(?:AKIA|ASIA|AGPA|AIDA)[0-9A-Z]{16}\b`), redacted},
	{regexp.MustCompile(`\bLTAI[0-9A-Za-z]{12,24}\b`), redacted},
	{regexp.MustCompile(`\bAKID[0-9A-Za-z]{13,40}\b`), redacted},
	{regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|xox[abprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_-]{20,})`), redacted},
	// key = value / key: value / "key": "value" forms (English keys).
	{regexp.MustCompile(`(?i)\b((?:[a-z0-9]+[_.-])*(?:password|passwd|pwd|passphrase|secret|token|apikey|api[_-]?key|access[_-]?key(?:[_-]?id)?|secret[_-]?key|private[_-]?key|client[_-]?secret|credential|auth))("?\s*[:=]\s*"?)([^\s"',;}]+)`), "${1}${2}" + redacted},
	// Chinese keys.
	{regexp.MustCompile(`(密码|口令|令牌|密钥|私钥|秘钥)(\s*[:=：是为]\s*)([^\s，。,;；"']+)`), "${1}${2}" + redacted},
}

// Redact masks credential-shaped substrings in s.
func Redact(s string) string {
	if s == "" {
		return s
	}
	for _, rule := range redactRules {
		s = rule.pattern.ReplaceAllString(s, rule.replace)
	}
	// Collapse accidental double masking ("******") from overlapping rules.
	for strings.Contains(s, redacted+redacted) {
		s = strings.ReplaceAll(s, redacted+redacted, redacted)
	}
	return s
}
