package mitm

import (
	"net/http"
	"strings"
)

const redactedPlaceholder = "[REDACTED]"

var sensitiveHeaders = map[string]struct{}{
	"authorization":        {},
	"proxy-authorization":  {},
	"cookie":               {},
	"set-cookie":           {},
	"x-api-key":            {},
	"api-key":              {},
	"x-auth-token":         {},
	"x-access-token":       {},
	"x-refresh-token":      {},
	"x-id-token":           {},
	"x-session-token":      {},
	"x-goog-api-key":       {},
	"x-openai-api-key":     {},
	"anthropic-api-key":    {},
	"openai-api-key":       {},
	"x-csrf-token":         {},
	"x-xsrf-token":         {},
	"x-amz-security-token": {},
}

var sensitiveHeaderSubstrings = []string{
	"api-key",
	"apikey",
	"authorization",
	"cookie",
	"secret",
	"signature",
	"credential",
}

var sensitiveHeaderSuffixes = []string{
	"-token",
	"_token",
}

// RedactHeaders returns a shallow-cloned http.Header with authentication and secret headers masked.
func RedactHeaders(h http.Header) http.Header {
	return redactHeaders(h, false)
}

// RedactHeadersKeepAuth masks sensitive headers like RedactHeaders while preserving Authorization verbatim.
func RedactHeadersKeepAuth(h http.Header) http.Header {
	return redactHeaders(h, true)
}

func redactHeaders(h http.Header, keepAuth bool) http.Header {
	if len(h) == 0 {
		return http.Header{}
	}
	out := make(http.Header, len(h))
	for name, vals := range h {
		isAuth := strings.EqualFold(strings.TrimSpace(name), "authorization")
		if isSensitiveHeader(name) && !(keepAuth && isAuth) {
			masked := make([]string, len(vals))
			for i, v := range vals {
				masked[i] = maskHeaderValue(name, v)
			}
			out[name] = masked
			continue
		}
		cp := make([]string, len(vals))
		copy(cp, vals)
		out[name] = cp
	}
	return out
}

func isSensitiveHeader(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if _, ok := sensitiveHeaders[lower]; ok {
		return true
	}
	for _, sub := range sensitiveHeaderSubstrings {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	for _, suf := range sensitiveHeaderSuffixes {
		if strings.HasSuffix(lower, suf) {
			return true
		}
	}
	return false
}

func maskHeaderValue(name, value string) string {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "authorization" || lower == "proxy-authorization" {
		if scheme, _, ok := strings.Cut(strings.TrimSpace(value), " "); ok && scheme != "" {
			return scheme + " " + redactedPlaceholder
		}
	}
	return redactedPlaceholder
}
