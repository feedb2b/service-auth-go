package authn

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/feedb2b/service-auth-go/internal/core"
)

type tokenKind int

const (
	noToken     tokenKind = iota // no header, no cookie
	otherScheme                  // Authorization with another scheme: not ours
	emptyBearer                  // "Bearer" with nothing after it
	bearerToken
	cookieToken
)

var bearerPattern = regexp.MustCompile(`(?i)^bearer(?:\s+(.*))?$`)

// findToken applies spec §5.4: the Authorization header is the only source
// when present; without it, the __Host-access_token cookie.
func findToken(h http.Header) (tokenKind, string) {
	if values, present := h["Authorization"]; present {
		value := ""
		if len(values) > 0 {
			value = values[0]
		}
		m := bearerPattern.FindStringSubmatch(strings.TrimSpace(value))
		if m == nil {
			return otherScheme, ""
		}
		if token := strings.TrimSpace(m[1]); token != "" {
			return bearerToken, token
		}
		return emptyBearer, ""
	}
	if token := readCookie(h.Values("Cookie"), core.AccessTokenCookie); token != "" {
		return cookieToken, token
	}
	return noToken, ""
}

// readCookie follows the spec's parsing (split on ";", exact name, one pair of
// quotes stripped, URL-decoded when possible, first match wins). Go's own
// cookie parser drops values it considers invalid, so it isn't used here.
func readCookie(headers []string, name string) string {
	for _, header := range headers {
		for _, part := range strings.Split(header, ";") {
			key, value, ok := strings.Cut(part, "=")
			if !ok || strings.TrimSpace(key) != name {
				continue
			}
			value = strings.TrimSpace(value)
			if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
				value = value[1 : len(value)-1]
			}
			if decoded, err := url.PathUnescape(value); err == nil {
				value = decoded
			}
			return value
		}
	}
	return ""
}
