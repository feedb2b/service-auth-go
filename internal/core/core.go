// Package core holds what the three components share: modes, roles,
// audiences, reserved headers, the retry backoff, option parsing and the
// clock. Internal: services never import it.
package core

import (
	"fmt"
	"log/slog"
	"math"
	"strconv"
	"strings"
	"time"
)

// Mode: local is a developer laptop; anything else is a cluster.
type Mode string

const (
	Local   Mode = "local"
	Cluster Mode = "cluster"
)

// NormalizeEnv trims and lowercases NODE_ENV.
func NormalizeEnv(env string) string { return strings.ToLower(strings.TrimSpace(env)) }

// ModeOf maps a normalized NODE_ENV to a mode.
func ModeOf(env string) Mode {
	if env == "local" {
		return Local
	}
	return Cluster
}

// Role names, as auth-v2 issues them in the `role` claim.
const (
	RoleAdmin        = "admin"
	RoleClientAdmin  = "client_admin"
	RoleClient       = "client"
	RoleIntegration  = "integration"
	RoleMicroservice = "microservice"
)

// Roles lists every role, in a fixed order.
var Roles = []string{RoleAdmin, RoleClientAdmin, RoleClient, RoleIntegration, RoleMicroservice}

// Audiences and the principal kind each one means.
const (
	AudienceDashboard    = "dashboard-api"
	AudienceIntegration  = "integration-api"
	AudienceMicroservice = "microservice"

	KindUser         = "user"
	KindIntegration  = "integration"
	KindMicroservice = "microservice"
)

var Audiences = []string{AudienceDashboard, AudienceIntegration, AudienceMicroservice}

var KindOfAudience = map[string]string{
	AudienceDashboard:    KindUser,
	AudienceIntegration:  KindIntegration,
	AudienceMicroservice: KindMicroservice,
}

var RolesOfKind = map[string][]string{
	KindUser:         {RoleAdmin, RoleClientAdmin, RoleClient},
	KindIntegration:  {RoleIntegration},
	KindMicroservice: {RoleMicroservice},
}

// AccessTokenCookie is the dashboard session cookie set by auth-v2.
const AccessTokenCookie = "__Host-access_token"

// ReservedIdentityHeaders are removed from every incoming request and never
// written back.
var ReservedIdentityHeaders = []string{
	"x-user-id", "x-company-id", "x-integration-id", "x-microservice-id",
	"x-role", "x-subject", "x-token-exp", "x-access-type",
}

// Mesh headers, exposed read-only in the access context. Not stripped.
const (
	OriginHeader     = "x-origin"
	LastCallerHeader = "x-last-call-service"
)

// Backoff is the delay before retry n (n = 1 is the wait before the second
// attempt): min(30 s, 1 s × 2^(n−1)) × (0.5 + random), random in [0, 1).
func Backoff(n int, random float64) time.Duration {
	if n < 1 {
		n = 1
	}
	exp := n - 1
	if exp > 30 {
		exp = 30
	}
	base := math.Min(30_000, 1000*math.Pow(2, float64(exp)))
	return time.Duration(math.Round(base*(0.5+random))) * time.Millisecond
}

// ParseInt parses an optional numeric setting the way the spec says: empty
// means "not set"; numbers and numeric strings are floored.
func ParseInt(name, raw string) (*int, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
		return nil, fmt.Errorf("%s must be a number", name)
	}
	v := int(math.Floor(f))
	return &v, nil
}

// Logger returns l, or the default slog logger.
func Logger(l *slog.Logger) *slog.Logger {
	if l != nil {
		return l
	}
	return slog.Default()
}

// FormatDuration renders a duration like "3m" or "2m 10s" for logs.
func FormatDuration(d time.Duration) string {
	s := int(math.Round(d.Seconds()))
	if s < 60 {
		if s < 0 {
			s = 0
		}
		return fmt.Sprintf("%ds", s)
	}
	if s%60 == 0 {
		return fmt.Sprintf("%dm", s/60)
	}
	return fmt.Sprintf("%dm %ds", s/60, s%60)
}
