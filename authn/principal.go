package authn

import (
	"log/slog"
	"time"
)

// Principal is the verified caller (spec §5.7). Immutable: fields are only
// readable through getters.
type Principal struct {
	kind           string
	subject        string
	role           string
	audience       string
	expiresAt      int64
	token          string
	userID         int64
	integrationID  int64
	microserviceID int64
	companyID      int64
}

// Kind is "user", "integration" or "microservice".
func (p *Principal) Kind() string { return p.kind }

// Subject is the token's sub, e.g. "user:12".
func (p *Principal) Subject() string { return p.subject }

// Role is the token's role claim.
func (p *Principal) Role() string { return p.role }

// Audience is the token's aud.
func (p *Principal) Audience() string { return p.audience }

// ExpiresAt is the token's exp, Unix seconds.
func (p *Principal) ExpiresAt() int64 { return p.expiresAt }

// ExpiresTime is ExpiresAt as a time.Time.
func (p *Principal) ExpiresTime() time.Time { return time.Unix(p.expiresAt, 0) }

// Token is the raw token. Never log it and never send it back to a client.
func (p *Principal) Token() string { return p.token }

// UserID is set for users.
func (p *Principal) UserID() (int64, bool) { return p.userID, p.kind == "user" }

// IntegrationID is set for integrations.
func (p *Principal) IntegrationID() (int64, bool) { return p.integrationID, p.kind == "integration" }

// MicroserviceID is set for microservices.
func (p *Principal) MicroserviceID() (int64, bool) {
	return p.microserviceID, p.kind == "microservice"
}

// CompanyID is set for users and integrations; a microservice has none.
func (p *Principal) CompanyID() (int64, bool) { return p.companyID, p.kind != "microservice" }

// LogValue makes slog print the principal without its token.
func (p *Principal) LogValue() slog.Value {
	attrs := []slog.Attr{
		slog.String("kind", p.kind),
		slog.String("subject", p.subject),
		slog.String("role", p.role),
	}
	if id, ok := p.CompanyID(); ok {
		attrs = append(attrs, slog.Int64("companyId", id))
	}
	return slog.GroupValue(attrs...)
}
