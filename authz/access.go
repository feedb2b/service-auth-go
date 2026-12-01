package authz

import (
	"context"

	"github.com/feedb2b/service-auth-go/authn"
)

// Access is what a handler knows about the caller (spec §7.5). Immutable.
type Access struct {
	principal  *authn.Principal
	accessType Level
	permission Permission
	origin     string
	lastCaller string
}

type accessKey struct{}

// AccessFrom returns the access of a request handled through a Router; nil
// outside one.
func AccessFrom(ctx context.Context) *Access {
	a, _ := ctx.Value(accessKey{}).(*Access)
	return a
}

// Principal is the caller; nil only on a Public route without a token.
func (a *Access) Principal() *authn.Principal { return a.principal }

// Type is Own, Company or All; "" on a Public route.
func (a *Access) Type() Level { return a.accessType }

// Permission is the route's permission; "" on a Public route.
func (a *Access) Permission() Permission { return a.permission }

// Origin is the x-origin header set by the mesh ("" when absent). Informational.
func (a *Access) Origin() string { return a.origin }

// LastCaller is the x-last-call-service header set by the mesh ("" when absent).
func (a *Access) LastCaller() string { return a.lastCaller }
