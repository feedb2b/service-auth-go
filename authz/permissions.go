package authz

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/feedb2b/service-auth-go/internal/core"
)

// Permission is one "resource:action" key, e.g. "orders:read". Declare them
// as constants so a typo is a compile error.
type Permission string

// Level is what a role may do for a permission. The zero value ("") means
// "not set" and is reported as a missing role.
type Level string

const (
	None    Level = "none"    // refused with 403
	Own     Level = "own"     // rows the caller created / owns
	Company Level = "company" // rows of the caller's company
	All     Level = "all"     // no restriction
)

// Roles gives every role its level. Write every field, None included: a
// missing field fails New with missing_role.
type Roles struct {
	Admin        Level
	ClientAdmin  Level
	Client       Level
	Integration  Level
	Microservice Level
}

func (r Roles) of(role string) Level {
	switch role {
	case core.RoleAdmin:
		return r.Admin
	case core.RoleClientAdmin:
		return r.ClientAdmin
	case core.RoleClient:
		return r.Client
	case core.RoleIntegration:
		return r.Integration
	case core.RoleMicroservice:
		return r.Microservice
	}
	return ""
}

// Map is the service's permission map.
type Map map[Permission]Roles

// Problem codes (match the conformance fixtures).
const (
	ProblemInvalidKey      = "invalid_key"
	ProblemMissingRole     = "missing_role"
	ProblemUnknownRole     = "unknown_role"
	ProblemUnknownLevel    = "unknown_level"
	ProblemMicroserviceOwn = "microservice_own"
	ProblemAdminCompany    = "admin_company"
)

// Problem is one finding of the map validation.
type Problem struct {
	Permission string
	Code       string
	Detail     string
}

func (p Problem) String() string {
	return fmt.Sprintf("%q: %s (%s)", p.Permission, p.Code, p.Detail)
}

// MapError lists every problem that makes a map invalid.
type MapError struct{ Problems []Problem }

func (e *MapError) Error() string {
	lines := make([]string, len(e.Problems))
	for i, p := range e.Problems {
		lines[i] = "- " + p.String()
	}
	return "invalid permission map:\n" + strings.Join(lines, "\n")
}

var keyPattern = regexp.MustCompile(`^[a-z][a-z0-9-]*:[a-z][a-z0-9-]*$`)

var levels = []Level{None, Own, Company, All}

// Raw converts the map to role-name keys (for ValidateRaw).
func (m Map) Raw() map[string]map[string]string {
	out := make(map[string]map[string]string, len(m))
	for p, r := range m {
		roles := map[string]string{}
		for _, role := range core.Roles {
			if l := r.of(role); l != "" {
				roles[role] = string(l)
			}
		}
		out[string(p)] = roles
	}
	return out
}

// ValidateRaw checks a map given as permission → role name → level (spec §7.1).
// It returns the errors and the warnings; errors make the map unusable.
func ValidateRaw(raw map[string]map[string]string) (errors, warnings []Problem) {
	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		roles := raw[key]
		if !keyPattern.MatchString(key) {
			errors = append(errors, Problem{key, ProblemInvalidKey, "doesn't match resource:action"})
			continue
		}
		var unknown []string
		for role := range roles {
			if !slices.Contains(core.Roles, role) {
				unknown = append(unknown, role)
			}
		}
		if len(unknown) > 0 {
			sort.Strings(unknown)
			errors = append(errors, Problem{key, ProblemUnknownRole, strings.Join(unknown, ", ")})
		}
		var missing []string
		for _, role := range core.Roles {
			level, ok := roles[role]
			if !ok || level == "" {
				missing = append(missing, role)
				continue
			}
			if !slices.Contains(levels, Level(level)) {
				errors = append(errors, Problem{key, ProblemUnknownLevel, role + ": " + level})
			}
		}
		if len(missing) > 0 {
			errors = append(errors, Problem{key, ProblemMissingRole, strings.Join(missing, ", ") + " (write None explicitly)"})
		}
		if roles[core.RoleMicroservice] == string(Own) {
			errors = append(errors, Problem{key, ProblemMicroserviceOwn, "a service owns no rows"})
		}
		if roles[core.RoleAdmin] == string(Company) {
			warnings = append(warnings, Problem{key, ProblemAdminCompany, "admin is our own company; did you mean All?"})
		}
	}
	return errors, warnings
}
