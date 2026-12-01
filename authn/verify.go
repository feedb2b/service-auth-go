package authn

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/feedb2b/service-auth-go/internal/core"
)

const clockTolerance = 5 * time.Second

var parser = jwt.NewParser(
	jwt.WithValidMethods([]string{"RS256"}),
	jwt.WithoutClaimsValidation(), // claims are checked below, in the spec's order
	jwt.WithJSONNumber(),          // keeps 4 and "4" apart
)

// verify runs spec §5.5 steps 1–13.
func (a *Authenticator) verify(token string, fromCookie bool) (*Principal, error) {
	// 1–3: the header
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, reject(ReasonMalformed, "")
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, reject(ReasonMalformed, "")
	}
	var header map[string]any
	if json.Unmarshal(headerJSON, &header) != nil {
		return nil, reject(ReasonMalformed, "")
	}
	if alg, _ := header["alg"].(string); alg != "RS256" {
		return nil, reject(ReasonUnsupportedAlg, fmt.Sprint(header["alg"]))
	}
	kid, _ := header["kid"].(string)
	if kid == "" {
		return nil, reject(ReasonMissingKid, "")
	}

	// 4–5: the key
	if !a.keys.loaded() {
		a.keys.key(kid) // a remote source may load now (cooldown permitting)
		if !a.keys.loaded() {
			return nil, reject(ReasonNoKeys, "")
		}
	}
	key := a.keys.key(kid)
	if key == nil {
		a.keys.warnUnknownKid(kid)
		return nil, reject(ReasonUnknownKid, kid)
	}

	// 6: the signature
	parsed, err := parser.Parse(token, func(*jwt.Token) (any, error) { return key, nil })
	if err != nil {
		switch {
		case errors.Is(err, jwt.ErrTokenSignatureInvalid):
			return nil, reject(ReasonInvalidSignature, "")
		case errors.Is(err, jwt.ErrTokenUnverifiable), errors.Is(err, jwt.ErrSignatureInvalid):
			return nil, reject(ReasonInvalidSignature, "")
		default:
			return nil, reject(ReasonMalformed, "")
		}
	}
	claims, ok := parsed.Claims.(jwt.MapClaims)
	if !ok {
		return nil, reject(ReasonMalformed, "")
	}

	// 7: required standard claims, numeric times
	for _, name := range []string{"exp", "iat", "sub", "iss", "aud"} {
		if _, present := claims[name]; !present {
			return nil, reject(ReasonInvalidClaims, "missing "+name)
		}
	}
	exp, okExp := number(claims["exp"])
	_, okIat := number(claims["iat"])
	if !okExp || !okIat {
		return nil, reject(ReasonInvalidClaims, "exp/iat must be numbers")
	}
	sub, okSub := claims["sub"].(string)
	if !okSub {
		return nil, reject(ReasonInvalidClaims, "sub must be a string")
	}
	nbf, hasNbf := claims["nbf"]
	var nbfValue float64
	if hasNbf {
		v, ok := number(nbf)
		if !ok {
			return nil, reject(ReasonInvalidClaims, "nbf must be a number")
		}
		nbfValue = v
	}

	// 8: issuer
	if iss, _ := claims["iss"].(string); iss != a.s.issuer {
		return nil, reject(ReasonInvalidClaims, "iss")
	}

	// 9: audience
	auds := audienceList(claims["aud"])
	if auds == nil || !slices.ContainsFunc(auds, func(x string) bool { return slices.Contains(a.s.audiences, x) }) {
		return nil, reject(ReasonInvalidClaims, "aud")
	}

	// 10–11: time, with 5 s tolerance
	now := a.clock.Now()
	if hasNbf && toTime(nbfValue).After(now.Add(clockTolerance)) {
		return nil, reject(ReasonNotYetValid, "")
	}
	if !toTime(exp).After(now.Add(-clockTolerance)) {
		return nil, reject(ReasonExpired, "")
	}

	// 12: cookie tokens are dashboard tokens
	if fromCookie && (len(auds) != 1 || auds[0] != core.AudienceDashboard) {
		return nil, reject(ReasonCookieAudience, "")
	}

	// 13: claim shape
	return principalFromClaims(claims, auds, sub, int64(exp), token)
}

func toTime(seconds float64) time.Time {
	whole := int64(seconds)
	return time.Unix(whole, int64((seconds-float64(whole))*1e9))
}

// number reads a JSON number (never a string).
func number(v any) (float64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	f, err := n.Float64()
	return f, err == nil
}

// positiveInt reads a JSON number that is a whole number > 0.
func positiveInt(v any) (int64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	r, ok := new(big.Rat).SetString(n.String())
	if !ok || !r.IsInt() || r.Sign() <= 0 || !r.Num().IsInt64() {
		return 0, false
	}
	return r.Num().Int64(), true
}

func audienceList(v any) []string {
	switch aud := v.(type) {
	case string:
		return []string{aud}
	case []any:
		out := make([]string, 0, len(aud))
		for _, x := range aud {
			s, ok := x.(string)
			if !ok {
				return nil
			}
			out = append(out, s)
		}
		return out
	}
	return nil
}

var (
	idClaim   = map[string]string{core.KindUser: "u_id", core.KindIntegration: "int_id", core.KindMicroservice: "ms_id"}
	required  = map[string][]string{core.KindUser: {"u_id", "c_id", "role"}, core.KindIntegration: {"int_id", "c_id", "role"}, core.KindMicroservice: {"ms_id", "role"}}
	forbidden = map[string][]string{core.KindUser: {"int_id", "ms_id"}, core.KindIntegration: {"u_id", "ms_id"}, core.KindMicroservice: {"u_id", "c_id", "int_id"}}
)

// principalFromClaims checks spec §5.6 and builds the principal.
func principalFromClaims(claims map[string]any, auds []string, sub string, exp int64, token string) (*Principal, error) {
	shape := func(detail string) error { return reject(ReasonClaimShape, detail) }
	if len(auds) != 1 {
		return nil, shape("aud must be exactly one audience")
	}
	kind, ok := core.KindOfAudience[auds[0]]
	if !ok {
		return nil, shape("unknown audience")
	}
	for _, name := range required[kind] {
		if _, present := claims[name]; !present {
			return nil, shape(kind + " token is missing " + name)
		}
	}
	for _, name := range forbidden[kind] {
		if _, present := claims[name]; present {
			return nil, shape(kind + " token carries " + name)
		}
	}
	ids := map[string]int64{}
	for _, name := range required[kind] {
		if name == "role" {
			continue
		}
		v, ok := positiveInt(claims[name])
		if !ok {
			return nil, shape(name + " is not a positive integer")
		}
		ids[name] = v
	}
	role, _ := claims["role"].(string)
	if !slices.Contains(core.RolesOfKind[kind], role) {
		return nil, shape("role is not allowed for a " + kind + " token")
	}
	id := ids[idClaim[kind]]
	if sub != fmt.Sprintf("%s:%d", kind, id) {
		return nil, shape("sub doesn't match " + idClaim[kind])
	}
	p := &Principal{kind: kind, subject: sub, role: role, audience: auds[0], expiresAt: exp, token: token}
	switch kind {
	case core.KindUser:
		p.userID, p.companyID = id, ids["c_id"]
	case core.KindIntegration:
		p.integrationID, p.companyID = id, ids["c_id"]
	case core.KindMicroservice:
		p.microserviceID = id
	}
	return p, nil
}
