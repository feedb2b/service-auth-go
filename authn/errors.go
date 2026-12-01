package authn

// Rejection reasons (spec §5.10). Never sent to the client.
const (
	ReasonEmptyBearer      = "empty_bearer"
	ReasonMalformed        = "malformed"
	ReasonUnsupportedAlg   = "unsupported_alg"
	ReasonMissingKid       = "missing_kid"
	ReasonNoKeys           = "no_keys"
	ReasonUnknownKid       = "unknown_kid"
	ReasonInvalidSignature = "invalid_signature"
	ReasonExpired          = "expired"
	ReasonNotYetValid      = "not_yet_valid"
	ReasonInvalidClaims    = "invalid_claims"
	ReasonClaimShape       = "claim_shape"
	ReasonCookieAudience   = "cookie_audience"
)

// Error is a rejected token. Answer it with a generic 401; log Reason, never
// send it to the client.
type Error struct {
	Reason string
	Detail string
}

func (e *Error) Error() string {
	if e.Detail == "" {
		return e.Reason
	}
	return e.Reason + ": " + e.Detail
}

func reject(reason, detail string) *Error { return &Error{Reason: reason, Detail: detail} }
