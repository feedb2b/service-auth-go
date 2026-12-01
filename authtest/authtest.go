// Package authtest creates throwaway RS256 keys and tokens shaped like
// auth-v2's, for services' own tests. Never use it outside tests.
//
//	signer := authtest.NewSigner("urn:feedb2b:auth:test")
//	os.WriteFile(jwksPath, signer.JWKS(), 0o600)  // authn.Config{JWKSURL: jwksPath, Env: "local", ...}
//	token := signer.Sign(authtest.User(12, 5, "client"))
package authtest

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Signer holds one test keypair.
type Signer struct {
	Issuer string
	Kid    string
	key    *rsa.PrivateKey
}

// NewSigner generates a 2048-bit key. kid is optional.
func NewSigner(issuer string, kid ...string) *Signer {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	k := fmt.Sprintf("test-%d", time.Now().UnixNano())
	if len(kid) > 0 && kid[0] != "" {
		k = kid[0]
	}
	return &Signer{Issuer: issuer, Kid: k, key: key}
}

// JWKS is the public key as a JWKS document, as auth-v2 serves it.
func (s *Signer) JWKS() []byte {
	e := big.NewInt(int64(s.key.PublicKey.E)).Bytes()
	doc := map[string]any{"keys": []map[string]any{{
		"kty": "RSA", "kid": s.Kid, "alg": "RS256", "use": "sig",
		"n": base64.RawURLEncoding.EncodeToString(s.key.PublicKey.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(e),
	}}}
	raw, _ := json.Marshal(doc)
	return raw
}

// Claims are a token's claims; build them with User, Integration or Microservice.
type Claims map[string]any

// User is a dashboard user token (role: admin, client_admin or client).
func User(userID, companyID int64, role string) Claims {
	return Claims{"sub": fmt.Sprintf("user:%d", userID), "aud": "dashboard-api", "u_id": userID, "c_id": companyID, "role": role}
}

// Integration is an integration token.
func Integration(integrationID, companyID int64) Claims {
	return Claims{"sub": fmt.Sprintf("integration:%d", integrationID), "aud": "integration-api", "int_id": integrationID, "c_id": companyID, "role": "integration"}
}

// Microservice is a microservice token.
func Microservice(microserviceID int64) Claims {
	return Claims{"sub": fmt.Sprintf("microservice:%d", microserviceID), "aud": "microservice", "ms_id": microserviceID, "role": "microservice"}
}

// With sets (or, with nil, removes) claims.
func (c Claims) With(extra map[string]any) Claims {
	out := Claims{}
	for k, v := range c {
		out[k] = v
	}
	for k, v := range extra {
		if v == nil {
			delete(out, k)
		} else {
			out[k] = v
		}
	}
	return out
}

// Sign signs claims valid for an hour (iss, iat, exp added unless given).
func (s *Signer) Sign(c Claims) string { return s.SignFor(c, time.Hour) }

// SignFor signs claims expiring after ttl (negative = already expired).
func (s *Signer) SignFor(c Claims, ttl time.Duration) string {
	now := time.Now()
	mc := jwt.MapClaims{"iss": s.Issuer, "iat": now.Unix(), "exp": now.Add(ttl).Unix()}
	for k, v := range c {
		if v == nil {
			delete(mc, k)
		} else {
			mc[k] = v
		}
	}
	t := jwt.NewWithClaims(jwt.SigningMethodRS256, mc)
	t.Header["kid"] = s.Kid
	signed, err := t.SignedString(s.key)
	if err != nil {
		panic(err)
	}
	return signed
}
