package core

import (
	"encoding/json"
	"net/http"
)

// WriteJSON writes body as JSON with the given status.
func WriteJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// Unauthorized writes the spec's 401 (§8) with the given challenge.
func Unauthorized(w http.ResponseWriter, challenge string) {
	w.Header().Set("WWW-Authenticate", challenge)
	WriteJSON(w, http.StatusUnauthorized, map[string]any{"statusCode": 401, "message": "Unauthorized"})
}

// Forbidden writes the spec's 403 (§8), naming the permission when there is one.
func Forbidden(w http.ResponseWriter, permission string) {
	body := map[string]any{"statusCode": 403, "message": "Forbidden"}
	if permission != "" {
		body["permission"] = permission
	}
	WriteJSON(w, http.StatusForbidden, body)
}
