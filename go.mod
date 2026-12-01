module github.com/feedb2b/service-auth-go

// The oldest Go this module supports. 1.23 is needed for http.Request.Pattern
// (the fail-closed route check). Newer toolchains build it unchanged.
go 1.23

require github.com/golang-jwt/jwt/v5 v5.3.1
