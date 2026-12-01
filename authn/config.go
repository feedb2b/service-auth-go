package authn

import (
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/feedb2b/service-auth-go/internal/core"
)

const (
	DefaultJWKSRefreshSeconds = 600
	MinJWKSRefreshSeconds     = 300
	MaxJWKSRefreshSeconds     = 86400
)

// Config of the authentication component (spec §3.3).
type Config struct {
	// Env is NODE_ENV: "local" = laptop, anything else = cluster. Required.
	Env string
	// JWTIssuer is compared exactly with the token's iss. Required.
	JWTIssuer string
	// JWKSURL is http(s)://… (fetched) or a path / file://… (local only). Required.
	JWKSURL string
	// JWKSRefreshSeconds: optional, default 600, 300..86400 (else an error log
	// and 600). Only for http(s) sources.
	JWKSRefreshSeconds *int
	// Audiences accepted. Default: all three.
	Audiences []string
	// Logger for the component; default slog.Default().
	Logger *slog.Logger
}

// ConfigFromEnv reads NODE_ENV, JWT_ISSUER, JWKS_URL and
// JWKS_REFRESH_INTERVAL_SECONDS. A non-numeric refresh interval is reported
// later (error log + default), as the spec says.
func ConfigFromEnv() Config {
	cfg := Config{
		Env:       os.Getenv("NODE_ENV"),
		JWTIssuer: os.Getenv("JWT_ISSUER"),
		JWKSURL:   os.Getenv("JWKS_URL"),
	}
	if raw := os.Getenv("JWKS_REFRESH_INTERVAL_SECONDS"); strings.TrimSpace(raw) != "" {
		if v, err := core.ParseInt("JWKS_REFRESH_INTERVAL_SECONDS", raw); err == nil {
			cfg.JWKSRefreshSeconds = v
		} else {
			invalid := -1
			cfg.JWKSRefreshSeconds = &invalid
		}
	}
	return cfg
}

type keySource struct {
	remote bool
	url    string
	path   string
}

func (s keySource) String() string {
	if s.remote {
		return "url " + s.url
	}
	return "file " + s.path
}

type settings struct {
	mode      core.Mode
	issuer    string
	source    keySource
	refresh   int
	audiences []string
	logger    *slog.Logger
}

var schemePattern = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*://`)

func (c Config) settings(cwd string) (settings, error) {
	var missing []string
	for _, f := range []struct{ name, value string }{
		{"Env", c.Env}, {"JWTIssuer", c.JWTIssuer}, {"JWKSURL", c.JWKSURL},
	} {
		if strings.TrimSpace(f.value) == "" {
			missing = append(missing, f.name)
		}
	}
	if len(missing) > 0 {
		return settings{}, fmt.Errorf("authn requires %s", strings.Join(missing, ", "))
	}
	s := settings{
		mode:   core.ModeOf(core.NormalizeEnv(c.Env)),
		issuer: strings.TrimSpace(c.JWTIssuer),
		logger: core.Logger(c.Logger),
	}

	raw := strings.TrimSpace(c.JWKSURL)
	lower := strings.ToLower(raw)
	switch {
	case strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://"):
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return settings{}, fmt.Errorf("authn JWKSURL is not a valid URL")
		}
		s.source = keySource{remote: true, url: u.String()}
	case strings.HasPrefix(lower, "file://"):
		u, err := url.Parse(raw)
		if err != nil || u.Path == "" {
			return settings{}, fmt.Errorf("authn JWKSURL is not a valid file URL")
		}
		s.source = keySource{path: filepath.FromSlash(u.Path)}
	case schemePattern.MatchString(raw):
		return settings{}, fmt.Errorf("authn JWKSURL must be http(s)://, file:// or a path")
	default:
		path := raw
		if !filepath.IsAbs(path) {
			path = filepath.Join(cwd, path)
		}
		s.source = keySource{path: path}
	}
	if !s.source.remote && s.mode == core.Cluster {
		return settings{}, fmt.Errorf("authn JWKSURL points to a file, which is allowed only locally; in a cluster keys must come from auth-v2 over http(s)")
	}

	s.refresh = DefaultJWKSRefreshSeconds
	if v := c.JWKSRefreshSeconds; v != nil {
		switch {
		case !s.source.remote:
			s.logger.Warn("JWKS_REFRESH_INTERVAL_SECONDS is ignored for a key file: a file is not polled")
		case *v < MinJWKSRefreshSeconds || *v > MaxJWKSRefreshSeconds:
			s.logger.Error(fmt.Sprintf("JWKS_REFRESH_INTERVAL_SECONDS is not a number in %d..%d; using %ds",
				MinJWKSRefreshSeconds, MaxJWKSRefreshSeconds, DefaultJWKSRefreshSeconds))
		default:
			s.refresh = *v
		}
	}

	if c.Audiences == nil {
		s.audiences = slices.Clone(core.Audiences)
	} else {
		if len(c.Audiences) == 0 {
			return settings{}, fmt.Errorf("authn Audiences must not be empty")
		}
		for _, a := range c.Audiences {
			if !slices.Contains(core.Audiences, a) {
				return settings{}, fmt.Errorf("authn Audiences has an unknown value %q", a)
			}
			if !slices.Contains(s.audiences, a) {
				s.audiences = append(s.audiences, a)
			}
		}
	}
	return s, nil
}
