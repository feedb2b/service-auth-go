package servicetoken

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"

	"github.com/feedb2b/service-auth-go/internal/core"
)

const (
	MaxRetry                  = 10
	MinRefreshIntervalSeconds = 60
)

// Config of the service-token component (spec §3.2).
type Config struct {
	Env          string // NODE_ENV. Required.
	AuthURL      string // AUTH_SERVICE_URL. Required (placeholder fine locally).
	ClientID     string // CLIENT_ID. Required.
	ClientSecret string // CLIENT_SECRET. Required. Never logged.
	// ShadowToken (SHADOW_TOKEN): local only; any string becomes the token.
	ShadowToken string
	// Retry (RETRY): extra attempts for the startup and manual fetch, 0..10.
	Retry *int
	// RefreshIntervalSeconds (TOKEN_REFRESH_INTERVAL_SECONDS): optional
	// override of the 95% rule, ≥ 60, checked against every token.
	RefreshIntervalSeconds *int
	Logger                 *slog.Logger
	// OnFatal runs when the token expires without a refresh (cluster). Default:
	// log and os.Exit(1), so the pod restarts.
	OnFatal func(error)
}

// LogValue hides the secrets when the config is logged.
func (c Config) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("env", c.Env), slog.String("authUrl", c.AuthURL),
		slog.String("clientId", c.ClientID), slog.String("clientSecret", "[redacted]"),
	)
}

// ConfigFromEnv reads NODE_ENV, AUTH_SERVICE_URL, CLIENT_ID, CLIENT_SECRET,
// SHADOW_TOKEN, RETRY and TOKEN_REFRESH_INTERVAL_SECONDS. REQUEST_INTERVAL
// (removed) is an error that names its replacement.
func ConfigFromEnv() (Config, error) {
	if os.Getenv("REQUEST_INTERVAL") != "" {
		return Config{}, errors.New("REQUEST_INTERVAL was replaced by TOKEN_REFRESH_INTERVAL_SECONDS")
	}
	cfg := Config{
		Env:          os.Getenv("NODE_ENV"),
		AuthURL:      os.Getenv("AUTH_SERVICE_URL"),
		ClientID:     os.Getenv("CLIENT_ID"),
		ClientSecret: os.Getenv("CLIENT_SECRET"),
		ShadowToken:  os.Getenv("SHADOW_TOKEN"),
	}
	var err error
	if cfg.Retry, err = core.ParseInt("RETRY", os.Getenv("RETRY")); err != nil {
		return Config{}, err
	}
	if cfg.RefreshIntervalSeconds, err = core.ParseInt("TOKEN_REFRESH_INTERVAL_SECONDS", os.Getenv("TOKEN_REFRESH_INTERVAL_SECONDS")); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

type settings struct {
	mode     core.Mode
	authURL  string
	clientID string
	secret   string
	shadow   string
	retry    int
	override int // 0 = not set
	logger   *slog.Logger
	onFatal  func(error)
}

func (c Config) settings() (settings, error) {
	var missing []string
	for _, f := range []struct{ name, value string }{
		{"Env", c.Env}, {"AuthURL", c.AuthURL}, {"ClientID", c.ClientID}, {"ClientSecret", c.ClientSecret},
	} {
		if strings.TrimSpace(f.value) == "" {
			missing = append(missing, f.name)
		}
	}
	if len(missing) > 0 {
		return settings{}, fmt.Errorf("servicetoken requires %s", strings.Join(missing, ", "))
	}
	s := settings{
		mode:     core.ModeOf(core.NormalizeEnv(c.Env)),
		authURL:  strings.TrimRight(strings.TrimSpace(c.AuthURL), "/"),
		clientID: strings.TrimSpace(c.ClientID),
		secret:   strings.TrimSpace(c.ClientSecret),
		shadow:   strings.TrimSpace(c.ShadowToken),
		logger:   core.Logger(c.Logger),
		onFatal:  c.OnFatal,
	}
	if s.onFatal == nil {
		logger := s.logger
		s.onFatal = func(err error) {
			logger.Error(err.Error())
			os.Exit(1)
		}
	}
	if c.Retry != nil {
		s.retry = *c.Retry
		if s.retry < 0 {
			s.logger.Warn(fmt.Sprintf("RETRY %d is below 0. Using 0.", s.retry))
			s.retry = 0
		} else if s.retry > MaxRetry {
			s.logger.Warn(fmt.Sprintf("RETRY %d is above %d. Using %d.", s.retry, MaxRetry, MaxRetry))
			s.retry = MaxRetry
		}
	}
	if v := c.RefreshIntervalSeconds; v != nil {
		if *v < MinRefreshIntervalSeconds {
			return settings{}, fmt.Errorf("servicetoken RefreshIntervalSeconds must be at least %d", MinRefreshIntervalSeconds)
		}
		if s.mode == core.Local {
			s.logger.Warn("TOKEN_REFRESH_INTERVAL_SECONDS is ignored locally: local mode never schedules refreshes")
		} else {
			s.override = *v
		}
	}
	if s.shadow != "" && s.mode == core.Cluster {
		s.logger.Warn("SHADOW_TOKEN is ignored outside local mode")
		s.shadow = ""
	}
	return s, nil
}

// refreshPoint: the override when 60 ≤ v ≤ expiresIn − 60, else 95%.
func refreshPoint(expiresIn float64, override int) (seconds int, rejected bool) {
	fallback := int(expiresIn * 0.95)
	if fallback < 1 {
		fallback = 1
	}
	if override == 0 {
		return fallback, false
	}
	if float64(override) >= MinRefreshIntervalSeconds && float64(override) <= expiresIn-60 {
		return override, false
	}
	return fallback, true
}
