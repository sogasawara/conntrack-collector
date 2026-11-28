package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"time"

	"conntrack-collector/internal/auth"
)

// DefaultConfigPath is read when -config is not given, if it exists.
const DefaultConfigPath = "/etc/conntrack-collector/web.json"

// Config holds web server settings loaded from JSON and/or CLI flags. The
// "auth" block has the same shape as the conntrack dashboard's.
type Config struct {
	Listen            string      `json:"listen"`
	TLSCert           string      `json:"tls_cert"`
	TLSReloadInterval string      `json:"tls_reload_interval"`
	Auth              auth.Config `json:"auth"`
}

// DefaultConfig returns the settings used when nothing is configured. No
// login method is set, so the server refuses to start until one is.
func DefaultConfig() Config {
	return Config{
		Listen:            ":8090",
		TLSReloadInterval: "30s",
		Auth: auth.Config{
			Username:   "admin",
			SessionTTL: "24h",
		},
	}
}

// LoadConfig loads configuration from path. If explicit is false and the file
// does not exist, DefaultConfig is returned without error.
func LoadConfig(path string, explicit bool) (Config, error) {
	cfg := DefaultConfig()
	if path == "" {
		return cfg, nil
	}

	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && !explicit {
			return cfg, nil
		}
		return cfg, fmt.Errorf("stat config %s: %w", path, err)
	}

	if info.Mode().Perm()&0o077 != 0 {
		log.Printf("[WARN] Config file %s has permissive mode %04o; consider chmod 600 to protect credentials", path, info.Mode().Perm())
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("read config %s: %w", path, err)
	}

	// Reject unknown keys: a typo in a security-relevant field (e.g. "tls_cert"
	// or an allowlist) should stop startup rather than be silently ignored.
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return cfg, fmt.Errorf("parse config %s: %w", path, err)
	}

	// Fill empty string defaults if omitted in JSON
	def := DefaultConfig()
	if cfg.Listen == "" {
		cfg.Listen = def.Listen
	}
	if cfg.TLSReloadInterval == "" {
		cfg.TLSReloadInterval = def.TLSReloadInterval
	}
	if cfg.Auth.Username == "" {
		cfg.Auth.Username = def.Auth.Username
	}
	if cfg.Auth.SessionTTL == "" {
		cfg.Auth.SessionTTL = def.Auth.SessionTTL
	}

	return cfg, nil
}

// ParseDurationField parses a positive duration string and returns an error with field context.
func ParseDurationField(field, val string) (time.Duration, error) {
	d, err := time.ParseDuration(val)
	if err != nil {
		return 0, fmt.Errorf("invalid %s duration %q: %w", field, val, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("%s duration must be positive, got %s", field, val)
	}
	return d, nil
}
