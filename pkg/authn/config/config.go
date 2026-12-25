package config

import (
	"fmt"
	"net"
	"os"
	"strings"

	"github.com/goccy/go-yaml"
	"github.com/rs/zerolog/log"

	"github.com/charleshuang3/caddypaw/pkg/authn/gormw"
	middleware "github.com/charleshuang3/caddypaw/pkg/authn/handlers/firewall"
	"github.com/charleshuang3/caddypaw/pkg/authn/handlers/oidc"
)

var (
	logger = log.With().Str("component", "config").Logger()
)

const defaultDashboardRetentionDays = 14

type DashboardConfig struct {
	Enabled       *bool  `yaml:"enabled"`
	RetentionDays uint   `yaml:"retention_days"`
	WebUIDir      string `yaml:"webui_dir"`
}

// IsEnabled reports whether security event persistence and dashboard API are enabled.
func (d *DashboardConfig) IsEnabled() bool {
	return d.Enabled == nil || *d.Enabled
}

func (d *DashboardConfig) applyDefaults() {
	if d.Enabled == nil {
		enabled := true
		d.Enabled = &enabled
	}
	if d.RetentionDays == 0 {
		d.RetentionDays = defaultDashboardRetentionDays
	}
}

type Config struct {
	Port            uint                      `yaml:"port"`
	BanHandlersPort uint                      `yaml:"ban_handlers_port"`
	GinMode         string                    `yaml:"gin_mode"`
	TrustedProxies  []string                  `yaml:"trusted_proxies"`
	OIDC            oidc.OIDCProviderConfig   `yaml:"oidc"`
	DB              gormw.Config              `yaml:"db"`
	Firewall        middleware.FirewallConfig `yaml:"firewall"`
	Dashboard       DashboardConfig           `yaml:"dashboard"`
}

func LoadConfig(path string) *Config {
	cfg := &Config{}

	file, err := os.Open(path)
	if err != nil {
		logger.Fatal().Err(err).Msgf("failed to open config file: %s", path)
	}
	defer func() {
		_ = file.Close()
	}()

	decoder := yaml.NewDecoder(file)
	if err := decoder.Decode(cfg); err != nil {
		logger.Fatal().Err(err).Msg("failed to decode config file")
	}

	if err := cfg.applyEnvOverrides(); err != nil {
		logger.Fatal().Err(err).Msg("failed to apply secret environment overrides")
	}

	cfg.validate()

	return cfg
}

func (c *Config) applyEnvOverrides() error {
	overrides := []struct {
		envKey     string
		fileEnvKey string
		dst        *string
	}{
		{"OIDC_PRIVATE_KEY_PEM", "OIDC_PRIVATE_KEY_PEM_FILE", &c.OIDC.PrivateKeyPEM},
		{"OIDC_OLD_PRIVATE_KEY_PEM", "OIDC_OLD_PRIVATE_KEY_PEM_FILE", &c.OIDC.OldPrivateKeyPEM},
		{"OIDC_SSO_GOOGLE_CLIENT_SECRET", "OIDC_SSO_GOOGLE_CLIENT_SECRET_FILE", &c.OIDC.SSO.Google.ClientSecret},
		{"DB_DSN", "DB_DSN_FILE", &c.DB.DSN},
		{"FIREWALL_PROVIDER_USER", "FIREWALL_PROVIDER_USER_FILE", &c.Firewall.ProviderUser},
		{"FIREWALL_PROVIDER_PASSWORD", "FIREWALL_PROVIDER_PASSWORD_FILE", &c.Firewall.ProviderPassword},
	}

	for _, o := range overrides {
		if err := applySecretEnv(o.envKey, o.fileEnvKey, o.dst); err != nil {
			return err
		}
	}

	return nil
}

// applySecretEnv overrides *dst from envKey if non-empty, otherwise from the
// file path specified by fileEnvKey. Leading and trailing whitespace is trimmed
// while preserving internal newlines (e.g. multiline PEM keys).
func applySecretEnv(envKey, fileEnvKey string, dst *string) error {
	if val, ok := os.LookupEnv(envKey); ok {
		if trimmed := strings.TrimSpace(val); trimmed != "" {
			*dst = trimmed
			return nil
		}
	}

	filePath, ok := os.LookupEnv(fileEnvKey)
	if !ok {
		return nil
	}
	filePath = strings.TrimSpace(filePath)
	if filePath == "" {
		return nil
	}

	data, err := os.ReadFile(filePath)
	if err != nil {
		return fmt.Errorf("reading %s (%s): %w", fileEnvKey, filePath, err)
	}

	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return fmt.Errorf("%s (%s) is empty", fileEnvKey, filePath)
	}

	*dst = trimmed
	return nil
}

// validateTrustedProxies rejects entries that are not a plain IP or CIDR, and
// the catch-all networks. Trusting every proxy makes the client IP spoofable
// through X-Forwarded-For, which feeds the firewall ban logic.
func (c *Config) validateTrustedProxies() {
	for _, proxy := range c.TrustedProxies {
		if strings.Contains(proxy, "/") {
			_, network, err := net.ParseCIDR(proxy)
			if err != nil {
				logger.Fatal().Msgf("TrustedProxies entry %q is not a valid IP or CIDR", proxy)
			}
			if ones, _ := network.Mask.Size(); ones == 0 {
				logger.Fatal().Msgf("TrustedProxies entry %q trusts every address", proxy)
			}
			continue
		}

		if net.ParseIP(proxy) == nil {
			logger.Fatal().Msgf("TrustedProxies entry %q is not a valid IP or CIDR", proxy)
		}
	}
}

func (c *Config) validate() {
	if c.Port == 0 {
		logger.Fatal().Msg("Port is missing")
	}

	if c.BanHandlersPort == 0 {
		logger.Fatal().Msg("BanHandlersPort is missing")
	}

	if c.GinMode == "" {
		logger.Fatal().Msg("GinMode is missing")
	}

	c.validateTrustedProxies()

	c.OIDC.Validate()

	c.Firewall.Validate()

	c.Dashboard.applyDefaults()
}
