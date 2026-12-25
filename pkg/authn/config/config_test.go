package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/goccy/go-yaml"
	"github.com/stretchr/testify/assert"

	"github.com/charleshuang3/caddypaw/pkg/authn/gormw"
	middleware "github.com/charleshuang3/caddypaw/pkg/authn/handlers/firewall"
	"github.com/charleshuang3/caddypaw/pkg/authn/handlers/oidc"
	"github.com/charleshuang3/caddypaw/pkg/authn/testdata"
)

func TestLoadConfigSuccess(t *testing.T) {
	// Create a temporary directory
	tmpDir := t.TempDir()

	// Create a temporary config file path
	tmpConfigFile := filepath.Join(tmpDir, "config.yaml")

	// Sample valid configuration data
	sampleConfig := &Config{
		Port:            8080,
		BanHandlersPort: 8081,
		GinMode:         "debug",
		TrustedProxies:  []string{"172.20.0.2", "203.0.113.0/24"},
		OIDC: oidc.OIDCProviderConfig{
			Title:         "Test OIDC Provider",
			PrivateKeyPEM: "testprivatekeypem",
			Issuer:        "http://localhost:8080",
			SSO: oidc.SSOConfig{
				Google: oidc.GoogleLogin{
					ClientID:     "testclientid",
					ClientSecret: "testclientsecret",
					RedirectURI:  "http://localhost:8080/callback",
				},
			},
		},
		DB: gormw.Config{
			DSN:                  "testdsn",
			DisableAutomaticPing: false,
			MaxOpenConns:         10,
			MaxIdleConns:         5,
			LogLevel:             2, // gormlog.Error
		},
		Firewall: middleware.FirewallConfig{
			Provider:         "ros",
			ProviderIP:       "192.168.1.1",
			ProviderUser:     "admin",
			ProviderPassword: "password",
			ListUUID:         "12345",
			Whitelist:        []string{"192.168.1.1", "192.168.1.2"},
			BanMinutes:       10,
			Forgivable: middleware.ForgivableError{
				DurationInMinute: 10,
				Count:            3,
			},

			CityDBFile:        "/path/to/city.mmdb",
			UpdatedCityDBFile: "/path/to/updated_city.mmdb",
			ASNDBFile:         "/path/to/asn.mmdb",
			UpdatedASNDBFile:  "/path/to/updated_asn.mmdb",

			GoogleKeyFile:   "/path/to/key.json",
			GoogleProjectID: "project-id",
		},
	}

	// Marshal the sample config to YAML
	configData, err := yaml.Marshal(&sampleConfig)
	assert.NoError(t, err)

	// Write the YAML data to the temporary file
	err = os.WriteFile(tmpConfigFile, configData, 0644)
	assert.NoError(t, err)

	// Load the config from the temporary file
	loadedConfig := LoadConfig(tmpConfigFile)

	// Assert that the loaded config matches the sample config
	assert.NotNil(t, loadedConfig)
	enabled := true
	sampleConfig.Dashboard = DashboardConfig{
		Enabled:       &enabled,
		RetentionDays: defaultDashboardRetentionDays,
	}
	assert.Equal(t, sampleConfig, loadedConfig)
}

func TestDashboardConfigDefaultsAndOverride(t *testing.T) {
	tmpDir := t.TempDir()
	tmpConfigFile := filepath.Join(tmpDir, "config.yaml")

	disabled := false
	sampleConfig := &Config{
		Port:            8080,
		BanHandlersPort: 8081,
		GinMode:         "debug",
		OIDC: oidc.OIDCProviderConfig{
			Title:         "Test OIDC Provider",
			PrivateKeyPEM: "testprivatekeypem",
			Issuer:        "http://localhost:8080",
			SSO: oidc.SSOConfig{
				Google: oidc.GoogleLogin{
					ClientID:     "testclientid",
					ClientSecret: "testclientsecret",
					RedirectURI:  "http://localhost:8080/callback",
				},
			},
		},
		Firewall: middleware.FirewallConfig{
			Provider:          "none",
			CityDBFile:        "/path/to/city.mmdb",
			UpdatedCityDBFile: "/path/to/updated_city.mmdb",
			ASNDBFile:         "/path/to/asn.mmdb",
			UpdatedASNDBFile:  "/path/to/updated_asn.mmdb",
		},
		Dashboard: DashboardConfig{
			Enabled:       &disabled,
			RetentionDays: 30,
			WebUIDir:      "/srv/webui",
		},
	}

	configData, err := yaml.Marshal(&sampleConfig)
	assert.NoError(t, err)
	assert.NoError(t, os.WriteFile(tmpConfigFile, configData, 0644))

	loaded := LoadConfig(tmpConfigFile)
	assert.False(t, loaded.Dashboard.IsEnabled())
	assert.Equal(t, uint(30), loaded.Dashboard.RetentionDays)
	assert.Equal(t, "/srv/webui", loaded.Dashboard.WebUIDir)

	var nilCfg DashboardConfig
	assert.True(t, nilCfg.IsEnabled())
}

func TestLoadConfigSecretFileOverrides(t *testing.T) {
	tmpDir := t.TempDir()

	multilinePEM := "-----BEGIN RSA PRIVATE KEY-----\nline1\nline2\n-----END RSA PRIVATE KEY-----"
	writeSecret := func(name, content string) string {
		p := filepath.Join(tmpDir, name)
		assert.NoError(t, os.WriteFile(p, []byte(content), 0600))
		return p
	}

	t.Setenv("OIDC_PRIVATE_KEY_PEM_FILE", writeSecret("private_key.pem", "\n  "+multilinePEM+"\n\n"))
	oldKeyPEM := strings.TrimSpace(testdata.PrivateKeyPEM)
	t.Setenv("OIDC_OLD_PRIVATE_KEY_PEM_FILE", writeSecret("old_private_key.pem", "\n  "+oldKeyPEM+"\n\n"))
	t.Setenv("OIDC_SSO_GOOGLE_CLIENT_SECRET_FILE", writeSecret("google_secret", "  google-secret-value\n"))
	t.Setenv("DB_DSN_FILE", writeSecret("db_dsn", "postgres://user:pass@db:5432/app\n"))
	t.Setenv("FIREWALL_PROVIDER_USER_FILE", writeSecret("fw_user", "fw-admin\r\n"))
	t.Setenv("FIREWALL_PROVIDER_PASSWORD_FILE", writeSecret("fw_pass", "  fw-secret  \n"))

	// Config omits all secret fields; validation must pass after env overrides.
	sampleConfig := &Config{
		Port:            8080,
		BanHandlersPort: 8081,
		GinMode:         "debug",
		OIDC: oidc.OIDCProviderConfig{
			Title:  "Test OIDC Provider",
			Issuer: "http://localhost:8080",
			SSO: oidc.SSOConfig{
				Google: oidc.GoogleLogin{
					ClientID:    "testclientid",
					RedirectURI: "http://localhost:8080/callback",
				},
			},
		},
		Firewall: middleware.FirewallConfig{
			Provider:          "ros",
			ProviderIP:        "192.168.1.1",
			CityDBFile:        "/path/to/city.mmdb",
			UpdatedCityDBFile: "/path/to/updated_city.mmdb",
			ASNDBFile:         "/path/to/asn.mmdb",
			UpdatedASNDBFile:  "/path/to/updated_asn.mmdb",
		},
	}

	configData, err := yaml.Marshal(&sampleConfig)
	assert.NoError(t, err)
	tmpConfigFile := filepath.Join(tmpDir, "config.yaml")
	assert.NoError(t, os.WriteFile(tmpConfigFile, configData, 0644))

	loaded := LoadConfig(tmpConfigFile)
	assert.Equal(t, multilinePEM, loaded.OIDC.PrivateKeyPEM)
	assert.Equal(t, oldKeyPEM, loaded.OIDC.OldPrivateKeyPEM)
	assert.Equal(t, "google-secret-value", loaded.OIDC.SSO.Google.ClientSecret)
	assert.Equal(t, "postgres://user:pass@db:5432/app", loaded.DB.DSN)
	assert.Equal(t, "fw-admin", loaded.Firewall.ProviderUser)
	assert.Equal(t, "fw-secret", loaded.Firewall.ProviderPassword)
}

func TestApplyEnvOverridesDirectPrecedenceAndErrors(t *testing.T) {
	t.Run("direct env overrides *_FILE without reading file", func(t *testing.T) {
		cfg := &Config{}
		t.Setenv("OIDC_PRIVATE_KEY_PEM", "  direct-key\n")
		t.Setenv("OIDC_PRIVATE_KEY_PEM_FILE", "/nonexistent/path/to/key.pem")
		t.Setenv("OIDC_OLD_PRIVATE_KEY_PEM", "  direct-old-key\n")
		t.Setenv("OIDC_OLD_PRIVATE_KEY_PEM_FILE", "/nonexistent/path/to/old-key.pem")
		t.Setenv("OIDC_SSO_GOOGLE_CLIENT_SECRET", "direct-secret")
		t.Setenv("OIDC_SSO_GOOGLE_CLIENT_SECRET_FILE", "/nonexistent/path/to/secret")
		t.Setenv("DB_DSN", "direct-dsn")
		t.Setenv("DB_DSN_FILE", "/nonexistent/path/to/dsn")
		t.Setenv("FIREWALL_PROVIDER_USER", "direct-user")
		t.Setenv("FIREWALL_PROVIDER_USER_FILE", "/nonexistent/path/to/user")
		t.Setenv("FIREWALL_PROVIDER_PASSWORD", "direct-pass")
		t.Setenv("FIREWALL_PROVIDER_PASSWORD_FILE", "/nonexistent/path/to/pass")

		assert.NoError(t, cfg.applyEnvOverrides())
		assert.Equal(t, "direct-key", cfg.OIDC.PrivateKeyPEM)
		assert.Equal(t, "direct-old-key", cfg.OIDC.OldPrivateKeyPEM)
		assert.Equal(t, "direct-secret", cfg.OIDC.SSO.Google.ClientSecret)
		assert.Equal(t, "direct-dsn", cfg.DB.DSN)
		assert.Equal(t, "direct-user", cfg.Firewall.ProviderUser)
		assert.Equal(t, "direct-pass", cfg.Firewall.ProviderPassword)
	})

	t.Run("direct env empty falls back to *_FILE", func(t *testing.T) {
		tmpDir := t.TempDir()
		dsnFile := filepath.Join(tmpDir, "dsn")
		assert.NoError(t, os.WriteFile(dsnFile, []byte("from-file\n"), 0600))

		cfg := &Config{}
		t.Setenv("DB_DSN", "   ")
		t.Setenv("DB_DSN_FILE", dsnFile)

		assert.NoError(t, cfg.applyEnvOverrides())
		assert.Equal(t, "from-file", cfg.DB.DSN)
	})

	t.Run("unset env vars preserve YAML values", func(t *testing.T) {
		cfg := &Config{
			DB: gormw.Config{DSN: "yaml-dsn"},
		}
		assert.NoError(t, cfg.applyEnvOverrides())
		assert.Equal(t, "yaml-dsn", cfg.DB.DSN)
	})

	t.Run("missing file returns error", func(t *testing.T) {
		cfg := &Config{}
		missingPath := filepath.Join(t.TempDir(), "does-not-exist")
		t.Setenv("DB_DSN_FILE", missingPath)

		err := cfg.applyEnvOverrides()
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "DB_DSN_FILE")
	})

	t.Run("empty file returns error", func(t *testing.T) {
		tmpDir := t.TempDir()
		emptyFile := filepath.Join(tmpDir, "empty")
		assert.NoError(t, os.WriteFile(emptyFile, []byte(""), 0600))

		cfg := &Config{}
		t.Setenv("OIDC_SSO_GOOGLE_CLIENT_SECRET_FILE", emptyFile)

		err := cfg.applyEnvOverrides()
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "OIDC_SSO_GOOGLE_CLIENT_SECRET_FILE")
		assert.Contains(t, err.Error(), "empty")
	})

	t.Run("whitespace-only file returns error", func(t *testing.T) {
		tmpDir := t.TempDir()
		wsFile := filepath.Join(tmpDir, "whitespace")
		assert.NoError(t, os.WriteFile(wsFile, []byte("  \n\t\r\n "), 0600))

		cfg := &Config{}
		t.Setenv("FIREWALL_PROVIDER_PASSWORD_FILE", wsFile)

		err := cfg.applyEnvOverrides()
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "FIREWALL_PROVIDER_PASSWORD_FILE")
		assert.Contains(t, err.Error(), "empty")
	})
}
