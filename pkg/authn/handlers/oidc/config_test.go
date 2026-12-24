package oidc

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestResolvePasskeyConfig(t *testing.T) {
	t.Run("derived from domain issuer", func(t *testing.T) {
		cfg := &OIDCProviderConfig{
			Title:  "My Auth",
			Issuer: "https://auth.example.com:8443/oauth2",
		}
		got := cfg.ResolvePasskeyConfig()
		require.NotNil(t, got)
		assert.Equal(t, "auth.example.com", got.RPID)
		assert.Equal(t, "My Auth", got.RPDisplayName)
		assert.Equal(t, []string{"https://auth.example.com:8443"}, got.RPOrigins)
	})

	t.Run("returns nil for IP issuer without override", func(t *testing.T) {
		cfg := &OIDCProviderConfig{
			Title:  "Test Auth",
			Issuer: "http://127.0.0.1:8081/oauth2",
		}
		assert.Nil(t, cfg.ResolvePasskeyConfig())
	})

	t.Run("explicit override works with IP issuer", func(t *testing.T) {
		origins := []string{"https://auth.example.com", "https://login.example.com"}
		cfg := &OIDCProviderConfig{
			Title:  "Test Auth",
			Issuer: "http://127.0.0.1:8081/oauth2",
			Passkey: PasskeyConfig{
				RPID:          "auth.example.com",
				RPDisplayName: "Custom Display",
				RPOrigins:     origins,
			},
		}
		got := cfg.ResolvePasskeyConfig()
		require.NotNil(t, got)
		assert.Equal(t, "auth.example.com", got.RPID)
		assert.Equal(t, "Custom Display", got.RPDisplayName)
		assert.Equal(t, origins, got.RPOrigins)

		// Ensure RPOrigins is a copy.
		origins[0] = "https://mutated.example.com"
		assert.Equal(t, "https://auth.example.com", got.RPOrigins[0])
	})

	t.Run("returns nil for empty issuer without override", func(t *testing.T) {
		cfg := &OIDCProviderConfig{
			Title: "Test Auth",
		}
		assert.Nil(t, cfg.ResolvePasskeyConfig())
	})

	t.Run("returns nil for IPv6 issuer without override", func(t *testing.T) {
		cfg := &OIDCProviderConfig{
			Title:  "Test Auth",
			Issuer: "http://[::1]:8081/oauth2",
		}
		assert.Nil(t, cfg.ResolvePasskeyConfig())
	})

	t.Run("explicit RPID with derived RPOrigins and fallback RPDisplayName", func(t *testing.T) {
		cfg := &OIDCProviderConfig{
			Title:  "Fallback Title",
			Issuer: "https://auth.example.com:8443/oauth2",
			Passkey: PasskeyConfig{
				RPID: "example.com",
			},
		}
		got := cfg.ResolvePasskeyConfig()
		require.NotNil(t, got)
		assert.Equal(t, "example.com", got.RPID)
		assert.Equal(t, "Fallback Title", got.RPDisplayName)
		assert.Equal(t, []string{"https://auth.example.com:8443"}, got.RPOrigins)
	})

	t.Run("uppercase domain issuer is lowercased in derived RPID", func(t *testing.T) {
		cfg := &OIDCProviderConfig{
			Title:  "My Auth",
			Issuer: "https://Auth.Example.COM/oauth2",
		}
		got := cfg.ResolvePasskeyConfig()
		require.NotNil(t, got)
		assert.Equal(t, "auth.example.com", got.RPID)
	})

	t.Run("explicit uppercase RPID is lowercased", func(t *testing.T) {
		cfg := &OIDCProviderConfig{
			Title:  "My Auth",
			Issuer: "https://auth.example.com/oauth2",
			Passkey: PasskeyConfig{
				RPID: "Auth.Example.COM",
			},
		}
		got := cfg.ResolvePasskeyConfig()
		require.NotNil(t, got)
		assert.Equal(t, "auth.example.com", got.RPID)
	})

	t.Run("returns nil for single-label hostname issuer without override", func(t *testing.T) {
		cfg := &OIDCProviderConfig{
			Title:  "Test Auth",
			Issuer: "http://authn:8080/oauth2",
		}
		assert.Nil(t, cfg.ResolvePasskeyConfig())
	})

	t.Run("returns nil for underscore hostname issuer without override", func(t *testing.T) {
		cfg := &OIDCProviderConfig{
			Title:  "Test Auth",
			Issuer: "http://auth_n:8080/oauth2",
		}
		assert.Nil(t, cfg.ResolvePasskeyConfig())
	})

	t.Run("returns nil for numeric TLD issuer without override", func(t *testing.T) {
		cfg := &OIDCProviderConfig{
			Title:  "Test Auth",
			Issuer: "http://my.host.123/oauth2",
		}
		assert.Nil(t, cfg.ResolvePasskeyConfig())
	})

	t.Run("returns nil for malformed issuer URL without override", func(t *testing.T) {
		cfg := &OIDCProviderConfig{
			Title:  "Test Auth",
			Issuer: "http://[::1:8080/oauth2",
		}
		assert.Nil(t, cfg.ResolvePasskeyConfig())
	})

	t.Run("localhost issuer is allowed", func(t *testing.T) {
		cfg := &OIDCProviderConfig{
			Title:  "Local Auth",
			Issuer: "http://localhost:8080/oauth2",
		}
		got := cfg.ResolvePasskeyConfig()
		require.NotNil(t, got)
		assert.Equal(t, "localhost", got.RPID)
		assert.Equal(t, "Local Auth", got.RPDisplayName)
		assert.Equal(t, []string{"http://localhost:8080"}, got.RPOrigins)
	})
}
