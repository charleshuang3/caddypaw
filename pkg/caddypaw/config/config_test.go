package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/goccy/go-yaml"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/charleshuang3/caddypaw/pkg/caddypaw/testdata"
)

func TestLoadFromFile(t *testing.T) {
	conf, err := LoadFromFile(testdata.AuthnYAML(t))
	require.NoError(t, err)

	assert.Equal(t, &AuthnConfig{
		Issuer:             testdata.Issuer,
		AuthURL:            testdata.AuthURL,
		TokenURL:           testdata.TokenURL,
		NonOIDCUserInfoURL: testdata.NonOIDCUserInfoURL,
		FirewallURL:        testdata.FirewallURL,
		PublicKeyPEM:       testdata.PublicKeyPEM,
	}, conf)

	assert.NotNil(t, conf.GetPublicKey())
}

func TestLoadFromFile_RejectsNonP384PublicKey(t *testing.T) {
	writeConfig := func(t *testing.T, pubPEM string) string {
		t.Helper()
		data, err := yaml.Marshal(map[string]string{
			"issuer":                testdata.Issuer,
			"auth_url":              testdata.AuthURL,
			"token_url":             testdata.TokenURL,
			"non_oidc_userinfo_url": testdata.NonOIDCUserInfoURL,
			"firewall_url":          testdata.FirewallURL,
			"public_key_pem":        pubPEM,
		})
		require.NoError(t, err)
		p := filepath.Join(t.TempDir(), "authn.yaml")
		require.NoError(t, os.WriteFile(p, data, 0o600))
		return p
	}

	t.Run("rejects RSA public key", func(t *testing.T) {
		rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		der, err := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
		require.NoError(t, err)
		pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})

		_, err = LoadFromFile(writeConfig(t, string(pubPEM)))
		require.Error(t, err)
	})

	t.Run("rejects ECDSA P-256 public key", func(t *testing.T) {
		ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		der, err := x509.MarshalPKIXPublicKey(&ecKey.PublicKey)
		require.NoError(t, err)
		pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})

		_, err = LoadFromFile(writeConfig(t, string(pubPEM)))
		require.Error(t, err)
	})
}
