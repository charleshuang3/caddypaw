package config

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/goccy/go-yaml"
	"github.com/lestrrat-go/jwx/v3/jwa"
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

func TestLoadFromFile_ActivePublicKeyCompatibility(t *testing.T) {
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

	t.Run("accepts RSA public key as deprecated RS256", func(t *testing.T) {
		rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		der, err := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
		require.NoError(t, err)
		pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})

		conf, err := LoadFromFile(writeConfig(t, string(pubPEM)))
		require.NoError(t, err)
		pub, alg, err := conf.GetPublicKeyAndAlg()
		require.NoError(t, err)
		require.NotNil(t, pub)
		assert.Equal(t, jwa.RS256(), alg)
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

	t.Run("rejects Ed25519 public key", func(t *testing.T) {
		edPub, _, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		der, err := x509.MarshalPKIXPublicKey(edPub)
		require.NoError(t, err)
		pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})

		_, err = LoadFromFile(writeConfig(t, string(pubPEM)))
		require.Error(t, err)
	})

	t.Run("rejects private key", func(t *testing.T) {
		rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		der, err := x509.MarshalPKCS8PrivateKey(rsaKey)
		require.NoError(t, err)
		privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})

		_, err = LoadFromFile(writeConfig(t, string(privPEM)))
		require.Error(t, err)
		assert.ErrorContains(t, err, "not be a private key")
	})
}

func TestLoadFromFile_DeprecatedPublicKeyPEMs(t *testing.T) {
	writeConfig := func(t *testing.T, deprecated []string) string {
		t.Helper()
		data, err := yaml.Marshal(map[string]any{
			"issuer":                     testdata.Issuer,
			"auth_url":                   testdata.AuthURL,
			"token_url":                  testdata.TokenURL,
			"non_oidc_userinfo_url":      testdata.NonOIDCUserInfoURL,
			"firewall_url":               testdata.FirewallURL,
			"public_key_pem":             testdata.PublicKeyPEM,
			"deprecated_public_key_pems": deprecated,
		})
		require.NoError(t, err)
		p := filepath.Join(t.TempDir(), "authn.yaml")
		require.NoError(t, os.WriteFile(p, data, 0o600))
		return p
	}

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	rsaDER, err := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	require.NoError(t, err)
	rsaPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: rsaDER}))

	ecP384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	ecDER, err := x509.MarshalPKIXPublicKey(&ecP384Key.PublicKey)
	require.NoError(t, err)
	ecPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: ecDER}))

	t.Run("accepts RSA and P-384 deprecated keys", func(t *testing.T) {
		conf, err := LoadFromFile(writeConfig(t, []string{rsaPEM, ecPEM}))
		require.NoError(t, err)
		keys, err := conf.GetDeprecatedPublicKeys()
		require.NoError(t, err)
		require.Len(t, keys, 2)
		assert.Len(t, keys[0].Algs, 3)
		assert.Len(t, keys[1].Algs, 1)
	})

	t.Run("rejects empty entry", func(t *testing.T) {
		_, err := LoadFromFile(writeConfig(t, []string{""}))
		require.ErrorContains(t, err, "deprecated_public_key_pems[0]")
	})

	t.Run("rejects invalid PEM", func(t *testing.T) {
		_, err := LoadFromFile(writeConfig(t, []string{"not-a-pem"}))
		require.ErrorContains(t, err, "deprecated_public_key_pems[0]")
	})

	t.Run("rejects unsupported key type", func(t *testing.T) {
		edPub, _, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		edDER, err := x509.MarshalPKIXPublicKey(edPub)
		require.NoError(t, err)
		edPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: edDER}))

		_, err = LoadFromFile(writeConfig(t, []string{edPEM}))
		require.ErrorContains(t, err, "deprecated_public_key_pems[0]")
	})

	t.Run("rejects RSA private key", func(t *testing.T) {
		privDER, err := x509.MarshalPKCS8PrivateKey(rsaKey)
		require.NoError(t, err)
		privPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}))

		_, err = LoadFromFile(writeConfig(t, []string{privPEM}))
		require.ErrorContains(t, err, "deprecated_public_key_pems[0]")
		assert.ErrorContains(t, err, "not a private key")
	})

	t.Run("rejects ECDSA P-384 private key", func(t *testing.T) {
		privDER, err := x509.MarshalPKCS8PrivateKey(ecP384Key)
		require.NoError(t, err)
		privPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}))

		_, err = LoadFromFile(writeConfig(t, []string{privPEM}))
		require.ErrorContains(t, err, "deprecated_public_key_pems[0]")
		assert.ErrorContains(t, err, "not a private key")
	})

	t.Run("rejects current active public key", func(t *testing.T) {
		_, err = LoadFromFile(writeConfig(t, []string{testdata.PublicKeyPEM}))
		require.ErrorContains(t, err, "deprecated_public_key_pems[0]")
		assert.ErrorContains(t, err, "must not match the current active public key")
	})
}
