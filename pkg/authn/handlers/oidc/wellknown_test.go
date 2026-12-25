package oidc

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/charleshuang3/caddypaw/pkg/authn/testdata"
)

func TestPublicKey(t *testing.T) {
	provider, _, _ := setupTestProvider(t)
	pubPem, err := jwk.Pem(provider.publicKey)
	require.NoError(t, err)
	assert.Equal(t, testdata.PublicKeyPEM, string(pubPem))
}

func TestParseSigningKey(t *testing.T) {
	t.Run("accepts ECDSA P-384", func(t *testing.T) {
		priv, pub, err := parseSigningKey(testdata.PrivateKeyPEM)
		require.NoError(t, err)
		require.NotNil(t, priv)
		require.NotNil(t, pub)

		alg, ok := pub.Algorithm()
		require.True(t, ok)
		assert.Equal(t, jwa.ES384(), alg)

		usage, ok := pub.KeyUsage()
		require.True(t, ok)
		assert.Equal(t, string(jwk.ForSignature), usage)
	})

	t.Run("rejects RSA private key", func(t *testing.T) {
		rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		der, err := x509.MarshalPKCS8PrivateKey(rsaKey)
		require.NoError(t, err)
		rsaPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})

		_, _, err = parseSigningKey(string(rsaPEM))
		require.Error(t, err)
	})

	t.Run("rejects ECDSA P-256 private key", func(t *testing.T) {
		ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		der, err := x509.MarshalPKCS8PrivateKey(ecKey)
		require.NoError(t, err)
		ecPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})

		_, _, err = parseSigningKey(string(ecPEM))
		require.Error(t, err)
	})
}

func TestHandleWellKnownConfig(t *testing.T) {
	_, _, router := setupTestProvider(t)

	req := httptest.NewRequest(http.MethodGet, "/oauth2/.well-known/openid-configuration", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)

	body, err := io.ReadAll(rec.Body)
	require.NoError(t, err)

	got := &wellKnownConfigResponse{}
	err = json.Unmarshal(body, got)
	require.NoError(t, err)

	want := &wellKnownConfigResponse{
		Issuer:                           "http://localhost:8080/oauth2",
		AuthorizationEndpoint:            "http://localhost:8080/oauth2/authorize",
		TokenEndpoint:                    "http://localhost:8080/oauth2/token",
		UserinfoEndpoint:                 "http://localhost:8080/oauth2/userinfo",
		JWKSURI:                          "http://localhost:8080/oauth2/.well-known/jwks.json",
		ResponseTypes:                    []string{"code"}, // only code flow is supported
		GrantTypes:                       []string{"authorization_code", "refresh_token"},
		TokenEndpointAuth:                []string{"client_secret_post", "client_secret_basic"},
		IDTokenSigningAlgValuesSupported: []string{"ES384"},
		Scopes: []string{
			"openid",
			"profile",
			"offline_access",
			"email",
		},
	}
	assert.Equal(t, want, got)
}

func TestHandleWellKnownConfig_GOOIDCNewProvider(t *testing.T) {
	provider, _, router := setupTestProvider(t)

	// Start a test server to serve the JWKS
	ts := httptest.NewServer(router)
	defer ts.Close()

	issuerURL := ts.URL + "/oauth2"
	provider.config.Issuer = ts.URL + "/oauth2"

	ctx := context.Background()
	oidcProvider, err := gooidc.NewProvider(ctx, issuerURL)
	require.NoError(t, err)

	assert.Equal(t, oauth2.Endpoint{
		AuthURL:  issuerURL + "/authorize",
		TokenURL: issuerURL + "/token",
	}, oidcProvider.Endpoint())
}

func TestHandleJWKS(t *testing.T) {
	provider, _, router := setupTestProvider(t)

	tok, err := jwt.NewBuilder().
		Subject("1234567890").
		IssuedAt(time.Now()).
		Claim("name", "John Doe").
		Build()
	require.NoError(t, err)

	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.ES384(), provider.privateKey))
	require.NoError(t, err)

	// Start a test server to serve the JWKS
	ts := httptest.NewServer(router)
	defer ts.Close()

	// Directly assert JWKS JSON key metadata
	resp, err := http.Get(ts.URL + "/oauth2/.well-known/jwks.json")
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	var jwks struct {
		Keys []map[string]any `json:"keys"`
	}
	require.NoError(t, json.Unmarshal(body, &jwks))
	require.Len(t, jwks.Keys, 1)
	key := jwks.Keys[0]
	assert.Equal(t, "EC", key["kty"])
	assert.Equal(t, "P-384", key["crv"])
	assert.Equal(t, "ES384", key["alg"])
	assert.Equal(t, "sig", key["use"])
	assert.NotContains(t, key, "d")

	// Use coreos/go-oidc to fetch the JWKS
	ctx := context.Background()
	keySet := gooidc.NewRemoteKeySet(ctx, ts.URL+"/oauth2/.well-known/jwks.json")

	// Attempt to fetch keys to verify no errors
	keys, err := keySet.VerifySignature(ctx, string(signed))
	assert.NoError(t, err, "Failed to fetch JWKS using coreos/go-oidc")
	assert.NotNil(t, keys, "No keys returned from JWKS endpoint")
}
