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
		priv, pub, alg, err := parseSigningKey(testdata.PrivateKeyPEM)
		require.NoError(t, err)
		require.NotNil(t, priv)
		require.NotNil(t, pub)
		assert.Equal(t, jwa.ES384(), alg)

		pubAlg, ok := pub.Algorithm()
		require.True(t, ok)
		assert.Equal(t, jwa.ES384(), pubAlg)

		usage, ok := pub.KeyUsage()
		require.True(t, ok)
		assert.Equal(t, string(jwk.ForSignature), usage)
	})

	t.Run("accepts RSA private key as deprecated RS256", func(t *testing.T) {
		rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		der, err := x509.MarshalPKCS8PrivateKey(rsaKey)
		require.NoError(t, err)
		rsaPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})

		priv, pub, alg, err := parseSigningKey(string(rsaPEM))
		require.NoError(t, err)
		require.NotNil(t, priv)
		require.NotNil(t, pub)
		assert.Equal(t, jwa.RS256(), alg)

		pubAlg, ok := pub.Algorithm()
		require.True(t, ok)
		assert.Equal(t, jwa.RS256(), pubAlg)

		usage, ok := pub.KeyUsage()
		require.True(t, ok)
		assert.Equal(t, string(jwk.ForSignature), usage)
	})

	t.Run("rejects ECDSA P-256 private key", func(t *testing.T) {
		ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		der, err := x509.MarshalPKCS8PrivateKey(ecKey)
		require.NoError(t, err)
		ecPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})

		_, _, _, err = parseSigningKey(string(ecPEM))
		require.Error(t, err)
	})

	t.Run("rejects public key passed as signing key", func(t *testing.T) {
		_, _, _, err := parseSigningKey(testdata.PublicKeyPEM)
		require.Error(t, err)
		assert.ErrorContains(t, err, "not a public key")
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

func TestHandleJWKS_IncludesDeprecatedKeys(t *testing.T) {
	provider, _, router := setupTestProvider(t)

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	rsaDER, err := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	require.NoError(t, err)
	rsaPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: rsaDER}))

	dk, err := parseDeprecatedPublicKey(rsaPEM)
	require.NoError(t, err)
	provider.deprecatedPublicKeys = []deprecatedPublicKey{dk}

	ts := httptest.NewServer(router)
	defer ts.Close()

	// Verify openid-configuration lists both ES384 and RS256.
	cfgResp, err := http.Get(ts.URL + "/oauth2/.well-known/openid-configuration")
	require.NoError(t, err)
	defer func() { _ = cfgResp.Body.Close() }()
	require.Equal(t, http.StatusOK, cfgResp.StatusCode)

	var cfg wellKnownConfigResponse
	require.NoError(t, json.NewDecoder(cfgResp.Body).Decode(&cfg))
	assert.Equal(t, []string{"ES384", "RS256"}, cfg.IDTokenSigningAlgValuesSupported)

	// Verify JWKS returns both keys with use=sig, expected alg, and no "d".
	jwksResp, err := http.Get(ts.URL + "/oauth2/.well-known/jwks.json")
	require.NoError(t, err)
	defer func() { _ = jwksResp.Body.Close() }()
	require.Equal(t, http.StatusOK, jwksResp.StatusCode)

	var jwks struct {
		Keys []map[string]any `json:"keys"`
	}
	require.NoError(t, json.NewDecoder(jwksResp.Body).Decode(&jwks))
	require.Len(t, jwks.Keys, 2)

	assert.Equal(t, "EC", jwks.Keys[0]["kty"])
	assert.Equal(t, "P-384", jwks.Keys[0]["crv"])
	assert.Equal(t, "ES384", jwks.Keys[0]["alg"])
	assert.Equal(t, "sig", jwks.Keys[0]["use"])
	assert.NotContains(t, jwks.Keys[0], "d")

	assert.Equal(t, "RSA", jwks.Keys[1]["kty"])
	assert.Equal(t, "RS256", jwks.Keys[1]["alg"])
	assert.Equal(t, "sig", jwks.Keys[1]["use"])
	assert.NotContains(t, jwks.Keys[1], "d")

	// Verify coreos/go-oidc RemoteKeySet verifies both ES384 and RS256 JWTs.
	tok, err := jwt.NewBuilder().
		Subject("1234567890").
		IssuedAt(time.Now()).
		Expiration(time.Now().Add(time.Hour)).
		Build()
	require.NoError(t, err)

	esSigned, err := jwt.Sign(tok, jwt.WithKey(jwa.ES384(), provider.privateKey))
	require.NoError(t, err)

	rsaPrivJWK, err := jwk.Import(rsaKey)
	require.NoError(t, err)
	rsSigned, err := jwt.Sign(tok, jwt.WithKey(jwa.RS256(), rsaPrivJWK))
	require.NoError(t, err)

	ctx := context.Background()
	keySet := gooidc.NewRemoteKeySet(ctx, ts.URL+"/oauth2/.well-known/jwks.json")

	_, err = keySet.VerifySignature(ctx, string(esSigned))
	assert.NoError(t, err, "expected RemoteKeySet to verify ES384 JWT")

	_, err = keySet.VerifySignature(ctx, string(rsSigned))
	assert.NoError(t, err, "expected RemoteKeySet to verify RS256 JWT")
}

func TestParseDeprecatedPublicKeys_Validation(t *testing.T) {
	_, activePub, _, err := parseSigningKey(testdata.PrivateKeyPEM)
	require.NoError(t, err)

	t.Run("rejects RSA private key", func(t *testing.T) {
		rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		der, err := x509.MarshalPKCS8PrivateKey(rsaKey)
		require.NoError(t, err)
		privPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))

		_, err = parseDeprecatedPublicKeys(activePub, []string{privPEM})
		require.ErrorContains(t, err, "deprecated_public_key_pems[0]")
		assert.ErrorContains(t, err, "not a private key")
	})

	t.Run("rejects ECDSA P-384 private key", func(t *testing.T) {
		ecKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		require.NoError(t, err)
		der, err := x509.MarshalPKCS8PrivateKey(ecKey)
		require.NoError(t, err)
		privPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))

		_, err = parseDeprecatedPublicKeys(activePub, []string{privPEM})
		require.ErrorContains(t, err, "deprecated_public_key_pems[0]")
		assert.ErrorContains(t, err, "not a private key")
	})

	t.Run("rejects current active public key", func(t *testing.T) {
		_, err := parseDeprecatedPublicKeys(activePub, []string{testdata.PublicKeyPEM})
		require.ErrorContains(t, err, "deprecated_public_key_pems[0]")
		assert.ErrorContains(t, err, "must not match the current active public key")
	})
}

func TestParseAllDeprecatedPublicKeys(t *testing.T) {
	_, activePub, _, err := parseSigningKey(testdata.PrivateKeyPEM)
	require.NoError(t, err)

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	rsaPrivDER, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	require.NoError(t, err)
	rsaPrivPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: rsaPrivDER}))
	rsaPubDER, err := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	require.NoError(t, err)
	rsaPubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: rsaPubDER}))

	t.Run("rejects old_private_key_pem equal to active key", func(t *testing.T) {
		_, err := parseAllDeprecatedPublicKeys(activePub, testdata.PrivateKeyPEM, nil)
		require.ErrorContains(t, err, "old_private_key_pem")
		assert.ErrorContains(t, err, "must not match the current active public key")
	})

	t.Run("rejects invalid old_private_key_pem", func(t *testing.T) {
		_, err := parseAllDeprecatedPublicKeys(activePub, "not-a-pem", nil)
		require.ErrorContains(t, err, "old_private_key_pem")
	})

	t.Run("rejects non-private old_private_key_pem", func(t *testing.T) {
		_, err := parseAllDeprecatedPublicKeys(activePub, rsaPubPEM, nil)
		require.ErrorContains(t, err, "old_private_key_pem")
		assert.ErrorContains(t, err, "not a public key")
	})

	t.Run("deduplicates when same key is in deprecated_public_key_pems", func(t *testing.T) {
		keys, err := parseAllDeprecatedPublicKeys(activePub, rsaPrivPEM, []string{rsaPubPEM})
		require.NoError(t, err)
		require.Len(t, keys, 1)
	})
}

func TestHandleJWKS_WithOldPrivateKeyPEM(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	rsaPrivDER, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	require.NoError(t, err)
	rsaPrivPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: rsaPrivDER}))

	provider, _, router := setupTestProvider(t)
	cfg := *provider.config
	cfg.OldPrivateKeyPEM = rsaPrivPEM
	newProvider := NewOpenIDProvider(&cfg, provider.db)
	provider.deprecatedPublicKeys = newProvider.deprecatedPublicKeys

	ts := httptest.NewServer(router)
	defer ts.Close()

	cfgResp, err := http.Get(ts.URL + "/oauth2/.well-known/openid-configuration")
	require.NoError(t, err)
	defer func() { _ = cfgResp.Body.Close() }()
	require.Equal(t, http.StatusOK, cfgResp.StatusCode)

	var wellKnown wellKnownConfigResponse
	require.NoError(t, json.NewDecoder(cfgResp.Body).Decode(&wellKnown))
	assert.Equal(t, []string{"ES384", "RS256"}, wellKnown.IDTokenSigningAlgValuesSupported)

	jwksResp, err := http.Get(ts.URL + "/oauth2/.well-known/jwks.json")
	require.NoError(t, err)
	defer func() { _ = jwksResp.Body.Close() }()
	require.Equal(t, http.StatusOK, jwksResp.StatusCode)

	var jwks struct {
		Keys []map[string]any `json:"keys"`
	}
	require.NoError(t, json.NewDecoder(jwksResp.Body).Decode(&jwks))
	require.Len(t, jwks.Keys, 2)

	assert.Equal(t, "EC", jwks.Keys[0]["kty"])
	assert.Equal(t, "P-384", jwks.Keys[0]["crv"])
	assert.Equal(t, "ES384", jwks.Keys[0]["alg"])
	assert.Equal(t, "sig", jwks.Keys[0]["use"])
	assert.NotContains(t, jwks.Keys[0], "d")

	assert.Equal(t, "RSA", jwks.Keys[1]["kty"])
	assert.Equal(t, "RS256", jwks.Keys[1]["alg"])
	assert.Equal(t, "sig", jwks.Keys[1]["use"])
	assert.NotContains(t, jwks.Keys[1], "d")
}
