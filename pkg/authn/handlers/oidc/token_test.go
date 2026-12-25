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
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	"github.com/gin-gonic/gin"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/charleshuang3/caddypaw/pkg/authn/gormw"
	"github.com/charleshuang3/caddypaw/pkg/authn/models"
	"github.com/charleshuang3/caddypaw/pkg/authn/storage"
)

func TestGenAccessToken(t *testing.T) {
	provider, _, router := setupTestProvider(t)

	// Start a test server to serve the JWKS
	ts := httptest.NewServer(router)
	defer ts.Close()

	// Use coreos/go-oidc to fetch the JWKS
	ctx := context.Background()
	keySet := gooidc.NewRemoteKeySet(ctx, ts.URL+"/oauth2/.well-known/jwks.json")

	user := &models.User{
		Username: "testuser",
		Roles:    "user",
	}
	client := &models.Client{
		ClientID:        "testclient",
		AccessTokenTTL:  3600,
		RefreshTokenTTL: 7200,
	}
	scopes := []string{"openid", "profile"}

	token, err := provider.genAccessToken(user, client, scopes)
	require.NoError(t, err, "Expected no error when generating access token")

	// Verify the token using go-oidc
	verifier := gooidc.NewVerifier(provider.config.Issuer, keySet, &gooidc.Config{
		SkipClientIDCheck:    true,
		SupportedSigningAlgs: []string{gooidc.ES384},
	})

	idToken, err := verifier.Verify(ctx, token)
	require.NoError(t, err, "Expected no error when verifying access token")
	assert.NotNil(t, idToken, "Expected non-nil ID token after verification")

	// Verify claims
	var claims struct {
		Roles string `json:"roles"`
		Scope string `json:"scope"`
	}
	err = idToken.Claims(&claims)
	require.NoError(t, err, "Expected no error when extracting claims")

	assert.Equal(t, user.Username, idToken.Subject, "Expected subject to match username")
	assert.Contains(t, idToken.Audience, client.ClientID, "Expected audience to contain client ID")
	assert.Equal(t, user.Roles, claims.Roles, "Expected roles claim to match user roles")
	assert.Equal(t, strings.Join(scopes, " "), claims.Scope, "Expected scope claim to match scopes")
}

func TestGenRefreshToken(t *testing.T) {
	provider, _, router := setupTestProvider(t)

	// Start a test server to serve the JWKS
	ts := httptest.NewServer(router)
	defer ts.Close()

	// Use coreos/go-oidc to fetch the JWKS
	ctx := context.Background()
	keySet := gooidc.NewRemoteKeySet(ctx, ts.URL+"/oauth2/.well-known/jwks.json")
	verifier := gooidc.NewVerifier(provider.config.Issuer, keySet, &gooidc.Config{
		SkipClientIDCheck:    true,
		SupportedSigningAlgs: []string{gooidc.ES384},
	})

	user := &models.User{
		Username: "testuser",
		Roles:    "user",
	}
	client := &models.Client{
		ClientID:        "testclient",
		AccessTokenTTL:  3600,
		RefreshTokenTTL: 7200,
	}
	scopes := []string{"openid", "profile", "offline_access"}

	token, err := provider.genRefreshToken(user, client, scopes)
	require.NoError(t, err, "Expected no error when generating refresh token")

	// Verify the token using go-oidc
	idToken, err := verifier.Verify(ctx, token)
	require.NoError(t, err, "Expected no error when verifying refresh token")
	assert.NotNil(t, idToken, "Expected non-nil ID token after verification")

	// Verify claims
	var claims struct {
		Scope string `json:"scope"`
	}
	err = idToken.Claims(&claims)
	require.NoError(t, err, "Expected no error when extracting claims")

	assert.Equal(t, user.Username, idToken.Subject, "Expected subject to match username")
	assert.Contains(t, idToken.Audience, client.ClientID, "Expected audience to contain client ID")
	assert.Equal(t, strings.Join(scopes, " "), claims.Scope, "Expected scope claim to match scopes")
}

func TestGenIDToken(t *testing.T) {
	provider, _, router := setupTestProvider(t)

	// Start a test server to serve the JWKS
	ts := httptest.NewServer(router)
	defer ts.Close()

	// Use coreos/go-oidc to fetch the JWKS
	ctx := context.Background()
	keySet := gooidc.NewRemoteKeySet(ctx, ts.URL+"/oauth2/.well-known/jwks.json")
	verifier := gooidc.NewVerifier(provider.config.Issuer, keySet, &gooidc.Config{
		SkipClientIDCheck:    true,
		SupportedSigningAlgs: []string{gooidc.ES384},
	})

	user := &models.User{
		Username: "testuser",
		Roles:    "user",
		Email:    "testuser@example.com",
		GoogleID: "google123",
		Picture:  "https://example.com/picture.jpg",
	}
	client := &models.Client{
		ClientID:        "testclient",
		AccessTokenTTL:  3600,
		RefreshTokenTTL: 7200,
	}
	scopes := []string{"openid", "profile", "email"}

	token, err := provider.genIDToken(user, client, scopes, "")
	require.NoError(t, err, "Expected no error when generating ID token")

	// Verify the token using go-oidc
	idToken, err := verifier.Verify(ctx, token)
	require.NoError(t, err, "Expected no error when verifying ID token")
	assert.NotNil(t, idToken, "Expected non-nil ID token after verification")

	// Verify claims
	var claims struct {
		Roles    string `json:"roles"`
		Scope    string `json:"scope"`
		Email    string `json:"email"`
		GoogleID string `json:"google_id"`
		Picture  string `json:"picture"`
	}
	err = idToken.Claims(&claims)
	require.NoError(t, err, "Expected no error when extracting claims")

	assert.Equal(t, user.Username, idToken.Subject, "Expected subject to match username")
	assert.Contains(t, idToken.Audience, client.ClientID, "Expected audience to contain client ID")
	assert.Equal(t, user.Roles, claims.Roles, "Expected roles claim to match user roles")
	assert.Equal(t, strings.Join(scopes, " "), claims.Scope, "Expected scope claim to match scopes")
	assert.Equal(t, user.Email, claims.Email, "Expected email claim to match user email")
	assert.Equal(t, user.GoogleID, claims.GoogleID, "Expected google_id claim to match user Google ID")
	assert.Equal(t, user.Picture, claims.Picture, "Expected picture claim to match user picture")
}

func TestHandleToken_Error(t *testing.T) {
	tests := []struct {
		name           string
		grantType      string
		expectedStatus int
		expectedError  string
	}{
		{
			name:           "Empty grant_type",
			grantType:      "",
			expectedStatus: http.StatusBadRequest,
			expectedError:  "invalid_request",
		},
		{
			name:           "Unsupported grant_type",
			grantType:      "unsupported_grant",
			expectedStatus: http.StatusBadRequest,
			expectedError:  "unsupported_grant_type",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, router := setupTestProvider(t)

			// Create a request with the specified grant_type
			formData := url.Values{
				"grant_type": {tt.grantType},
			}
			req, err := http.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(formData.Encode()))
			require.NoError(t, err)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			assert.Equal(t, tt.expectedStatus, rec.Code, "Expected status %d, got %d. Body: %s", tt.expectedStatus, rec.Code, rec.Body.String())
			assertTokenError(t, rec, tt.expectedError)
		})
	}
}

// assertTokenError verifies the response body is an RFC 6749 §5.2 JSON error
// with the expected error code.
func assertTokenError(t *testing.T, rec *httptest.ResponseRecorder, expectedError string) {
	t.Helper()

	var errResp tokenErrorResponse
	err := json.Unmarshal(rec.Body.Bytes(), &errResp)
	require.NoError(t, err, "Failed to unmarshal error response: %s", rec.Body.String())
	assert.Equal(t, expectedError, errResp.Error, "Expected error %q, got %q", expectedError, errResp.Error)
	assert.NotEmpty(t, errResp.ErrorDescription, "Expected non-empty error_description")
}

func setupTestProviderForTokenRequest(t *testing.T, middlewares ...gin.HandlerFunc) (*OpenIDProvider, *gormw.DB, *gin.Engine) {
	t.Helper()

	provider, db, router := setupTestProvider(t, middlewares...)

	// Pre-create a user for tests
	existingUser := models.User{
		Username: "existinguser",
		Name:     "Existing User",
		Email:    "existing@example.com",
		Picture:  "https://example.com/picture.jpg",
		GoogleID: "google456",
		Roles:    "user",
	}
	err := db.Create(&existingUser).Error
	require.NoError(t, err)

	existingClient := models.Client{
		ClientID:        "existing-client",
		Secret:          "correct-secret",
		AccessTokenTTL:  600,
		RefreshTokenTTL: 24 * 3600,
	}
	err = db.Create(&existingClient).Error
	require.NoError(t, err)

	return provider, db, router
}

func TestHandleTokenAuthorizationCode_Success(t *testing.T) {
	tests := []struct {
		name            string
		scopes          []string
		expectedID      bool
		expectedRefresh bool
	}{
		{
			name:            "openid and profile scopes",
			scopes:          []string{"openid", "profile"},
			expectedID:      true,
			expectedRefresh: false,
		},
		{
			name:            "openid, profile, and offline_access scopes",
			scopes:          []string{"openid", "profile", "offline_access"},
			expectedID:      true,
			expectedRefresh: true,
		},
		{
			name:            "offline_access scope only",
			scopes:          []string{"offline_access"},
			expectedID:      false,
			expectedRefresh: true,
		},
		{
			name:            "no openid or offline_access scopes",
			scopes:          []string{"profile"},
			expectedID:      false,
			expectedRefresh: false,
		},
		{
			name:            "empty scopes",
			scopes:          []string{},
			expectedID:      false,
			expectedRefresh: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			provider, db, router := setupTestProviderForTokenRequest(t)

			// Pre-create an auth code
			authCodeValue := "valid-auth-code-" + strings.Join(tt.scopes, "-")
			provider.authCodeStorage.Set(authCodeValue, &storage.AuthCode{
				ClientID:    "existing-client",
				UserID:      1,
				Scopes:      tt.scopes,
				RedirectURI: "http://localhost/callback",
			})

			formData := url.Values{
				"grant_type":    {"authorization_code"},
				"code":          {authCodeValue},
				"client_id":     {"existing-client"},
				"client_secret": {"correct-secret"},
				"redirect_uri":  {"http://localhost/callback"},
			}

			req, err := http.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(formData.Encode()))
			require.NoError(t, err)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			assert.Equal(t, http.StatusOK, rec.Code, "Expected status %d, got %d. Body: %s", http.StatusOK, rec.Code, rec.Body.String())

			var resp handleTokenResponse
			err = json.Unmarshal(rec.Body.Bytes(), &resp)
			require.NoError(t, err, "Failed to unmarshal response body")

			assert.NotEmpty(t, resp.AccessToken, "Expected non-empty access_token")
			assert.Equal(t, strings.Join(tt.scopes, " "), resp.Scope, "Expected scope to match")
			assert.Equal(t, "Bearer", resp.TokenType, "Expected token_type to be Bearer")
			assert.Greater(t, resp.ExpiresIn, 0, "Expected expires_in to be greater than 0")

			if tt.expectedID {
				assert.NotEmpty(t, resp.IDToken, "Expected non-empty id_token")
			} else {
				assert.Empty(t, resp.IDToken, "Expected empty id_token")
			}

			if tt.expectedRefresh {
				assert.NotEmpty(t, resp.RefreshToken, "Expected non-empty refresh_token")
				// Verify the refresh token was saved in the database
				refreshTokenSign := strings.Split(resp.RefreshToken, ".")[2]
				refreshToken, err := storage.GetRefreshTokenBySign(db, refreshTokenSign)
				require.NoError(t, err, "Expected refresh token to be found in database")
				assert.NotNil(t, refreshToken, "Expected non-nil refresh token from database")
				assert.False(t, refreshToken.Used, "Expected refresh token to not be marked as used initially")
				assert.False(t, refreshToken.Revoked, "Expected refresh token to not be marked as revoked")
			} else {
				assert.Empty(t, resp.RefreshToken, "Expected empty refresh_token")
			}

			// Verify the auth code was removed after use
			_, ok := provider.authCodeStorage.Get(authCodeValue)
			assert.False(t, ok, "Expected auth code to be removed after use")
		})
	}
}

func TestHandleTokenAuthorizationCode_ClientAuthMethods(t *testing.T) {
	tests := []struct {
		name           string
		basicID        string
		basicSecret    string
		formID         string
		formSecret     string
		authCodeClient string
		expectedStatus int
		expectedError  string
		// expectedChallenge is the WWW-Authenticate header the response must
		// carry (RFC 6749 §5.2), empty when none is expected.
		expectedChallenge string
	}{
		{
			name:           "client_secret_basic only",
			basicID:        "existing-client",
			basicSecret:    "correct-secret",
			expectedStatus: http.StatusOK,
		},
		{
			name:           "client_secret_post only",
			formID:         "existing-client",
			formSecret:     "correct-secret",
			expectedStatus: http.StatusOK,
		},
		{
			name:           "basic and post credentials agree",
			basicID:        "existing-client",
			basicSecret:    "correct-secret",
			formID:         "existing-client",
			formSecret:     "correct-secret",
			expectedStatus: http.StatusOK,
		},
		{
			name:           "basic and post credentials conflict",
			basicID:        "existing-client",
			basicSecret:    "correct-secret",
			formID:         "existing-client",
			formSecret:     "wrong-secret",
			expectedStatus: http.StatusBadRequest,
			expectedError:  "invalid_request",
		},
		{
			name:              "basic with wrong secret",
			basicID:           "existing-client",
			basicSecret:       "wrong-secret",
			expectedStatus:    http.StatusUnauthorized,
			expectedError:     "invalid_client",
			expectedChallenge: `Basic realm="oauth2/token", charset="UTF-8"`,
		},
		{
			name:           "post with wrong secret",
			formID:         "existing-client",
			formSecret:     "wrong-secret",
			expectedStatus: http.StatusUnauthorized,
			expectedError:  "invalid_client",
		},
		{
			name:              "basic with client not in database",
			basicID:           "unknown-client",
			basicSecret:       "correct-secret",
			authCodeClient:    "unknown-client",
			expectedStatus:    http.StatusUnauthorized,
			expectedError:     "invalid_client",
			expectedChallenge: `Basic realm="oauth2/token", charset="UTF-8"`,
		},
		{
			name:           "no credentials",
			expectedStatus: http.StatusBadRequest,
			expectedError:  "invalid_request",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			provider, _, router := setupTestProviderForTokenRequest(t)

			authCodeValue := "valid-code"
			authCodeClient := tt.authCodeClient
			if authCodeClient == "" {
				authCodeClient = "existing-client"
			}
			provider.authCodeStorage.Set(authCodeValue, &storage.AuthCode{
				ClientID: authCodeClient,
				UserID:   1,
				Scopes:   []string{"openid"},
			})

			formData := url.Values{
				"grant_type": {"authorization_code"},
				"code":       {authCodeValue},
			}
			if tt.formID != "" {
				formData.Set("client_id", tt.formID)
				formData.Set("client_secret", tt.formSecret)
			}

			req, err := http.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(formData.Encode()))
			require.NoError(t, err)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if tt.basicID != "" {
				req.SetBasicAuth(tt.basicID, tt.basicSecret)
			}

			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			assert.Equal(t, tt.expectedStatus, rec.Code, "Body: %s", rec.Body.String())
			if tt.expectedError != "" {
				assertTokenError(t, rec, tt.expectedError)
				assert.Equal(t, tt.expectedChallenge, rec.Header().Get("WWW-Authenticate"))
				if tt.expectedError == "invalid_client" {
					// The description must not tell whether the client exists.
					var errResp tokenErrorResponse
					require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &errResp))
					assert.Equal(t, "Client authentication failed", errResp.ErrorDescription)
				}
				return
			}

			var resp handleTokenResponse
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
			assert.NotEmpty(t, resp.AccessToken)
		})
	}
}

// TestHandleTokenAuthorizationCode_BasicCredentialSpellings verifies that both
// spellings of client_secret_basic credentials are accepted: the form-urlencoded
// one that RFC 6749 §2.3.1 mandates (golang.org/x/oauth2 sends it) and the raw
// one (curl sends it).
func TestHandleTokenAuthorizationCode_BasicCredentialSpellings(t *testing.T) {
	const (
		clientID     = "client id+1"
		clientSecret = "s3cr3t+="
	)

	tests := []struct {
		name   string
		encode bool
	}{
		{name: "form-urlencoded credentials", encode: true},
		{name: "raw credentials", encode: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			provider, db, router := setupTestProviderForTokenRequest(t)

			require.NoError(t, db.Create(&models.Client{
				ClientID:        clientID,
				Secret:          clientSecret,
				AccessTokenTTL:  600,
				RefreshTokenTTL: 3600,
			}).Error)

			authCodeValue := "spelled-code"
			provider.authCodeStorage.Set(authCodeValue, &storage.AuthCode{
				ClientID: clientID,
				UserID:   1,
				Scopes:   []string{"openid"},
			})

			formData := url.Values{
				"grant_type": {"authorization_code"},
				"code":       {authCodeValue},
			}
			req, err := http.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(formData.Encode()))
			require.NoError(t, err)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

			id, secret := clientID, clientSecret
			if tt.encode {
				id, secret = url.QueryEscape(clientID), url.QueryEscape(clientSecret)
			}
			req.SetBasicAuth(id, secret)

			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			require.Equal(t, http.StatusOK, rec.Code, "Body: %s", rec.Body.String())
			var resp handleTokenResponse
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
			assert.NotEmpty(t, resp.AccessToken)
		})
	}
}

func TestParseClientCredentials(t *testing.T) {
	tests := []struct {
		name             string
		form             url.Values
		basicID          string
		basicSecret      string
		registeredID     string
		registeredSecret string
		wantErr          string
	}{
		{
			name:             "form credentials",
			form:             url.Values{"client_id": {"id"}, "client_secret": {"secret"}},
			registeredID:     "id",
			registeredSecret: "secret",
		},
		{
			name:             "basic credentials as sent",
			basicID:          "id",
			basicSecret:      "s+cret",
			registeredID:     "id",
			registeredSecret: "s+cret",
		},
		{
			name:             "basic credentials form-urlencoded",
			basicID:          "client%20id",
			basicSecret:      "s%2Bcret",
			registeredID:     "client id",
			registeredSecret: "s+cret",
		},
		{
			name:             "basic wins and agrees with form",
			basicID:          "client%20id",
			basicSecret:      "s%2Bcret",
			form:             url.Values{"client_id": {"client id"}, "client_secret": {"s+cret"}},
			registeredID:     "client id",
			registeredSecret: "s+cret",
		},
		{
			name:        "conflicting client id",
			basicID:     "id",
			basicSecret: "secret",
			form:        url.Values{"client_id": {"other"}, "client_secret": {"secret"}},
			wantErr:     "conflicting client credentials",
		},
		{
			name:        "conflicting client secret",
			basicID:     "id",
			basicSecret: "secret",
			form:        url.Values{"client_id": {"id"}, "client_secret": {"other"}},
			wantErr:     "conflicting client credentials",
		},
		{
			name:    "no credentials",
			wantErr: "missing client credentials",
		},
		{
			name:    "form without client_secret",
			form:    url.Values{"client_id": {"id"}},
			wantErr: "missing client_secret",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(tt.form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if tt.basicID != "" {
				req.SetBasicAuth(tt.basicID, tt.basicSecret)
			}
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = req

			credentials, err := parseClientCredentials(c)
			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
				return
			}

			require.NoError(t, err)
			_, ok := credentials.matchClientID(tt.registeredID)
			assert.True(t, ok, "expected %q to be accepted as the client id", tt.registeredID)
			assert.True(t, credentials.secretMatches(tt.registeredSecret), "expected the client secret to match")
		})
	}
}

// TestHandleTokenNonceFlow verifies the nonce is carried from the authorize
// request through AuthState/AuthCode into the id_token.
func TestHandleTokenNonceFlow(t *testing.T) {
	provider, _, router := setupTestProviderForTokenRequest(t)

	// Simulate a successful authorize + login: AuthState carries the nonce,
	// and successfulLogin copies it into the AuthCode.
	state := "nonce-state"
	provider.authStateStorage.Set(state, &storage.AuthState{
		ClientID:    "existing-client",
		RedirectURI: "http://localhost/callback",
		Scopes:      []string{"openid", "profile"},
		Nonce:       "test-nonce-123",
	})

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/user/login", nil)
	authState, ok := provider.authStateStorage.Get(state)
	require.True(t, ok)
	provider.successfulLogin(state, authState, &models.User{ID: 1, Username: "existinguser", Roles: "user"}, c)

	// Extract the code from the redirect.
	loc := w.Header().Get("Location")
	u, err := url.Parse(loc)
	require.NoError(t, err)
	code := u.Query().Get("code")

	// Exchange the code.
	formData := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"client_id":     {"existing-client"},
		"client_secret": {"correct-secret"},
	}
	req, err := http.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(formData.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, "Body: %s", rec.Body.String())

	var resp handleTokenResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	require.NotEmpty(t, resp.IDToken)

	idToken, err := jwt.ParseInsecure([]byte(resp.IDToken))
	require.NoError(t, err)

	var nonce string
	err = idToken.Get("nonce", &nonce)
	require.NoError(t, err, "Expected nonce claim in id_token")
	assert.Equal(t, "test-nonce-123", nonce)
}

// TestGenIDToken_NoNonce ensures no nonce claim when none was provided.
func TestGenIDToken_NoNonce(t *testing.T) {
	provider, _, _ := setupTestProvider(t)

	user := &models.User{Username: "testuser", Roles: "user"}
	client := &models.Client{ClientID: "testclient", AccessTokenTTL: 600, RefreshTokenTTL: 1200}

	token, err := provider.genIDToken(user, client, []string{"openid"}, "")
	require.NoError(t, err)

	idToken, err := jwt.ParseInsecure([]byte(token))
	require.NoError(t, err)

	var nonce string
	err = idToken.Get("nonce", &nonce)
	assert.Error(t, err, "Expected no nonce claim when authNonce is empty")
}

// TestHandleTokenRefreshToken_FirewallReporting verifies that an expired
// refresh token — a normal event that the gateway reacts to by restarting the
// auth flow — is not reported to the firewall, while a tampered token is.
func TestHandleTokenRefreshToken_FirewallReporting(t *testing.T) {
	reports := &firewallReports{}
	provider, _, router := setupTestProviderForTokenRequest(t, reports.middleware())

	expired, err := jwt.NewBuilder().
		Issuer(provider.config.Issuer).
		IssuedAt(time.Now().Add(-time.Hour)).
		Expiration(time.Now().Add(-time.Minute)).
		Audience([]string{"existing-client"}).
		Subject("existinguser").
		Claim("scope", "offline_access").
		Build()
	require.NoError(t, err)
	signed, err := jwt.Sign(expired, jwt.WithKey(jwa.ES384(), provider.privateKey))
	require.NoError(t, err)

	tokenRequest := func(refreshToken string) *httptest.ResponseRecorder {
		t.Helper()

		formData := url.Values{
			"grant_type":    {"refresh_token"},
			"refresh_token": {refreshToken},
			"client_id":     {"existing-client"},
			"client_secret": {"correct-secret"},
		}
		req, err := http.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(formData.Encode()))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}

	rec := tokenRequest(string(signed))
	require.Equal(t, http.StatusUnauthorized, rec.Code, "Body: %s", rec.Body.String())
	assertTokenError(t, rec, "invalid_grant")
	assert.Empty(t, reports.reasons, "an expired refresh token must not be reported to the firewall")

	rec = tokenRequest(string(signed) + "1")
	require.Equal(t, http.StatusBadRequest, rec.Code, "Body: %s", rec.Body.String())
	assertTokenError(t, rec, "invalid_grant")
	require.Len(t, reports.reasons, 1, "a tampered refresh token must be reported to the firewall")
	assert.Contains(t, reports.reasons[0], "signature")
}

func TestHandleTokenRefreshToken_DeprecatedKey(t *testing.T) {
	reports := &firewallReports{}
	provider, db, router := setupTestProviderForTokenRequest(t, reports.middleware())

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	rsaPubDER, err := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	require.NoError(t, err)
	rsaPubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: rsaPubDER}))

	dk, err := parseDeprecatedPublicKey(rsaPubPEM)
	require.NoError(t, err)
	provider.deprecatedPublicKeys = []deprecatedPublicKey{dk}

	privJWK, err := jwk.Import(rsaKey)
	require.NoError(t, err)

	signRSA := func(exp time.Time, scopes string) string {
		t.Helper()
		tok, err := jwt.NewBuilder().
			Issuer(provider.config.Issuer).
			IssuedAt(time.Now().Add(-time.Hour)).
			Expiration(exp).
			Audience([]string{"existing-client"}).
			Subject("existinguser").
			Claim("scope", scopes).
			Build()
		require.NoError(t, err)
		signed, err := jwt.Sign(tok, jwt.WithKey(jwa.RS256(), privJWK))
		require.NoError(t, err)
		return string(signed)
	}

	assertES384 := func(t *testing.T, raw string) {
		t.Helper()
		_, err := jwt.Parse([]byte(raw), jwt.WithKey(jwa.ES384(), provider.publicKey))
		require.NoError(t, err)
	}

	tokenRequest := func(refreshToken string) *httptest.ResponseRecorder {
		t.Helper()
		formData := url.Values{
			"grant_type":    {"refresh_token"},
			"refresh_token": {refreshToken},
			"client_id":     {"existing-client"},
			"client_secret": {"correct-secret"},
		}
		req, err := http.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(formData.Encode()))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}

	t.Run("unexpired deprecated RS256 refresh token silently rotates to ES384", func(t *testing.T) {
		reports.reasons = nil
		oldTok := signRSA(time.Now().Add(time.Hour), "openid profile offline_access")
		sign := strings.Split(oldTok, ".")[2]
		require.NoError(t, storage.AddRefreshToken(db, &models.RefreshToken{
			Sign:      sign,
			UserID:    1,
			ExpiresAt: time.Now().Add(time.Hour),
		}))

		rec := tokenRequest(oldTok)
		require.Equal(t, http.StatusOK, rec.Code, "Body: %s", rec.Body.String())
		assert.Empty(t, reports.reasons)

		var resp handleTokenResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		assertES384(t, resp.AccessToken)
		assertES384(t, resp.IDToken)
		assertES384(t, resp.RefreshToken)
	})

	t.Run("expired deprecated RS256 refresh token returns 401 without firewall report", func(t *testing.T) {
		reports.reasons = nil
		rec := tokenRequest(signRSA(time.Now().Add(-time.Hour), "offline_access"))
		require.Equal(t, http.StatusUnauthorized, rec.Code, "Body: %s", rec.Body.String())
		assertTokenError(t, rec, "invalid_grant")
		assert.Empty(t, reports.reasons)
	})

	t.Run("tampered RS256 refresh token still returns 400 and reports to firewall", func(t *testing.T) {
		reports.reasons = nil
		tok := signRSA(time.Now().Add(time.Hour), "offline_access")
		// Mutate a non-trailing character in the signature (the final base64url
		// character of a 256-byte RSA signature carries unused padding bits).
		idx := len(tok) - 10
		if tok[idx] == 'A' {
			tok = tok[:idx] + "B" + tok[idx+1:]
		} else {
			tok = tok[:idx] + "A" + tok[idx+1:]
		}
		rec := tokenRequest(tok)
		require.Equal(t, http.StatusBadRequest, rec.Code, "Body: %s", rec.Body.String())
		assertTokenError(t, rec, "invalid_grant")
		require.Len(t, reports.reasons, 1)
		assert.Contains(t, reports.reasons[0], "signature")
	})

	t.Run("unexpired deprecated ES384 P-384 refresh token silently rotates to active ES384", func(t *testing.T) {
		reports.reasons = nil
		oldECKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		require.NoError(t, err)
		oldECDER, err := x509.MarshalPKIXPublicKey(&oldECKey.PublicKey)
		require.NoError(t, err)
		oldECPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: oldECDER}))

		oldDK, err := parseDeprecatedPublicKey(oldECPEM)
		require.NoError(t, err)
		prevKeys := provider.deprecatedPublicKeys
		provider.deprecatedPublicKeys = []deprecatedPublicKey{oldDK}
		defer func() { provider.deprecatedPublicKeys = prevKeys }()

		oldPrivJWK, err := jwk.Import(oldECKey)
		require.NoError(t, err)
		tok, err := jwt.NewBuilder().
			Issuer(provider.config.Issuer).
			IssuedAt(time.Now().Add(-time.Hour)).
			Expiration(time.Now().Add(time.Hour)).
			Audience([]string{"existing-client"}).
			Subject("existinguser").
			Claim("scope", "openid profile offline_access").
			Build()
		require.NoError(t, err)
		signed, err := jwt.Sign(tok, jwt.WithKey(jwa.ES384(), oldPrivJWK))
		require.NoError(t, err)
		oldTok := string(signed)

		sign := strings.Split(oldTok, ".")[2]
		require.NoError(t, storage.AddRefreshToken(db, &models.RefreshToken{
			Sign:      sign,
			UserID:    1,
			ExpiresAt: time.Now().Add(time.Hour),
		}))

		rec := tokenRequest(oldTok)
		require.Equal(t, http.StatusOK, rec.Code, "Body: %s", rec.Body.String())
		assert.Empty(t, reports.reasons)

		var resp handleTokenResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		assertES384(t, resp.AccessToken)
		assertES384(t, resp.IDToken)
		assertES384(t, resp.RefreshToken)
	})

	t.Run("unexpired RS256 refresh token via OldPrivateKeyPEM rotates to ES384", func(t *testing.T) {
		reports.reasons = nil
		rsaPrivDER, err := x509.MarshalPKCS8PrivateKey(rsaKey)
		require.NoError(t, err)
		rsaPrivPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: rsaPrivDER}))

		cfg := *provider.config
		cfg.OldPrivateKeyPEM = rsaPrivPEM
		newProvider := NewOpenIDProvider(&cfg, db)
		prevKeys := provider.deprecatedPublicKeys
		provider.deprecatedPublicKeys = newProvider.deprecatedPublicKeys
		defer func() { provider.deprecatedPublicKeys = prevKeys }()

		oldTok := signRSA(time.Now().Add(2*time.Hour), "openid profile offline_access")
		sign := strings.Split(oldTok, ".")[2]
		require.NoError(t, storage.AddRefreshToken(db, &models.RefreshToken{
			Sign:      sign,
			UserID:    1,
			ExpiresAt: time.Now().Add(2 * time.Hour),
		}))

		rec := tokenRequest(oldTok)
		require.Equal(t, http.StatusOK, rec.Code, "Body: %s", rec.Body.String())
		assert.Empty(t, reports.reasons)

		var resp handleTokenResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		assertES384(t, resp.AccessToken)
		assertES384(t, resp.IDToken)
		assertES384(t, resp.RefreshToken)
	})
}

func TestHandleTokenRefreshToken_Success(t *testing.T) {
	tests := []struct {
		name       string
		scopes     []string
		expectedID bool
	}{
		{
			name:       "openid, profile, and offline_access scopes",
			scopes:     []string{"openid", "profile", "offline_access"},
			expectedID: true,
		},
		{
			name:       "offline_access scope only",
			scopes:     []string{"offline_access"},
			expectedID: false,
		},
		{
			name:       "offline_access and profile scopes",
			scopes:     []string{"offline_access", "profile"},
			expectedID: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			provider, db, router := setupTestProviderForTokenRequest(t)

			// Create a valid refresh token and add it to the database
			user, err := storage.GetUserByID(db, 1) // Corresponds to the existinguser in setupTestProviderForTokenRequest
			require.NoError(t, err)
			client := &models.Client{ClientID: "existing-client", RefreshTokenTTL: 3600}
			refreshTokenValue, err := provider.genRefreshToken(user, client, tt.scopes)
			require.NoError(t, err)

			refreshTokenSign := strings.Split(refreshTokenValue, ".")[2]
			err = storage.AddRefreshToken(db, &models.RefreshToken{
				Sign:      refreshTokenSign,
				UserID:    user.ID,
				ExpiresAt: time.Now().Add(time.Hour),
			})
			require.NoError(t, err)

			formData := url.Values{
				"grant_type":    {"refresh_token"},
				"refresh_token": {refreshTokenValue},
				"client_id":     {"existing-client"},
				"client_secret": {"correct-secret"},
			}

			req, err := http.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(formData.Encode()))
			require.NoError(t, err)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			assert.Equal(t, http.StatusOK, rec.Code, "Expected status %d, got %d. Body: %s", http.StatusOK, rec.Code, rec.Body.String())

			var resp handleTokenResponse
			err = json.Unmarshal(rec.Body.Bytes(), &resp)
			require.NoError(t, err, "Failed to unmarshal response body")

			assert.NotEmpty(t, resp.AccessToken, "Expected non-empty access_token")
			assert.NotEmpty(t, resp.RefreshToken, "Expected non-empty refresh_token") // Refresh token grant always returns a new refresh token
			assert.Equal(t, strings.Join(tt.scopes, " "), resp.Scope, "Expected scope to match")
			assert.Equal(t, "Bearer", resp.TokenType, "Expected token_type to be Bearer")
			assert.Greater(t, resp.ExpiresIn, 0, "Expected expires_in to be greater than 0")

			if tt.expectedID {
				assert.NotEmpty(t, resp.IDToken, "Expected non-empty id_token")
			} else {
				assert.Empty(t, resp.IDToken, "Expected empty id_token")
			}

			// Verify the old refresh token was marked as used
			oldRefreshToken, err := storage.GetRefreshTokenBySign(db, refreshTokenSign)
			require.NoError(t, err, "Expected old refresh token to be found in database")
			assert.NotNil(t, oldRefreshToken, "Expected non-nil old refresh token from database")
			assert.True(t, oldRefreshToken.Used, "Expected old refresh token to be marked as used")

			// Verify the new refresh token was saved in the database
			newRefreshTokenSign := strings.Split(resp.RefreshToken, ".")[2]
			newRefreshToken, err := storage.GetRefreshTokenBySign(db, newRefreshTokenSign)
			require.NoError(t, err, "Expected new refresh token to be found in database")
			assert.NotNil(t, newRefreshToken, "Expected non-nil new refresh token from database")
			assert.False(t, newRefreshToken.Used, "Expected new refresh token to not be marked as used initially")
			assert.False(t, newRefreshToken.Revoked, "Expected new refresh token to not be marked as revoked")
		})
	}
}

func TestHandleTokenAuthorizationCode_Error(t *testing.T) {
	tests := []struct {
		name           string
		formData       url.Values
		setup          func(*testing.T, *OpenIDProvider, *gormw.DB, url.Values) // Optional setup for specific test cases
		expectedStatus int
		expectedError  string
	}{
		{
			name: "Missing code",
			formData: url.Values{
				"client_id":     {"test-client"},
				"client_secret": {"test-secret"},
			},
			expectedStatus: http.StatusBadRequest,
			expectedError:  "invalid_request",
		},
		{
			name: "Missing client_id",
			formData: url.Values{
				"code":          {"some-code"},
				"client_secret": {"test-secret"},
			},
			expectedStatus: http.StatusBadRequest,
			expectedError:  "invalid_request",
		},
		{
			name: "Missing client_secret",
			formData: url.Values{
				"code":      {"some-code"},
				"client_id": {"test-client"},
			},
			expectedStatus: http.StatusBadRequest,
			expectedError:  "invalid_request",
		},
		{
			name: "Invalid authorization code",
			formData: url.Values{
				"code":          {"invalid-code"},
				"client_id":     {"test-client"},
				"client_secret": {"test-secret"},
			},
			expectedStatus: http.StatusBadRequest,
			expectedError:  "invalid_grant",
		},
		{
			name: "Invalid client ID (does not match auth code)",
			formData: url.Values{
				"code":          {"valid-code"},
				"client_id":     {"wrong-client"},
				"client_secret": {"test-secret"},
			},
			setup: func(t *testing.T, p *OpenIDProvider, db *gormw.DB, formData url.Values) {
				p.authCodeStorage.Set("valid-code", &storage.AuthCode{
					ClientID: "existing-client",
					UserID:   1,
					Scopes:   []string{"openid"},
				})
			},
			expectedStatus: http.StatusBadRequest,
			expectedError:  "invalid_grant",
		},
		{
			name: "Client not found",
			formData: url.Values{
				"code":          {"valid-code"},
				"client_id":     {"non-existent-client"},
				"client_secret": {"test-secret"},
			},
			setup: func(t *testing.T, p *OpenIDProvider, db *gormw.DB, formData url.Values) {
				p.authCodeStorage.Set("valid-code", &storage.AuthCode{
					ClientID: "non-existent-client",
					UserID:   1,
					Scopes:   []string{"openid"},
				})
				// Do not create the client in the database
			},
			expectedStatus: http.StatusUnauthorized,
			expectedError:  "invalid_client",
		},
		{
			name: "Mismatched redirect URI",
			formData: url.Values{
				"code":          {"valid-code"},
				"client_id":     {"existing-client"},
				"client_secret": {"correct-secret"},
				"redirect_uri":  {"http://attacker.example/callback"},
			},
			setup: func(t *testing.T, p *OpenIDProvider, db *gormw.DB, formData url.Values) {
				p.authCodeStorage.Set("valid-code", &storage.AuthCode{
					ClientID:    "existing-client",
					UserID:      1,
					Scopes:      []string{"openid"},
					RedirectURI: "http://localhost/callback",
				})
			},
			expectedStatus: http.StatusBadRequest,
			expectedError:  "invalid_grant",
		},
		{
			name: "Invalid client secret",
			formData: url.Values{
				"code":          {"valid-code"},
				"client_id":     {"existing-client"},
				"client_secret": {"wrong-secret"},
			},
			setup: func(t *testing.T, p *OpenIDProvider, db *gormw.DB, formData url.Values) {
				p.authCodeStorage.Set("valid-code", &storage.AuthCode{
					ClientID: "existing-client",
					UserID:   1,
					Scopes:   []string{"openid"},
				})
			},
			expectedStatus: http.StatusUnauthorized,
			expectedError:  "invalid_client",
		},
		{
			name: "User not found",
			formData: url.Values{
				"code":          {"valid-code"},
				"client_id":     {"existing-client"},
				"client_secret": {"correct-secret"},
			},
			setup: func(t *testing.T, p *OpenIDProvider, db *gormw.DB, formData url.Values) {
				p.authCodeStorage.Set("valid-code", &storage.AuthCode{
					ClientID: "existing-client",
					UserID:   999, // Non-existent user ID
					Scopes:   []string{"openid"},
				})
				// Do not create user with ID 999
			},
			expectedStatus: http.StatusBadRequest,
			expectedError:  "invalid_grant",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			provider, db, router := setupTestProviderForTokenRequest(t)
			if tt.setup != nil {
				tt.setup(t, provider, db, tt.formData)
			}

			tt.formData.Add("grant_type", "authorization_code")

			req, err := http.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(tt.formData.Encode()))
			require.NoError(t, err)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			assert.Equal(t, tt.expectedStatus, rec.Code, "Expected status %d, got %d. Body: %s", tt.expectedStatus, rec.Code, rec.Body.String())
			assertTokenError(t, rec, tt.expectedError)
		})
	}
}

func TestHandleTokenRefreshToken_Error(t *testing.T) {
	tests := []struct {
		name           string
		formData       url.Values
		setup          func(*testing.T, *OpenIDProvider, *gormw.DB, url.Values) // Optional setup for specific test cases
		expectedStatus int
		expectedError  string
	}{
		{
			name: "Missing refresh_token",
			formData: url.Values{
				"client_id":     {"test-client"},
				"client_secret": {"test-secret"},
			},
			expectedStatus: http.StatusBadRequest,
			expectedError:  "invalid_request",
		},
		{
			name: "Missing client_id",
			formData: url.Values{
				"refresh_token": {"some-token"},
				"client_secret": {"test-secret"},
			},
			expectedStatus: http.StatusBadRequest,
			expectedError:  "invalid_request",
		},
		{
			name: "Missing client_secret",
			formData: url.Values{
				"refresh_token": {"some-token"},
				"client_id":     {"test-client"},
			},
			expectedStatus: http.StatusBadRequest,
			expectedError:  "invalid_request",
		},
		{
			name: "Invalid refresh token format",
			formData: url.Values{
				"refresh_token": {"invalid-format"},
				"client_id":     {"test-client"},
				"client_secret": {"test-secret"},
			},
			expectedStatus: http.StatusBadRequest,
			expectedError:  "invalid_grant",
		},
		{
			name: "Invalid refresh token signature",
			formData: url.Values{
				"refresh_token": {"invalid-signature"},
				"client_id":     {"test-client"},
				"client_secret": {"test-secret"},
			},
			setup: func(t *testing.T, p *OpenIDProvider, db *gormw.DB, formData url.Values) {
				token, err := jwt.NewBuilder().
					Issuer(p.config.Issuer).
					IssuedAt(time.Now().Add(-time.Minute)).
					Expiration(time.Now().Add(time.Minute)).
					Audience([]string{"existing-client"}).
					Subject("existinguser").
					Claim("scope", "offline_access").
					Build()
				require.NoError(t, err)
				signed, err := jwt.Sign(token, jwt.WithKey(jwa.ES384(), p.privateKey))
				require.NoError(t, err)
				formData.Set("refresh_token", string(signed)+"1") // make signature invalid
			},
			expectedStatus: http.StatusBadRequest,
			expectedError:  "invalid_grant",
		},
		{
			name: "Expired refresh token",
			formData: url.Values{
				"refresh_token": {"expired-token"},
				"client_id":     {"existing-client"},
				"client_secret": {"test-secret"},
			},
			setup: func(t *testing.T, p *OpenIDProvider, db *gormw.DB, formData url.Values) {
				// Create an expired token
				token, err := jwt.NewBuilder().
					Issuer(p.config.Issuer).
					IssuedAt(time.Now().Add(-time.Hour)).     // Issued an hour ago
					Expiration(time.Now().Add(-time.Minute)). // expired
					Audience([]string{"existing-client"}).
					Subject("existinguser").
					Claim("scope", "offline_access").
					Build()
				require.NoError(t, err)
				signed, err := jwt.Sign(token, jwt.WithKey(jwa.ES384(), p.privateKey))
				require.NoError(t, err)
				formData.Set("refresh_token", string(signed))

				// Add the refresh token to the database
				refreshTokenSign := strings.Split(string(signed), ".")[2]
				err = storage.AddRefreshToken(db, &models.RefreshToken{
					Sign:   refreshTokenSign,
					UserID: 1,
				})
				require.NoError(t, err)
			},
			expectedStatus: http.StatusUnauthorized,
			expectedError:  "invalid_grant",
		},
		{
			name: "Invalid client ID (does not match token audience)",
			formData: url.Values{
				"refresh_token": {"valid-token-wrong-audience"},
				"client_id":     {"wrong-client"},
				"client_secret": {"test-secret"},
			},
			setup: func(t *testing.T, p *OpenIDProvider, db *gormw.DB, formData url.Values) {
				// Create a token with a different audience
				token, err := p.genRefreshToken(&models.User{Username: "existinguser"}, &models.Client{ClientID: "existing-client", RefreshTokenTTL: 3600}, []string{"offline_access"})
				require.NoError(t, err)
				formData.Set("refresh_token", token)
			},
			expectedStatus: http.StatusBadRequest,
			expectedError:  "invalid_grant",
		},
		{
			name: "No Expiration refresh token",
			formData: url.Values{
				"refresh_token": {"expired-token"},
				"client_id":     {"existing-client"},
				"client_secret": {"test-secret"},
			},
			setup: func(t *testing.T, p *OpenIDProvider, db *gormw.DB, formData url.Values) {
				// Create an token without Expiration
				token, err := jwt.NewBuilder().
					Issuer(p.config.Issuer).
					IssuedAt(time.Now().Add(-time.Hour)). // Issued an hour ago
					// No Expiration
					Audience([]string{"existing-client"}).
					Subject("existinguser").
					Claim("scope", "offline_access").
					Build()
				require.NoError(t, err)
				signed, err := jwt.Sign(token, jwt.WithKey(jwa.ES384(), p.privateKey))
				require.NoError(t, err)
				formData.Set("refresh_token", string(signed))

				// Add the refresh token to the database
				refreshTokenSign := strings.Split(string(signed), ".")[2]
				err = storage.AddRefreshToken(db, &models.RefreshToken{
					Sign:   refreshTokenSign,
					UserID: 1,
				})
				require.NoError(t, err)
			},
			expectedStatus: http.StatusBadRequest,
			expectedError:  "invalid_grant",
		},
		{
			name: "Invalid issuer",
			formData: url.Values{
				"refresh_token": {"invalid-issuer-token"},
				"client_id":     {"existing-client"},
				"client_secret": {"test-secret"},
			},
			setup: func(t *testing.T, p *OpenIDProvider, db *gormw.DB, formData url.Values) {
				// Create a token with a different issuer
				token, err := jwt.NewBuilder().
					Issuer("invalid-issuer").
					IssuedAt(time.Now()).
					Expiration(time.Now().Add(time.Hour)).
					Audience([]string{"existing-client"}).
					Subject("testuser").
					Claim("scope", "offline_access").
					Build()
				require.NoError(t, err)
				signed, err := jwt.Sign(token, jwt.WithKey(jwa.ES384(), p.privateKey))
				require.NoError(t, err)
				formData.Set("refresh_token", string(signed))

				// Add the refresh token to the database
				refreshTokenSign := strings.Split(string(signed), ".")[2]
				err = storage.AddRefreshToken(db, &models.RefreshToken{
					Sign:   refreshTokenSign,
					UserID: 1,
				})
				require.NoError(t, err)
			},
			expectedStatus: http.StatusBadRequest,
			expectedError:  "invalid_grant",
		},
		{
			name: "Refresh token not found in database",
			formData: url.Values{
				"refresh_token": {"valid-token-not-in-db"},
				"client_id":     {"existing-client"},
				"client_secret": {"test-secret"},
			},
			setup: func(t *testing.T, p *OpenIDProvider, db *gormw.DB, formData url.Values) {
				// Create a valid token but don't add it to the database
				token, err := p.genRefreshToken(&models.User{Username: "testuser"}, &models.Client{ClientID: "existing-client", RefreshTokenTTL: 3600}, []string{"offline_access"})
				require.NoError(t, err)
				formData.Set("refresh_token", token)
			},
			expectedStatus: http.StatusBadRequest,
			expectedError:  "invalid_grant",
		},
		{
			name: "Revoked refresh token",
			formData: url.Values{
				"refresh_token": {"revoked-token"},
				"client_id":     {"existing-client"},
				"client_secret": {"test-secret"},
			},
			setup: func(t *testing.T, p *OpenIDProvider, db *gormw.DB, formData url.Values) {
				// Create a valid token and mark it as revoked in the database
				token, err := p.genRefreshToken(&models.User{Username: "testuser"}, &models.Client{ClientID: "existing-client", RefreshTokenTTL: 3600}, []string{"offline_access"})
				require.NoError(t, err)
				formData.Set("refresh_token", token)

				refreshTokenSign := strings.Split(token, ".")[2]
				err = storage.AddRefreshToken(db, &models.RefreshToken{
					Sign:    refreshTokenSign,
					UserID:  1,
					Revoked: true,
				})
				require.NoError(t, err)
			},
			expectedStatus: http.StatusBadRequest,
			expectedError:  "invalid_grant",
		},
		{
			name: "Used refresh token (replay attack)",
			formData: url.Values{
				"refresh_token": {"used-token"},
				"client_id":     {"existing-client"},
				"client_secret": {"test-secret"},
			},
			setup: func(t *testing.T, p *OpenIDProvider, db *gormw.DB, formData url.Values) {
				// Create a valid token and mark it as used in the database
				token, err := p.genRefreshToken(&models.User{Username: "testuser"}, &models.Client{ClientID: "existing-client", RefreshTokenTTL: 3600}, []string{"offline_access"})
				require.NoError(t, err)
				formData.Set("refresh_token", token)

				refreshTokenSign := strings.Split(token, ".")[2]
				err = storage.AddRefreshToken(db, &models.RefreshToken{
					Sign:   refreshTokenSign,
					UserID: 1,
					Used:   true,
				})
				require.NoError(t, err)
			},
			expectedStatus: http.StatusBadRequest,
			expectedError:  "invalid_grant",
		},
		{
			name: "Client not found",
			formData: url.Values{
				"refresh_token": {"valid-token"},
				"client_id":     {"non-existent-client"},
				"client_secret": {"test-secret"},
			},
			setup: func(t *testing.T, p *OpenIDProvider, db *gormw.DB, formData url.Values) {
				// Create a valid token
				token, err := p.genRefreshToken(&models.User{Username: "testuser"}, &models.Client{ClientID: "non-existent-client", RefreshTokenTTL: 3600}, []string{"offline_access"})
				require.NoError(t, err)
				formData.Set("refresh_token", token)

				// Add the refresh token to the database
				refreshTokenSign := strings.Split(token, ".")[2]
				err = storage.AddRefreshToken(db, &models.RefreshToken{
					Sign:   refreshTokenSign,
					UserID: 1,
				})
				require.NoError(t, err)
				// Do not create the client in the database
			},
			expectedStatus: http.StatusUnauthorized,
			expectedError:  "invalid_client",
		},
		{
			name: "Invalid client secret",
			formData: url.Values{
				"refresh_token": {"valid-token"},
				"client_id":     {"existing-client"},
				"client_secret": {"wrong-secret"},
			},
			setup: func(t *testing.T, p *OpenIDProvider, db *gormw.DB, formData url.Values) {
				// Create a valid token
				token, err := p.genRefreshToken(&models.User{Username: "testuser"}, &models.Client{ClientID: "existing-client", RefreshTokenTTL: 3600}, []string{"offline_access"})
				require.NoError(t, err)
				formData.Set("refresh_token", token)

				// Add the refresh token to the database
				refreshTokenSign := strings.Split(token, ".")[2]
				err = storage.AddRefreshToken(db, &models.RefreshToken{
					Sign:   refreshTokenSign,
					UserID: 1,
				})
				require.NoError(t, err)
			},
			expectedStatus: http.StatusUnauthorized,
			expectedError:  "invalid_client",
		},
		{
			name: "User not found",
			formData: url.Values{
				"refresh_token": {"valid-token"},
				"client_id":     {"existing-client"},
				"client_secret": {"correct-secret"},
			},
			setup: func(t *testing.T, p *OpenIDProvider, db *gormw.DB, formData url.Values) {
				// Create a valid token
				token, err := p.genRefreshToken(&models.User{Username: "testuser"}, &models.Client{ClientID: "existing-client", RefreshTokenTTL: 3600}, []string{"offline_access"})
				require.NoError(t, err)
				formData.Set("refresh_token", token)

				// Add the refresh token to the database with a non-existent user ID
				refreshTokenSign := strings.Split(token, ".")[2]
				err = storage.AddRefreshToken(db, &models.RefreshToken{
					Sign:      refreshTokenSign,
					UserID:    999, // Non-existent user ID
					ExpiresAt: time.Now().Add(time.Hour),
				})
				require.NoError(t, err)
				// Do not create user with ID 999
			},
			expectedStatus: http.StatusBadRequest,
			expectedError:  "invalid_grant",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			provider, db, router := setupTestProviderForTokenRequest(t)
			if tt.setup != nil {
				tt.setup(t, provider, db, tt.formData)
			}

			tt.formData.Add("grant_type", "refresh_token")

			req, err := http.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(tt.formData.Encode()))
			require.NoError(t, err)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			assert.Equal(t, tt.expectedStatus, rec.Code, "Expected status %d, got %d. Body: %s", tt.expectedStatus, rec.Code, rec.Body.String())
			assertTokenError(t, rec, tt.expectedError)
		})
	}
}

// TestHandleTokenRefreshToken_ReuseGracePeriod checks that a used refresh token
// can be exchanged again shortly after its first use (multiple tabs refreshing
// at once), but not once the grace period has passed.
func TestHandleTokenRefreshToken_ReuseGracePeriod(t *testing.T) {
	provider, db, router := setupTestProviderForTokenRequest(t)
	user, err := storage.GetUserByID(db, 1)
	require.NoError(t, err)
	client := &models.Client{ClientID: "existing-client", RefreshTokenTTL: 3600}
	scopes := []string{"offline_access"}

	refresh := func(token string) *httptest.ResponseRecorder {
		formData := url.Values{
			"grant_type":    {"refresh_token"},
			"refresh_token": {token},
			"client_id":     {"existing-client"},
			"client_secret": {"correct-secret"},
		}
		req, err := http.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(formData.Encode()))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}

	token, err := provider.genRefreshToken(user, client, scopes)
	require.NoError(t, err)
	sign := strings.Split(token, ".")[2]
	require.NoError(t, storage.AddRefreshToken(db, &models.RefreshToken{
		Sign: sign, UserID: user.ID, ExpiresAt: time.Now().Add(time.Hour),
	}))

	first := refresh(token)
	require.Equal(t, http.StatusOK, first.Code, first.Body.String())
	// Immediate second use (same second) succeeds and yields a distinct token.
	second := refresh(token)
	require.Equal(t, http.StatusOK, second.Code, second.Body.String())
	var r1, r2 handleTokenResponse
	require.NoError(t, json.Unmarshal(first.Body.Bytes(), &r1))
	require.NoError(t, json.Unmarshal(second.Body.Bytes(), &r2))
	assert.NotEqual(t, r1.RefreshToken, r2.RefreshToken)

	// Past the grace period the token is rejected.
	old := time.Now().Add(-2 * time.Minute)
	require.NoError(t, db.Model(&models.RefreshToken{}).Where("sign = ?", sign).Update("used_at", old).Error)
	assert.Equal(t, http.StatusBadRequest, refresh(token).Code)
}

func TestOpenIDProvider_RSACompatibility(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	require.NoError(t, err)
	rsaPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))

	db, err := gormw.Open(&gormw.Config{})
	require.NoError(t, err)
	require.NoError(t, db.Migrate())

	user := models.User{
		Username: "rsauser",
		Name:     "RSA User",
		Email:    "rsa@example.com",
		Roles:    "user",
	}
	require.NoError(t, db.Create(&user).Error)

	client := models.Client{
		ClientID:        "rsa-client",
		Secret:          "rsa-secret",
		AccessTokenTTL:  600,
		RefreshTokenTTL: 24 * 3600,
	}
	require.NoError(t, db.Create(&client).Error)

	cfg := &OIDCProviderConfig{
		Title:         "RSA Test Provider",
		PrivateKeyPEM: rsaPEM,
		Issuer:        "http://localhost:8080/oauth2",
	}
	provider := NewOpenIDProvider(cfg, db)
	assert.Equal(t, jwa.RS256(), provider.signingAlg)

	gin.SetMode(gin.TestMode)
	router := gin.New()
	provider.RegisterHandlers(router.Group("/"))

	// Discovery advertises RS256.
	wkReq := httptest.NewRequest(http.MethodGet, "/oauth2/.well-known/openid-configuration", nil)
	wkRec := httptest.NewRecorder()
	router.ServeHTTP(wkRec, wkReq)
	require.Equal(t, http.StatusOK, wkRec.Code)
	var wk wellKnownConfigResponse
	require.NoError(t, json.Unmarshal(wkRec.Body.Bytes(), &wk))
	assert.Equal(t, []string{"RS256"}, wk.IDTokenSigningAlgValuesSupported)

	// Tokens are signed with RS256 and verified on both userinfo and refresh.
	tokens, err := provider.genAllTokens(&user, &client, []string{"openid", "profile", "email", "offline_access"}, "")
	require.NoError(t, err)

	// Verify userinfo accepts the RS256 access token.
	uiReq := httptest.NewRequest(http.MethodGet, "/oauth2/userinfo", nil)
	uiReq.Header.Set("Authorization", "Bearer "+tokens.AccessToken)
	uiRec := httptest.NewRecorder()
	router.ServeHTTP(uiRec, uiReq)
	require.Equal(t, http.StatusOK, uiRec.Code, uiRec.Body.String())

	// Verify refresh endpoint accepts the RS256 refresh token.
	formData := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {tokens.RefreshToken},
		"client_id":     {client.ClientID},
		"client_secret": {client.Secret},
	}
	refReq := httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(formData.Encode()))
	refReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	refRec := httptest.NewRecorder()
	router.ServeHTTP(refRec, refReq)
	require.Equal(t, http.StatusOK, refRec.Code, refRec.Body.String())

	// Confirm the issued ID token verifies against RS256 via JWKS.
	ts := httptest.NewServer(router)
	defer ts.Close()
	ctx := context.Background()
	keySet := gooidc.NewRemoteKeySet(ctx, ts.URL+"/oauth2/.well-known/jwks.json")
	verifier := gooidc.NewVerifier(provider.config.Issuer, keySet, &gooidc.Config{
		SkipClientIDCheck:    true,
		SupportedSigningAlgs: []string{gooidc.RS256},
	})
	idTok, err := verifier.Verify(ctx, tokens.IDToken)
	require.NoError(t, err)
	assert.Equal(t, user.Username, idTok.Subject)
}
