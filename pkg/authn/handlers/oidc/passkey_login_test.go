package oidc

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gormlog "gorm.io/gorm/logger"

	"github.com/charleshuang3/caddypaw/pkg/authn/gormw"
	middleware "github.com/charleshuang3/caddypaw/pkg/authn/handlers/firewall"
	"github.com/charleshuang3/caddypaw/pkg/authn/handlers/oidc/passkeytest"
	"github.com/charleshuang3/caddypaw/pkg/authn/models"
	"github.com/charleshuang3/caddypaw/pkg/authn/storage"
	"github.com/charleshuang3/caddypaw/pkg/authn/testdata"
)

const (
	testPasskeyRPID   = "auth.example.com"
	testPasskeyOrigin = "https://auth.example.com"
)

type hackingRecorder struct {
	lastError string
}

func (h *hackingRecorder) middleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Next()
		if v, exists := c.Get(middleware.KeyHackingError); exists {
			if s, ok := v.(string); ok {
				h.lastError = s
			}
		}
	}
}

func setupPasskeyTestProvider(t *testing.T, enablePasskey bool) (*OpenIDProvider, *gormw.DB, *gin.Engine, *hackingRecorder) {
	t.Helper()

	cleanedErrorMessage = false
	database, err := gormw.Open(&gormw.Config{LogLevel: gormlog.Silent})
	require.NoError(t, err)
	require.NoError(t, database.Migrate())

	cfg := &OIDCProviderConfig{
		Title:         "Test Passkey Provider",
		PrivateKeyPEM: testdata.PrivateKeyPEM,
		Issuer:        "http://127.0.0.1:8080/oauth2",
	}
	if enablePasskey {
		cfg.Passkey = PasskeyConfig{
			RPID:          testPasskeyRPID,
			RPDisplayName: "Test Passkey Provider",
			RPOrigins:     []string{testPasskeyOrigin},
		}
	}

	provider := NewOpenIDProvider(cfg, database)
	rec := &hackingRecorder{}

	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(rec.middleware())
	provider.RegisterHandlers(router.Group("/"))

	return provider, database, router, rec
}

func postJSON(t *testing.T, router *gin.Engine, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	b, err := json.Marshal(body)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

func seedPasskeyFixture(t *testing.T, provider *OpenIDProvider, db *gormw.DB, allowPasskey bool) (*models.Client, *models.User, *passkeytest.Authenticator, string) {
	t.Helper()

	client := &models.Client{
		ClientID:           "pk-client",
		Secret:             "pk-secret",
		RedirectURIPrefixs: "http://localhost:8080/callback",
		AllowedScopes:      "openid profile email",
		AllowPasswordLogin: true,
		AllowGoogleLogin:   true,
		AllowPasskeyLogin:  allowPasskey,
	}
	require.NoError(t, db.Create(client).Error)

	user := &models.User{
		Username: "alice",
		Name:     "Alice Example",
		Email:    "alice@example.com",
	}
	require.NoError(t, db.Create(user).Error)
	userHandleB64, err := storage.EnsureUserPasskeyID(db, user)
	require.NoError(t, err)
	userHandle, err := base64.RawURLEncoding.DecodeString(userHandleB64)
	require.NoError(t, err)

	auth := passkeytest.NewAuthenticator(testPasskeyRPID, testPasskeyOrigin)
	auth.UserHandle = userHandle
	require.NoError(t, storage.CreatePasskeyCredential(db, auth.CredentialModel(user.ID, "Alice Key")))

	state := "passkey-state-1"
	provider.authStateStorage.Set(state, &storage.AuthState{
		ClientID:    client.ClientID,
		RedirectURI: "http://localhost:8080/callback",
		Scopes:      []string{"openid", "profile"},
		Nonce:       "nonce-1",
	})

	return client, user, auth, state
}

func TestPasskeyLogin_HappyPathAndReplayPrevention(t *testing.T) {
	provider, db, router, hrec := setupPasskeyTestProvider(t, true)
	_, user, auth, state := seedPasskeyFixture(t, provider, db, true)

	// 1. Begin discoverable login.
	beginRes := postJSON(t, router, "/user/passkey/login/begin", map[string]any{
		"state": state,
	})
	require.Equal(t, http.StatusOK, beginRes.Code, beginRes.Body.String())
	assert.Empty(t, hrec.lastError)

	var beginBody struct {
		SessionID string `json:"session_id"`
		PublicKey struct {
			Challenge string `json:"challenge"`
			RPID      string `json:"rpId"`
		} `json:"publicKey"`
	}
	require.NoError(t, json.Unmarshal(beginRes.Body.Bytes(), &beginBody))
	require.NotEmpty(t, beginBody.SessionID)
	require.NotEmpty(t, beginBody.PublicKey.Challenge)
	assert.Equal(t, testPasskeyRPID, beginBody.PublicKey.RPID)

	// State must still exist after begin.
	_, ok := provider.authStateStorage.Get(state)
	assert.True(t, ok)

	// 2. Sign assertion and finish.
	assertion := auth.SignAssertion(t, beginBody.PublicKey.Challenge, true)
	finishRes := postJSON(t, router, "/user/passkey/login/finish", map[string]any{
		"session_id": beginBody.SessionID,
		"state":      state,
		"credential": assertion,
	})
	require.Equal(t, http.StatusOK, finishRes.Code, finishRes.Body.String())
	assert.Empty(t, hrec.lastError)

	var finishBody struct {
		RedirectURL string `json:"redirect_url"`
	}
	require.NoError(t, json.Unmarshal(finishRes.Body.Bytes(), &finishBody))
	parsedURL, err := url.Parse(finishBody.RedirectURL)
	require.NoError(t, err)
	assert.Equal(t, state, parsedURL.Query().Get("state"))
	code := parsedURL.Query().Get("code")
	require.NotEmpty(t, code)

	authCode, ok := provider.authCodeStorage.Get(code)
	require.True(t, ok)
	assert.Equal(t, user.ID, authCode.UserID)
	assert.Equal(t, "pk-client", authCode.ClientID)
	assert.Equal(t, "nonce-1", authCode.Nonce)

	// Credential SignCount and LastUsedAt must be updated.
	credIDB64 := base64.RawURLEncoding.EncodeToString(auth.CredentialID)
	stored, err := storage.GetPasskeyCredentialByID(db, credIDB64)
	require.NoError(t, err)
	assert.Equal(t, uint32(1), stored.SignCount)
	assert.NotNil(t, stored.LastUsedAt)

	// State and session must be consumed (replay prevention).
	_, ok = provider.authStateStorage.Get(state)
	assert.False(t, ok)
	_, ok = provider.passkeySessionStorage.Get(beginBody.SessionID)
	assert.False(t, ok)

	replayRes := postJSON(t, router, "/user/passkey/login/finish", map[string]any{
		"session_id": beginBody.SessionID,
		"state":      state,
		"credential": assertion,
	})
	assert.Equal(t, http.StatusBadRequest, replayRes.Code)
	assert.NotEmpty(t, hrec.lastError)
}

func TestPasskeyLogin_UnknownCredentialReturns404(t *testing.T) {
	provider, db, router, hrec := setupPasskeyTestProvider(t, true)
	_, _, _, state := seedPasskeyFixture(t, provider, db, true)

	beginRes := postJSON(t, router, "/user/passkey/login/begin", map[string]any{"state": state})
	require.Equal(t, http.StatusOK, beginRes.Code)

	var beginBody struct {
		SessionID string `json:"session_id"`
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	require.NoError(t, json.Unmarshal(beginRes.Body.Bytes(), &beginBody))

	unknownAuth := passkeytest.NewAuthenticator(testPasskeyRPID, testPasskeyOrigin)
	unknownAuth.UserHandle = []byte("unknown-user")
	assertion := unknownAuth.SignAssertion(t, beginBody.PublicKey.Challenge, true)

	finishRes := postJSON(t, router, "/user/passkey/login/finish", map[string]any{
		"session_id": beginBody.SessionID,
		"state":      state,
		"credential": assertion,
	})
	assert.Equal(t, http.StatusNotFound, finishRes.Code, finishRes.Body.String())
	assert.NotEmpty(t, hrec.lastError)
}

func TestPasskeyLogin_ErrorCases(t *testing.T) {
	t.Run("disabled when webAuthn is nil", func(t *testing.T) {
		_, _, router, _ := setupPasskeyTestProvider(t, false)
		res := postJSON(t, router, "/user/passkey/login/begin", map[string]any{"state": "any"})
		assert.Equal(t, http.StatusNotFound, res.Code)

		res = postJSON(t, router, "/user/passkey/login/finish", map[string]any{
			"session_id": "s",
			"state":      "any",
			"credential": map[string]any{},
		})
		assert.Equal(t, http.StatusNotFound, res.Code)
	})

	t.Run("client disallows passkey login", func(t *testing.T) {
		provider, db, router, _ := setupPasskeyTestProvider(t, true)
		_, _, _, state := seedPasskeyFixture(t, provider, db, false)
		res := postJSON(t, router, "/user/passkey/login/begin", map[string]any{"state": state})
		assert.Equal(t, http.StatusForbidden, res.Code)
	})

	t.Run("invalid state on begin", func(t *testing.T) {
		_, _, router, hrec := setupPasskeyTestProvider(t, true)
		res := postJSON(t, router, "/user/passkey/login/begin", map[string]any{"state": "missing-state"})
		assert.Equal(t, http.StatusBadRequest, res.Code)
		assert.NotEmpty(t, hrec.lastError)
	})

	t.Run("invalid session on finish", func(t *testing.T) {
		provider, db, router, hrec := setupPasskeyTestProvider(t, true)
		_, _, auth, state := seedPasskeyFixture(t, provider, db, true)
		assertion := auth.SignAssertion(t, "fake", true)
		res := postJSON(t, router, "/user/passkey/login/finish", map[string]any{
			"session_id": "no-such-session",
			"state":      state,
			"credential": assertion,
		})
		assert.Equal(t, http.StatusBadRequest, res.Code)
		assert.NotEmpty(t, hrec.lastError)
	})

	t.Run("mismatched state on finish", func(t *testing.T) {
		provider, db, router, hrec := setupPasskeyTestProvider(t, true)
		_, _, auth, state := seedPasskeyFixture(t, provider, db, true)

		beginRes := postJSON(t, router, "/user/passkey/login/begin", map[string]any{"state": state})
		require.Equal(t, http.StatusOK, beginRes.Code)
		var beginBody struct {
			SessionID string `json:"session_id"`
			PublicKey struct {
				Challenge string `json:"challenge"`
			} `json:"publicKey"`
		}
		require.NoError(t, json.Unmarshal(beginRes.Body.Bytes(), &beginBody))

		assertion := auth.SignAssertion(t, beginBody.PublicKey.Challenge, true)
		res := postJSON(t, router, "/user/passkey/login/finish", map[string]any{
			"session_id": beginBody.SessionID,
			"state":      "different-state",
			"credential": assertion,
		})
		assert.Equal(t, http.StatusBadRequest, res.Code)
		assert.NotEmpty(t, hrec.lastError)
	})

	t.Run("invalid signature returns 401 and leaves authState intact for retry", func(t *testing.T) {
		provider, db, router, hrec := setupPasskeyTestProvider(t, true)
		_, _, auth, state := seedPasskeyFixture(t, provider, db, true)

		beginRes := postJSON(t, router, "/user/passkey/login/begin", map[string]any{"state": state})
		require.Equal(t, http.StatusOK, beginRes.Code)
		var beginBody struct {
			SessionID string `json:"session_id"`
			PublicKey struct {
				Challenge string `json:"challenge"`
			} `json:"publicKey"`
		}
		require.NoError(t, json.Unmarshal(beginRes.Body.Bytes(), &beginBody))

		// Sign with a wrong challenge so verification fails.
		assertion := auth.SignAssertion(t, "d3JvbmctY2hhbGxlbmdl", true)
		res := postJSON(t, router, "/user/passkey/login/finish", map[string]any{
			"session_id": beginBody.SessionID,
			"state":      state,
			"credential": assertion,
		})
		assert.Equal(t, http.StatusUnauthorized, res.Code, res.Body.String())
		assert.NotEmpty(t, hrec.lastError)

		// authState must remain intact so a subsequent valid begin + finish succeeds.
		_, ok := provider.authStateStorage.Get(state)
		require.True(t, ok)

		hrec.lastError = ""
		retryBegin := postJSON(t, router, "/user/passkey/login/begin", map[string]any{"state": state})
		require.Equal(t, http.StatusOK, retryBegin.Code)
		var retryBeginBody struct {
			SessionID string `json:"session_id"`
			PublicKey struct {
				Challenge string `json:"challenge"`
			} `json:"publicKey"`
		}
		require.NoError(t, json.Unmarshal(retryBegin.Body.Bytes(), &retryBeginBody))

		validAssertion := auth.SignAssertion(t, retryBeginBody.PublicKey.Challenge, true)
		retryFinish := postJSON(t, router, "/user/passkey/login/finish", map[string]any{
			"session_id": retryBeginBody.SessionID,
			"state":      state,
			"credential": validAssertion,
		})
		assert.Equal(t, http.StatusOK, retryFinish.Code, retryFinish.Body.String())
		assert.Empty(t, hrec.lastError)
	})

	t.Run("client disallows passkey login on finish returns 403", func(t *testing.T) {
		provider, db, router, _ := setupPasskeyTestProvider(t, true)
		client, _, auth, state := seedPasskeyFixture(t, provider, db, true)

		beginRes := postJSON(t, router, "/user/passkey/login/begin", map[string]any{"state": state})
		require.Equal(t, http.StatusOK, beginRes.Code)
		var beginBody struct {
			SessionID string `json:"session_id"`
			PublicKey struct {
				Challenge string `json:"challenge"`
			} `json:"publicKey"`
		}
		require.NoError(t, json.Unmarshal(beginRes.Body.Bytes(), &beginBody))

		// Flip AllowPasskeyLogin to false in DB after begin.
		require.NoError(t, db.Model(client).Update("allow_passkey_login", false).Error)

		assertion := auth.SignAssertion(t, beginBody.PublicKey.Challenge, true)
		res := postJSON(t, router, "/user/passkey/login/finish", map[string]any{
			"session_id": beginBody.SessionID,
			"state":      state,
			"credential": assertion,
		})
		assert.Equal(t, http.StatusForbidden, res.Code, res.Body.String())
	})

	t.Run("empty or invalid PasskeyUserID returns 401", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			userID string
		}{
			{name: "empty", userID: ""},
			{name: "invalid base64", userID: "!!!not-base64!!!"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				provider, db, router, hrec := setupPasskeyTestProvider(t, true)
				_, user, auth, state := seedPasskeyFixture(t, provider, db, true)

				beginRes := postJSON(t, router, "/user/passkey/login/begin", map[string]any{"state": state})
				require.Equal(t, http.StatusOK, beginRes.Code)
				var beginBody struct {
					SessionID string `json:"session_id"`
					PublicKey struct {
						Challenge string `json:"challenge"`
					} `json:"publicKey"`
				}
				require.NoError(t, json.Unmarshal(beginRes.Body.Bytes(), &beginBody))

				require.NoError(t, db.Model(user).Update("passkey_user_id", tc.userID).Error)

				assertion := auth.SignAssertion(t, beginBody.PublicKey.Challenge, true)
				res := postJSON(t, router, "/user/passkey/login/finish", map[string]any{
					"session_id": beginBody.SessionID,
					"state":      state,
					"credential": assertion,
				})
				assert.Equal(t, http.StatusUnauthorized, res.Code, res.Body.String())
				assert.NotEmpty(t, hrec.lastError)
			})
		}
	})

	t.Run("malformed credential JSON on finish returns 400", func(t *testing.T) {
		provider, db, router, hrec := setupPasskeyTestProvider(t, true)
		_, _, _, state := seedPasskeyFixture(t, provider, db, true)

		beginRes := postJSON(t, router, "/user/passkey/login/begin", map[string]any{"state": state})
		require.Equal(t, http.StatusOK, beginRes.Code)
		var beginBody struct {
			SessionID string `json:"session_id"`
		}
		require.NoError(t, json.Unmarshal(beginRes.Body.Bytes(), &beginBody))

		res := postJSON(t, router, "/user/passkey/login/finish", map[string]any{
			"session_id": beginBody.SessionID,
			"state":      state,
			"credential": map[string]any{"not": "a-valid-assertion"},
		})
		assert.Equal(t, http.StatusBadRequest, res.Code, res.Body.String())
		assert.NotEmpty(t, hrec.lastError)
	})
}

func TestHandleAuthorize_GoogleAndPasskeyDoesNotSkipLoginPage(t *testing.T) {
	_, db, router, _ := setupPasskeyTestProvider(t, true)
	client := &models.Client{
		ClientID:           "gp-client",
		Secret:             "gp-secret",
		RedirectURIPrefixs: "http://localhost:8080/callback",
		AllowedScopes:      "openid profile",
		AllowPasswordLogin: false,
		AllowGoogleLogin:   true,
		AllowPasskeyLogin:  true,
	}
	require.NoError(t, db.Create(client).Error)

	req := httptest.NewRequest(http.MethodGet, "/oauth2/authorize?client_id=gp-client&redirect_uri=http://localhost:8080/callback&response_type=code&state=state-gp&scope=openid", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), "id=\"passkeyLoginBtn\"")
	assert.Contains(t, w.Body.String(), "class=\"google-login-button\"")
	assert.NotContains(t, w.Body.String(), "id=\"loginForm\"")
}
