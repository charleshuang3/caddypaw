package oidc

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"

	"github.com/charleshuang3/caddypaw/pkg/authn/gormw"
	"github.com/charleshuang3/caddypaw/pkg/authn/handlers/oidc/passkeytest"
	"github.com/charleshuang3/caddypaw/pkg/authn/models"
	"github.com/charleshuang3/caddypaw/pkg/authn/storage"
)

func createTestUserWithPassword(t *testing.T, db *gormw.DB, username, email, password string) *models.User {
	t.Helper()
	user := &models.User{
		Username: username,
		Name:     username + " Name",
		Email:    email,
	}
	hashed, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	require.NoError(t, err)
	user.HashedPassword = string(hashed)
	require.NoError(t, db.Create(user).Error)
	return user
}

func loginManageSession(t *testing.T, router *gin.Engine, username, password string) (*http.Cookie, string) {
	t.Helper()

	form := url.Values{
		"username": {username},
		"password": {password},
	}
	req := httptest.NewRequest(http.MethodPost, "/user/passkeys/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	require.Equal(t, http.StatusFound, w.Code)
	require.Equal(t, "/user/passkeys", w.Header().Get("Location"))

	var cookie *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == manageSessionCookieName {
			cookie = c
			break
		}
	}
	require.NotNil(t, cookie)
	require.True(t, cookie.HttpOnly)

	// Fetch management page to extract CSRF token.
	pageReq := httptest.NewRequest(http.MethodGet, "/user/passkeys", nil)
	pageReq.AddCookie(cookie)
	pageW := httptest.NewRecorder()
	router.ServeHTTP(pageW, pageReq)
	require.Equal(t, http.StatusOK, pageW.Code)

	re := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)
	m := re.FindStringSubmatch(pageW.Body.String())
	require.Len(t, m, 2, "expected csrf_token hidden input on management page")
	return cookie, m[1]
}

func TestHandlePasskeysPage(t *testing.T) {
	t.Run("disabled returns 404", func(t *testing.T) {
		_, _, router, _ := setupPasskeyTestProvider(t, false)
		req := httptest.NewRequest(http.MethodGet, "/user/passkeys", nil)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		assert.Equal(t, http.StatusNotFound, w.Code)
	})

	t.Run("unauthenticated renders sign-in gate", func(t *testing.T) {
		provider, _, router, _ := setupPasskeyTestProvider(t, true)
		provider.config.SSO.Google = GoogleLogin{
			ClientID:     "test-client",
			ClientSecret: "test-secret",
			RedirectURI:  "https://auth.example.com/sso/google/callback",
		}

		req := httptest.NewRequest(http.MethodGet, "/user/passkeys", nil)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		require.Equal(t, http.StatusOK, w.Code)
		body := w.Body.String()
		assert.Contains(t, body, `action="/user/passkeys/login"`)
		assert.Contains(t, body, `id="passkeyLoginBtn"`)
		assert.Contains(t, body, `Sign in with Google`)
	})

	t.Run("authenticated renders management view", func(t *testing.T) {
		_, db, router, _ := setupPasskeyTestProvider(t, true)
		createTestUserWithPassword(t, db, "alice", "alice@example.com", "secret123")
		cookie, csrf := loginManageSession(t, router, "alice", "secret123")
		assert.NotEmpty(t, csrf)

		req := httptest.NewRequest(http.MethodGet, "/user/passkeys", nil)
		req.AddCookie(cookie)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		require.Equal(t, http.StatusOK, w.Code)
		body := w.Body.String()
		assert.Contains(t, body, `Registered Passkeys`)
		assert.Contains(t, body, `alice`)
		assert.Contains(t, body, `/user/passkeys/logout`)
	})
}

func TestHandlePasskeysPasswordLogin_InvalidPassword(t *testing.T) {
	_, db, router, rec := setupPasskeyTestProvider(t, true)
	createTestUserWithPassword(t, db, "alice", "alice@example.com", "secret123")

	form := url.Values{
		"username": {"alice"},
		"password": {"wrong"},
	}
	req := httptest.NewRequest(http.MethodPost, "/user/passkeys/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusUnauthorized, w.Code)
	assert.Contains(t, w.Body.String(), "Invalid username or password")
	assert.NotEmpty(t, rec.lastError)
}

func TestHandleGoogleCallback_ManagePasskeys(t *testing.T) {
	token := &tokenInfo{
		Email:   "alice@example.com",
		Name:    "Alice Updated",
		Picture: "http://example.com/alice.jpg",
	}

	provider, db, router, _ := setupPasskeyTestProvider(t, true)
	serv := fakeOIDCServer(t, provider.privateKey, token)
	provider.config.SSO.Google = GoogleLogin{
		ClientID:     "test-client",
		ClientSecret: "test-secret",
	}
	oauth2RequestClient = serv.Client()
	tokenExchangeEndpoint = serv.URL + "/token"
	t.Cleanup(func() {
		serv.Close()
		oauth2RequestClient = http.DefaultClient
		tokenExchangeEndpoint = ""
	})

	// User has no GoogleID; callback should match by email.
	user := createTestUserWithPassword(t, db, "alice", "alice@example.com", "secret123")

	state := "manage-google-state"
	provider.authStateStorage.Set(state, &storage.AuthState{
		Purpose: storage.AuthStatePurposeManagePasskeys,
	})

	q := url.Values{"code": {"auth-code"}, "state": {state}}
	req := httptest.NewRequest(http.MethodGet, "/sso/google/callback?"+q.Encode(), nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	require.Equal(t, http.StatusFound, w.Code)
	assert.Equal(t, "/user/passkeys", w.Header().Get("Location"))

	var found *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == manageSessionCookieName {
			found = c
			break
		}
	}
	require.NotNil(t, found)
	assert.True(t, found.HttpOnly)

	sess, ok := provider.manageSessionStorage.Get(found.Value)
	require.True(t, ok)
	assert.Equal(t, user.ID, sess.UserID)
}

func TestHandlePasskeysAuth_DiscoverableLoginAndUnknownCredential(t *testing.T) {
	provider, db, router, _ := setupPasskeyTestProvider(t, true)
	_, user, auth, _ := seedPasskeyFixture(t, provider, db, true)

	// Begin
	beginW := postJSON(t, router, "/user/passkeys/auth/begin", gin.H{})
	require.Equal(t, http.StatusOK, beginW.Code)
	var beginResp struct {
		SessionID string `json:"session_id"`
		PublicKey struct {
			Challenge string `json:"challenge"`
			RPID      string `json:"rpId"`
		} `json:"publicKey"`
	}
	require.NoError(t, json.Unmarshal(beginW.Body.Bytes(), &beginResp))
	assert.Equal(t, testPasskeyRPID, beginResp.PublicKey.RPID)

	// Unknown credential returns 404
	unknownAuth := passkeytest.NewAuthenticator(testPasskeyRPID, testPasskeyOrigin)
	unknownAuth.UserHandle = auth.UserHandle
	unknownW := postJSON(t, router, "/user/passkeys/auth/finish", gin.H{
		"session_id": beginResp.SessionID,
		"credential": unknownAuth.SignAssertion(t, beginResp.PublicKey.Challenge, true),
	})
	assert.Equal(t, http.StatusNotFound, unknownW.Code)
	assert.Contains(t, unknownW.Body.String(), "credential not found")

	// Fresh begin + valid finish creates manage session
	beginW2 := postJSON(t, router, "/user/passkeys/auth/begin", gin.H{})
	require.Equal(t, http.StatusOK, beginW2.Code)
	require.NoError(t, json.Unmarshal(beginW2.Body.Bytes(), &beginResp))

	finishW := postJSON(t, router, "/user/passkeys/auth/finish", gin.H{
		"session_id": beginResp.SessionID,
		"credential": auth.SignAssertion(t, beginResp.PublicKey.Challenge, true),
	})
	require.Equal(t, http.StatusOK, finishW.Code)
	assert.Contains(t, finishW.Body.String(), `"/user/passkeys"`)

	var found *http.Cookie
	for _, c := range finishW.Result().Cookies() {
		if c.Name == manageSessionCookieName {
			found = c
			break
		}
	}
	require.NotNil(t, found)
	sess, ok := provider.manageSessionStorage.Get(found.Value)
	require.True(t, ok)
	assert.Equal(t, user.ID, sess.UserID)
}

func TestHandlePasskeysCSRFAndCRUDAndIsolation(t *testing.T) {
	_, db, router, _ := setupPasskeyTestProvider(t, true)
	createTestUserWithPassword(t, db, "alice", "alice@example.com", "secret123")
	createTestUserWithPassword(t, db, "bob", "bob@example.com", "secret456")

	aliceCookie, aliceCSRF := loginManageSession(t, router, "alice", "secret123")
	bobCookie, bobCSRF := loginManageSession(t, router, "bob", "secret456")

	doAuthJSON := func(method, path string, cookie *http.Cookie, csrf string, body any) *httptest.ResponseRecorder {
		var r *bytes.Reader
		if body != nil {
			b, err := json.Marshal(body)
			require.NoError(t, err)
			r = bytes.NewReader(b)
		} else {
			r = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, r)
		req.Header.Set("Content-Type", "application/json")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}

	// CSRF protection: missing / wrong token returns 403
	assert.Equal(t, http.StatusForbidden, doAuthJSON(http.MethodPost, "/user/passkeys/api/register/begin", aliceCookie, "", nil).Code)
	assert.Equal(t, http.StatusForbidden, doAuthJSON(http.MethodPost, "/user/passkeys/api/register/begin", aliceCookie, "wrong", nil).Code)
	assert.Equal(t, http.StatusForbidden, doAuthJSON(http.MethodPut, "/user/passkeys/api/credentials/some-id", aliceCookie, "", gin.H{"name": "X"}).Code)
	assert.Equal(t, http.StatusForbidden, doAuthJSON(http.MethodDelete, "/user/passkeys/api/credentials/some-id", aliceCookie, "wrong", nil).Code)

	// Registration begin
	regBeginW := doAuthJSON(http.MethodPost, "/user/passkeys/api/register/begin", aliceCookie, aliceCSRF, nil)
	require.Equal(t, http.StatusOK, regBeginW.Code)
	var regBeginResp struct {
		SessionID string `json:"session_id"`
		PublicKey struct {
			Challenge string `json:"challenge"`
			RP        struct {
				ID string `json:"id"`
			} `json:"rp"`
			User struct {
				ID string `json:"id"`
			} `json:"user"`
			AuthenticatorSelection struct {
				AuthenticatorAttachment string `json:"authenticatorAttachment"`
			} `json:"authenticatorSelection"`
		} `json:"publicKey"`
	}
	require.NoError(t, json.Unmarshal(regBeginW.Body.Bytes(), &regBeginResp))
	assert.Equal(t, testPasskeyRPID, regBeginResp.PublicKey.RP.ID)
	assert.Empty(t, regBeginResp.PublicKey.AuthenticatorSelection.AuthenticatorAttachment, "authenticatorAttachment must be omitted")

	userHandle, err := base64.RawURLEncoding.DecodeString(regBeginResp.PublicKey.User.ID)
	require.NoError(t, err)
	auth := passkeytest.NewAuthenticator(testPasskeyRPID, testPasskeyOrigin)
	auth.UserHandle = userHandle

	// Registration finish
	regFinishW := doAuthJSON(http.MethodPost, "/user/passkeys/api/register/finish", aliceCookie, aliceCSRF, gin.H{
		"session_id": regBeginResp.SessionID,
		"name":       "My Laptop",
		"credential": auth.CreateAttestation(t, regBeginResp.PublicKey.Challenge),
	})
	require.Equal(t, http.StatusCreated, regFinishW.Code)
	var created passkeyCredentialDTO
	require.NoError(t, json.Unmarshal(regFinishW.Body.Bytes(), &created))
	assert.Equal(t, "My Laptop", created.Name)
	assert.Equal(t, base64.RawURLEncoding.EncodeToString(auth.CredentialID), created.ID)

	// List credentials
	listW := doAuthJSON(http.MethodGet, "/user/passkeys/api/credentials", aliceCookie, "", nil)
	require.Equal(t, http.StatusOK, listW.Code)
	var listResp struct {
		RPID        string                 `json:"rpId"`
		UserID      string                 `json:"userId"`
		Credentials []passkeyCredentialDTO `json:"credentials"`
	}
	require.NoError(t, json.Unmarshal(listW.Body.Bytes(), &listResp))
	assert.Equal(t, testPasskeyRPID, listResp.RPID)
	assert.NotEmpty(t, listResp.UserID)
	require.Len(t, listResp.Credentials, 1)
	assert.Equal(t, created.ID, listResp.Credentials[0].ID)

	// Cross-user isolation: Bob cannot rename or delete Alice's credential
	assert.Equal(t, http.StatusNotFound, doAuthJSON(http.MethodPut, "/user/passkeys/api/credentials/"+created.ID, bobCookie, bobCSRF, gin.H{"name": "Stolen"}).Code)
	assert.Equal(t, http.StatusNotFound, doAuthJSON(http.MethodDelete, "/user/passkeys/api/credentials/"+created.ID, bobCookie, bobCSRF, nil).Code)

	// Alice renames credential
	renameW := doAuthJSON(http.MethodPut, "/user/passkeys/api/credentials/"+created.ID, aliceCookie, aliceCSRF, gin.H{"name": "Work MacBook"})
	require.Equal(t, http.StatusOK, renameW.Code)
	var renamed passkeyCredentialDTO
	require.NoError(t, json.Unmarshal(renameW.Body.Bytes(), &renamed))
	assert.Equal(t, "Work MacBook", renamed.Name)

	// Alice deletes credential
	delW := doAuthJSON(http.MethodDelete, "/user/passkeys/api/credentials/"+created.ID, aliceCookie, aliceCSRF, nil)
	require.Equal(t, http.StatusOK, delW.Code)

	// Empty list returns [] not null
	listEmptyW := doAuthJSON(http.MethodGet, "/user/passkeys/api/credentials", aliceCookie, "", nil)
	require.Equal(t, http.StatusOK, listEmptyW.Code)
	assert.Contains(t, listEmptyW.Body.String(), `"credentials":[]`)
}

func TestHandlePasskeysLogout(t *testing.T) {
	provider, db, router, _ := setupPasskeyTestProvider(t, true)
	createTestUserWithPassword(t, db, "alice", "alice@example.com", "secret123")
	cookie, csrf := loginManageSession(t, router, "alice", "secret123")

	// Wrong CSRF token rejected
	badForm := url.Values{"csrf_token": {"bad"}}
	badReq := httptest.NewRequest(http.MethodPost, "/user/passkeys/logout", strings.NewReader(badForm.Encode()))
	badReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badReq.AddCookie(cookie)
	badW := httptest.NewRecorder()
	router.ServeHTTP(badW, badReq)
	assert.Equal(t, http.StatusForbidden, badW.Code)

	// Valid logout clears cookie and deletes session
	form := url.Values{"csrf_token": {csrf}}
	req := httptest.NewRequest(http.MethodPost, "/user/passkeys/logout", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(cookie)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	require.Equal(t, http.StatusFound, w.Code)
	assert.Equal(t, "/user/passkeys", w.Header().Get("Location"))

	_, ok := provider.manageSessionStorage.Get(cookie.Value)
	assert.False(t, ok)

	var cleared *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == manageSessionCookieName {
			cleared = c
			break
		}
	}
	require.NotNil(t, cleared)
	assert.Equal(t, -1, cleared.MaxAge)
}

func TestPasskeyLogin_RejectsManagePasskeysState(t *testing.T) {
	provider, _, router, _ := setupPasskeyTestProvider(t, true)
	state := "manage-only-state"
	provider.authStateStorage.Set(state, &storage.AuthState{
		Purpose: storage.AuthStatePurposeManagePasskeys,
	})

	w := postJSON(t, router, "/user/passkey/login/begin", gin.H{"state": state})
	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.Contains(t, w.Body.String(), "invalid state")
}

func TestHandleLogin_RejectsManagePasskeysState(t *testing.T) {
	provider, db, router, _ := setupPasskeyTestProvider(t, true)
	createTestUserWithPassword(t, db, "alice", "alice@example.com", "secret123")
	state := "manage-only-password-state"
	provider.authStateStorage.Set(state, &storage.AuthState{
		Purpose: storage.AuthStatePurposeManagePasskeys,
	})

	form := url.Values{
		"username": {"alice"},
		"password": {"secret123"},
		"state":    {state},
	}
	req := httptest.NewRequest(http.MethodPost, "/user/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.Contains(t, w.Body.String(), "Invalid state")
}
