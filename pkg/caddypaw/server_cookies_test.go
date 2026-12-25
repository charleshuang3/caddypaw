package caddypaw

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"bitbucket.org/creachadair/stringset"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"golang.org/x/oauth2"

	"github.com/charleshuang3/caddypaw/pkg/caddypaw/config"
	"github.com/charleshuang3/caddypaw/pkg/caddypaw/testdata"
)

func validUser() *userInfo {
	return &userInfo{
		Username: "testuser",
		Name:     "Test User",
		Roles:    "admin user",
		Email:    "test@example.com",
		Picture:  "http://example.com/pic.jpg",
		roles:    stringset.New("admin", "user"),
	}
}

func TestAuthModule_validateJWT_Success(t *testing.T) {
	authModule := &authModule{
		ClientID:  "test-client",
		publicKey: testdata.PublicKey,
		authnConfig: &config.AuthnConfig{
			Issuer: "test-issuer",
		},
		logger: zap.NewNop(), // Use a no-op logger for tests
	}

	u := validUser()

	token := genAccessToken(t, "test-issuer", time.Now().Add(time.Minute), "test-client", u)
	u, err := authModule.validateJWT(token)

	require.NoError(t, err)
	require.NotNil(t, u)
	assert.Equal(t, u.Username, u.Username)
	assert.Equal(t, u.Name, u.Name)
	assert.Equal(t, u.Roles, u.Roles)
	assert.Equal(t, u.Email, u.Email)
	assert.Equal(t, u.Picture, u.Picture)
	assert.True(t, u.roles.Contains("admin"))
	assert.True(t, u.roles.Contains("user"))
}

func TestAuthModule_validateJWT_Error(t *testing.T) {
	authModule := &authModule{
		ClientID:  "test-client-id",
		publicKey: testdata.PublicKey,
		authnConfig: &config.AuthnConfig{
			Issuer: "test-issuer",
		},
		logger: zap.NewNop(), // Use a no-op logger for tests
	}

	type testCase struct {
		name        string
		issuer      string
		expiration  time.Duration
		clientID    string
		user        *userInfo
		modifyToken func(string) string // Optional: function to modify the token after generation
		assertErr   func(t *testing.T, err error)
	}

	tests := []testCase{
		{
			name:       "Expired Token",
			issuer:     authModule.authnConfig.Issuer,
			expiration: -time.Hour,
			clientID:   "test-client-id",
			user:       validUser(),
			assertErr: func(t *testing.T, err error) {
				assert.True(t, errors.Is(err, jwt.TokenExpiredError()))
			},
		},
		{
			name:       "Invalid Issuer",
			issuer:     "invalid-issuer",
			expiration: time.Hour,
			clientID:   "test-client-id",
			user:       validUser(),
			assertErr: func(t *testing.T, err error) {
				assert.EqualError(t, err, "invalid issuer")
			},
		},
		{
			name:       "No Subject",
			issuer:     authModule.authnConfig.Issuer,
			expiration: time.Hour,
			clientID:   "test-client-id",
			user:       func() *userInfo { u := validUser(); u.Username = ""; return u }(),
			assertErr: func(t *testing.T, err error) {
				assert.EqualError(t, err, "no subject in token")
			},
		},
		{
			name:       "Missing Name Claim",
			issuer:     authModule.authnConfig.Issuer,
			expiration: time.Hour,
			clientID:   "test-client-id",
			user:       func() *userInfo { u := validUser(); u.Name = ""; return u }(),
			assertErr: func(t *testing.T, err error) {
				assert.ErrorContains(t, err, `field "name" not found`)
			},
		},
		{
			name:       "Missing Roles Claim",
			issuer:     authModule.authnConfig.Issuer,
			expiration: time.Hour,
			clientID:   "test-client-id",
			user:       func() *userInfo { u := validUser(); u.Roles = ""; return u }(),
			assertErr: func(t *testing.T, err error) {
				assert.ErrorContains(t, err, `field "roles" not found`)
			},
		},
		{
			name:       "Missing Email Claim",
			issuer:     authModule.authnConfig.Issuer,
			expiration: time.Hour,
			clientID:   "test-client-id",
			user:       func() *userInfo { u := validUser(); u.Email = ""; return u }(),
			assertErr: func(t *testing.T, err error) {
				assert.ErrorContains(t, err, `field "email" not found`)
			},
		},
		{
			name:       "Missing Picture Claim",
			issuer:     authModule.authnConfig.Issuer,
			expiration: time.Hour,
			clientID:   "test-client-id",
			user:       func() *userInfo { u := validUser(); u.Picture = ""; return u }(),
			assertErr: func(t *testing.T, err error) {
				assert.ErrorContains(t, err, `field "picture" not found`)
			},
		},
		{
			name:       "Invalid Audience",
			issuer:     authModule.authnConfig.Issuer,
			expiration: time.Hour,
			clientID:   "invalid-client",
			user:       validUser(),
			assertErr: func(t *testing.T, err error) {
				assert.ErrorContains(t, err, "invalid audience")
			},
		},
		{
			name:       "No Audience",
			issuer:     authModule.authnConfig.Issuer,
			expiration: time.Hour,
			clientID:   "",
			user:       validUser(),
			assertErr: func(t *testing.T, err error) {
				assert.ErrorContains(t, err, "no audience")
			},
		},
		{
			name:       "Invalid Signature",
			issuer:     authModule.authnConfig.Issuer,
			expiration: time.Hour,
			clientID:   "test-client-id",
			user:       validUser(),
			modifyToken: func(token string) string {
				if token[len(token)-1] == 'A' {
					return token[:len(token)-1] + "B"
				}
				return token[:len(token)-1] + "A"
			},
			assertErr: func(t *testing.T, err error) {
				assert.ErrorContains(t, err, "signature verification failed")
			},
		},
	}

	for _, tc := range tests {
		tc := tc // capture range variable
		t.Run(tc.name, func(t *testing.T) {
			token := genAccessToken(t, tc.issuer, time.Now().Add(tc.expiration), tc.clientID, tc.user)
			if tc.modifyToken != nil {
				token = tc.modifyToken(token)
			}

			_, err := authModule.validateJWT(token)

			require.Error(t, err)
			tc.assertErr(t, err)
		})
	}
}

func TestCheckServerCookies_redirectToAuthorize(t *testing.T) {
	_, testServer := setupMockAuthnServer(t)
	a := newAuthModule(t, testServer, authTypeServerCookies)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/", nil)

	code, user, err := a.checkServerCookies(w, r, nil)

	require.NoError(t, err)
	assert.Equal(t, http.StatusFound, code)
	assert.Nil(t, user)

	assert.Equal(t, http.StatusFound, w.Code)
	location := w.Header().Get("Location")
	require.NotEmpty(t, location)
	assert.Equal(t, a.authnConfig.AuthURL, strings.Split(location, "?")[0])

	urlLocation, err := url.Parse(location)
	require.NoError(t, err)

	q := urlLocation.Query()
	assert.Equal(t, a.oauth2Config.RedirectURL, q.Get("redirect_uri"))
	assert.Equal(t, a.ClientID, q.Get("client_id"))

	state := q.Get("state")
	assert.NotEmpty(t, state)

	a.stateCache.Wait()
	storedURL, ok := a.getState(state)
	require.True(t, ok)
	assert.Equal(t, "/", storedURL)
}

func TestCheckServerCookies_redirectToAuthorize_Ajax(t *testing.T) {
	_, testServer := setupMockAuthnServer(t)
	a := newAuthModule(t, testServer, authTypeServerCookies)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("X-Requested-With", "XMLHttpRequest")

	code, user, err := a.checkServerCookies(w, r, nil)

	require.NoError(t, err)
	assert.Equal(t, http.StatusUnauthorized, code)
	assert.Nil(t, user)

	assert.Equal(t, http.StatusUnauthorized, w.Code)
	redirectURL := w.Header().Get("X-Redirect-URL")
	assert.Empty(t, redirectURL)
}

func TestCheckServerCookies_handleDefaultCallback(t *testing.T) {
	mockServer, testServer := setupMockAuthnServer(t)
	a := newAuthModule(t, testServer, authTypeServerCookies)

	mockServer.user = validUser()
	mockServer.responseCode = http.StatusOK
	originalURL := "http://example.com/path?q=v"
	st := a.storeURLAndGenState(originalURL)
	a.stateCache.Wait()

	w := httptest.NewRecorder()

	q := url.Values{}
	q.Set("code", "test-code")
	q.Set("state", st)

	_url := defaultCallbackURL + "?" + q.Encode()
	r := httptest.NewRequest(http.MethodGet, _url, nil)

	code, user, err := a.checkServerCookies(w, r, nil)
	require.NoError(t, err)
	assert.Nil(t, user)
	assert.Equal(t, http.StatusFound, code)
	assert.Equal(t, originalURL, w.Header().Get("Location"))

	assert.Len(t, mockServer.tokenRequests, 1)

	// state should be deleted
	a.stateCache.Wait()
	_, ok := a.getState(st)
	assert.False(t, ok)

	// cookies is set
	cookies := w.Result().Cookies()
	m := make(map[string]string)
	for _, c := range cookies {
		m[c.Name] = c.Value
	}

	assert.NotEmpty(t, m[cookieKeyAccessToken])
	assert.NotEmpty(t, m[cookieKeyRefreshToken])
}

func TestCheckServerCookies_handleDefaultCallback_Error(t *testing.T) {
	mockServer, testServer := setupMockAuthnServer(t)
	a := newAuthModule(t, testServer, authTypeServerCookies)

	type testCase struct {
		name           string
		code           string
		state          string
		mockServerCode int
		setup          func() // setup for test case
		assertCode     int
		expectErr      bool
		assertErr      string
	}

	tests := []testCase{
		{
			name:       "No Code",
			code:       "",
			state:      "some-state",
			assertCode: http.StatusBadRequest,
			expectErr:  true,
			assertErr:  "no code",
		},
		{
			name:       "No State",
			code:       "some-code",
			state:      "",
			assertCode: http.StatusBadRequest,
			expectErr:  true,
			assertErr:  "no state",
		},
		{
			name:       "Invalid State",
			code:       "some-code",
			state:      "invalid-state",
			assertCode: http.StatusFound,
			expectErr:  false,
		},
		{
			name:           "Mock Server 401 invalid_grant",
			code:           "some-code",
			state:          a.storeURLAndGenState("http://example.com"),
			mockServerCode: http.StatusUnauthorized,
			setup: func() {
				mockServer.responseCode = http.StatusUnauthorized
				mockServer.errorCode = "invalid_grant"
			},
			assertCode: http.StatusUnauthorized,
			expectErr:  true,
			assertErr:  "oauth2: \"invalid_grant\"",
		},
		{
			name:           "Mock Server 500",
			code:           "some-code",
			state:          a.storeURLAndGenState("http://example.com"),
			mockServerCode: http.StatusInternalServerError,
			setup: func() {
				mockServer.responseCode = http.StatusInternalServerError
				mockServer.errorCode = ""
			},
			assertCode: http.StatusBadGateway,
			expectErr:  true,
			assertErr:  "oauth2: cannot fetch token",
		},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			if tc.setup != nil {
				tc.setup()
			}

			w := httptest.NewRecorder()
			q := url.Values{}
			q.Set("code", tc.code)
			q.Set("state", tc.state)
			_url := defaultCallbackURL + "?" + q.Encode()
			r := httptest.NewRequest(http.MethodGet, _url, nil)

			a.stateCache.Wait()
			code, user, err := a.checkServerCookies(w, r, nil)

			assert.Equal(t, tc.assertCode, code)
			assert.Nil(t, user)
			if tc.expectErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.assertErr)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestCheckServerCookies_refreshToken(t *testing.T) {
	mockServer, testServer := setupMockAuthnServer(t)
	a := newAuthModule(t, testServer, authTypeServerCookies)

	// 1. Generate an expired access token and a valid refresh token.
	expiredAccessToken := genAccessToken(t, a.authnConfig.Issuer, time.Now().Add(-time.Hour), a.ClientID, validUser())
	refreshToken := "old-refresh-token"

	// 2. Create an httptest.NewRequest with these cookies.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{
		Name:  cookieKeyAccessToken,
		Value: expiredAccessToken,
	})
	req.AddCookie(&http.Cookie{
		Name:  cookieKeyRefreshToken,
		Value: refreshToken,
	})

	// 3. Set the mock server to return a new valid token when Exchange is called.
	// This simulates the token refresh flow.
	mockServer.user = validUser()
	mockServer.responseCode = http.StatusOK

	w := httptest.NewRecorder()

	// 4. Call a.checkServerCookies (which will internally call refreshToken because of the expired access token).
	code, user, err := a.checkServerCookies(w, req, nil)

	// 5. Assert that the response code is http.StatusOK and a valid user is returned.
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, code)
	require.NotNil(t, user)
	assert.Equal(t, validUser().Username, user.Username)

	// 6. Assert that new access and refresh tokens are set in the response cookies.
	cookies := w.Result().Cookies()
	m := make(map[string]string)
	for _, c := range cookies {
		m[c.Name] = c.Value
	}

	assert.NotEmpty(t, m[cookieKeyAccessToken])
	assert.NotEmpty(t, m[cookieKeyRefreshToken])
	assert.NotEqual(t, expiredAccessToken, m[cookieKeyAccessToken])
	assert.NotEqual(t, "old-refresh-token", m[cookieKeyRefreshToken])
}

func TestCheckServerCookies_refreshToken_redirectToAuthorize(t *testing.T) {
	_, testServer := setupMockAuthnServer(t)
	a := newAuthModule(t, testServer, authTypeServerCookies)

	// 1. Generate an expired access token.
	expiredAccessToken := genAccessToken(t, a.authnConfig.Issuer, time.Now().Add(-time.Hour), a.ClientID, validUser())

	// 2. Create an httptest.NewRequest with the expired access token and no refresh token.
	req := httptest.NewRequest(http.MethodGet, "/some/path", nil)
	req.AddCookie(&http.Cookie{
		Name:  cookieKeyAccessToken,
		Value: expiredAccessToken,
	})
	// No refresh token cookie added

	w := httptest.NewRecorder()

	// 3. Call a.checkServerCookies.
	code, user, err := a.checkServerCookies(w, req, nil)

	// 4. Assert that the response code is http.StatusFound and no user is returned.
	require.NoError(t, err)
	assert.Equal(t, http.StatusFound, code)
	assert.Nil(t, user)

	// 5. Assert that the response redirects to the authorize URL.
	assert.Equal(t, http.StatusFound, w.Code)
	location := w.Header().Get("Location")
	require.NotEmpty(t, location)
	assert.Equal(t, a.authnConfig.AuthURL, strings.Split(location, "?")[0])

	urlLocation, err := url.Parse(location)
	require.NoError(t, err)

	q := urlLocation.Query()
	assert.Equal(t, a.oauth2Config.RedirectURL, q.Get("redirect_uri"))
	assert.Equal(t, a.ClientID, q.Get("client_id"))

	state := q.Get("state")
	assert.NotEmpty(t, state)

	a.stateCache.Wait()
	storedURL, ok := a.getState(state)
	require.True(t, ok)
	assert.Equal(t, "/some/path", storedURL)
}

func TestCheckServerCookies_refreshToken_Error(t *testing.T) {
	mockServer, testServer := setupMockAuthnServer(t)
	a := newAuthModule(t, testServer, authTypeServerCookies)

	// 1. Generate an expired access token and a valid refresh token.
	expiredAccessToken := genAccessToken(t, a.authnConfig.Issuer, time.Now().Add(-time.Hour), a.ClientID, validUser())
	refreshToken := "invalid-refresh-token" // This token will cause the mock server to return 401

	// 2. Create an httptest.NewRequest with these cookies.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{
		Name:  cookieKeyAccessToken,
		Value: expiredAccessToken,
	})
	req.AddCookie(&http.Cookie{
		Name:  cookieKeyRefreshToken,
		Value: refreshToken,
	})

	// 3. Set the mock server to return invalid_grant when Exchange is called
	// (simulating an expired or already used refresh token).
	mockServer.responseCode = http.StatusUnauthorized
	mockServer.errorCode = "invalid_grant"

	w := httptest.NewRecorder()

	// 4. Call a.checkServerCookies.
	code, user, err := a.checkServerCookies(w, req, nil)

	// 5. Assert that the gateway restarts the auth flow and returns no error.
	assert.Equal(t, http.StatusFound, code)
	assert.Nil(t, user)
	assert.NoError(t, err)
}

func TestClassifyTokenError(t *testing.T) {
	retrieveErr := func(statusCode int, errorCode string) error {
		return &oauth2.RetrieveError{
			Response:         &http.Response{StatusCode: statusCode},
			ErrorCode:        errorCode,
			ErrorDescription: "mock token error",
		}
	}

	tests := []struct {
		name        string
		err         error
		restartFlow bool
	}{
		{
			name:        "nil",
			err:         nil,
			restartFlow: false,
		},
		{
			name:        "invalid_grant 400",
			err:         retrieveErr(http.StatusBadRequest, "invalid_grant"),
			restartFlow: true,
		},
		{
			name:        "invalid_grant 401",
			err:         retrieveErr(http.StatusUnauthorized, "invalid_grant"),
			restartFlow: true,
		},
		{
			name:        "invalid_grant without response",
			err:         &oauth2.RetrieveError{ErrorCode: "invalid_grant"},
			restartFlow: true,
		},
		{
			name:        "invalid_client 401",
			err:         retrieveErr(http.StatusUnauthorized, "invalid_client"),
			restartFlow: false,
		},
		{
			name:        "invalid_request 400",
			err:         retrieveErr(http.StatusBadRequest, "invalid_request"),
			restartFlow: false,
		},
		{
			name:        "unauthorized without error code",
			err:         retrieveErr(http.StatusUnauthorized, ""),
			restartFlow: false,
		},
		{
			name:        "server error 500",
			err:         retrieveErr(http.StatusInternalServerError, ""),
			restartFlow: false,
		},
		{
			name:        "rate limited 429",
			err:         retrieveErr(http.StatusTooManyRequests, ""),
			restartFlow: false,
		},
		{
			name:        "network error",
			err:         &url.Error{Op: "Post", Err: errors.New("connection refused")},
			restartFlow: false,
		},
		{
			name:        "wrapped invalid_grant",
			err:         fmt.Errorf("exchange: %w", retrieveErr(http.StatusBadRequest, "invalid_grant")),
			restartFlow: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.restartFlow, classifyTokenError(tt.err))
		})
	}
}

// TestCheckServerCookies_callback_ServerError verifies that a 5xx from the
// authn token endpoint does not trigger a redirect (avoiding loops) but
// returns 502 instead.
func TestCheckServerCookies_callback_ServerError(t *testing.T) {
	mockServer, testServer := setupMockAuthnServer(t)
	a := newAuthModule(t, testServer, authTypeServerCookies)

	mockServer.responseCode = http.StatusInternalServerError
	st := a.storeURLAndGenState("http://example.com/path")
	a.stateCache.Wait()

	w := httptest.NewRecorder()
	q := url.Values{}
	q.Set("code", "test-code")
	q.Set("state", st)
	r := httptest.NewRequest(http.MethodGet, defaultCallbackURL+"?"+q.Encode(), nil)

	code, _, err := a.checkServerCookies(w, r, nil)

	assert.Equal(t, http.StatusBadGateway, code)
	require.Error(t, err)
	assert.Empty(t, w.Header().Get("Location"), "must not redirect on server errors")
}

// TestCheckServerCookies_refreshToken_ServerError verifies the refresh path
// returns 502 on authn 5xx instead of redirecting to authorize.
func TestCheckServerCookies_refreshToken_ServerError(t *testing.T) {
	mockServer, testServer := setupMockAuthnServer(t)
	a := newAuthModule(t, testServer, authTypeServerCookies)

	expiredAccessToken := genAccessToken(t, a.authnConfig.Issuer, time.Now().Add(-time.Hour), a.ClientID, validUser())
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: cookieKeyAccessToken, Value: expiredAccessToken})
	req.AddCookie(&http.Cookie{Name: cookieKeyRefreshToken, Value: "some-refresh-token"})

	mockServer.responseCode = http.StatusInternalServerError

	w := httptest.NewRecorder()
	code, _, err := a.checkServerCookies(w, req, nil)

	assert.Equal(t, http.StatusBadGateway, code)
	require.Error(t, err)
	assert.Empty(t, w.Header().Get("Location"), "must not redirect on server errors")
}

// TestCheckServerCookies_callback_InvalidGrant verifies a stale grant makes the
// callback ask for a new authentication instead of failing with 502.
func TestCheckServerCookies_callback_InvalidGrant(t *testing.T) {
	mockServer, testServer := setupMockAuthnServer(t)
	a := newAuthModule(t, testServer, authTypeServerCookies)

	mockServer.responseCode = http.StatusBadRequest
	mockServer.errorCode = "invalid_grant"
	st := a.storeURLAndGenState("http://example.com/path")
	a.stateCache.Wait()

	w := httptest.NewRecorder()
	q := url.Values{}
	q.Set("code", "test-code")
	q.Set("state", st)
	r := httptest.NewRequest(http.MethodGet, defaultCallbackURL+"?"+q.Encode(), nil)

	code, _, err := a.checkServerCookies(w, r, nil)

	assert.Equal(t, http.StatusUnauthorized, code)
	require.Error(t, err)
	assert.Empty(t, w.Header().Get("Location"), "must not redirect from the callback")
}

// TestCheckServerCookies_refreshToken_InvalidClient verifies that a
// misconfigured client does not restart the auth flow: doing so would loop.
func TestCheckServerCookies_refreshToken_InvalidClient(t *testing.T) {
	mockServer, testServer := setupMockAuthnServer(t)
	a := newAuthModule(t, testServer, authTypeServerCookies)

	expiredAccessToken := genAccessToken(t, a.authnConfig.Issuer, time.Now().Add(-time.Hour), a.ClientID, validUser())
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: cookieKeyAccessToken, Value: expiredAccessToken})
	req.AddCookie(&http.Cookie{Name: cookieKeyRefreshToken, Value: "some-refresh-token"})

	mockServer.responseCode = http.StatusUnauthorized
	mockServer.errorCode = "invalid_client"

	w := httptest.NewRecorder()
	code, _, err := a.checkServerCookies(w, req, nil)

	assert.Equal(t, http.StatusBadGateway, code)
	require.Error(t, err)
	assert.Empty(t, w.Header().Get("Location"), "must not redirect when the gateway credentials are rejected")
}

// TestCheckServerCookies_refreshToken_InvalidGrant verifies the refresh path
// restarts the auth flow when the refresh token is gone.
func TestCheckServerCookies_refreshToken_InvalidGrant(t *testing.T) {
	mockServer, testServer := setupMockAuthnServer(t)
	a := newAuthModule(t, testServer, authTypeServerCookies)

	expiredAccessToken := genAccessToken(t, a.authnConfig.Issuer, time.Now().Add(-time.Hour), a.ClientID, validUser())
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: cookieKeyAccessToken, Value: expiredAccessToken})
	req.AddCookie(&http.Cookie{Name: cookieKeyRefreshToken, Value: "some-refresh-token"})

	mockServer.responseCode = http.StatusUnauthorized
	mockServer.errorCode = "invalid_grant"

	w := httptest.NewRecorder()
	code, _, err := a.checkServerCookies(w, req, nil)

	assert.Equal(t, http.StatusFound, code)
	require.NoError(t, err)
	assert.Contains(t, w.Header().Get("Location"), "/oauth2/authorize")
}

// TestCheckServerCookies_callback_AuthorizeError verifies that an authorize
// request rejected by authn (RFC 6749 §4.1.2.1) is answered with an error and
// neither redirects nor reports the client's IP to the firewall.
// The regression it guards: the callback used to see a missing code and report
// the client as a hacker.
func TestCheckServerCookies_callback_AuthorizeError(t *testing.T) {
	mockServer, testServer := setupMockAuthnServer(t)
	a := newAuthModule(t, testServer, authTypeServerCookies)

	q := url.Values{}
	q.Set("error", "invalid_scope")
	q.Set("error_description", "Invalid scope")
	q.Set("state", "some-state")
	r := httptest.NewRequest(http.MethodGet, defaultCallbackURL+"?"+q.Encode(), nil)

	w := httptest.NewRecorder()
	code, _, err := a.checkServerCookies(w, r, nil)

	assert.Equal(t, http.StatusBadRequest, code)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid_scope")
	assert.Empty(t, w.Header().Get("Location"), "must not redirect on a rejected authorize request")
	assert.Empty(t, mockServer.firewallRequests, "must not report a rejected authorize request to the firewall")
	assert.Empty(t, mockServer.tokenRequests, "must not exchange a code")
}

func TestCheckServerCookies_withAccessToken(t *testing.T) {
	_, testServer := setupMockAuthnServer(t)
	a := newAuthModule(t, testServer, authTypeServerCookies)

	type testCase struct {
		name         string
		accessToken  string
		expectedCode int
		expectedUser *userInfo
		assertErr    func(t *testing.T, err error)
	}

	validTok := genAccessToken(t, a.authnConfig.Issuer, time.Now().Add(time.Minute), a.ClientID, validUser())
	invalidTok := genAccessToken(t, a.authnConfig.Issuer, time.Now().Add(time.Minute), a.ClientID, validUser())
	if invalidTok[len(invalidTok)-1] == 'A' {
		invalidTok = invalidTok[:len(invalidTok)-1] + "B"
	} else {
		invalidTok = invalidTok[:len(invalidTok)-1] + "A"
	}

	tests := []testCase{
		{
			name:         "Valid Access Token",
			accessToken:  validTok,
			expectedCode: http.StatusOK,
			expectedUser: validUser(),
			assertErr: func(t *testing.T, err error) {
				require.NoError(t, err)
			},
		},
		{
			name:         "Invalid Access Token (Signature)",
			accessToken:  invalidTok,
			expectedCode: http.StatusUnauthorized,
			expectedUser: nil,
			assertErr: func(t *testing.T, err error) {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "signature verification failed")
			},
		},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.AddCookie(&http.Cookie{
				Name:  cookieKeyAccessToken,
				Value: tc.accessToken,
			})

			code, user, err := a.checkServerCookies(w, req, nil)

			assert.Equal(t, tc.expectedCode, code)
			if tc.expectedUser != nil {
				require.NotNil(t, user)
				assert.Equal(t, tc.expectedUser.Username, user.Username)
			} else {
				assert.Nil(t, user)
			}
			tc.assertErr(t, err)
		})
	}
}

func TestCheckServerCookies_DeprecatedPublicKey(t *testing.T) {
	_, testServer := setupMockAuthnServer(t)
	a := newAuthModule(t, testServer, authTypeServerCookies)

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	rsaPubDER, err := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	require.NoError(t, err)
	rsaPubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: rsaPubDER}))

	dk, err := config.ParseDeprecatedPublicKey(rsaPubPEM)
	require.NoError(t, err)
	a.deprecatedPublicKeys = []config.DeprecatedPublicKey{dk}

	privJWK, err := jwk.Import(rsaKey)
	require.NoError(t, err)

	signRSA := func(issuer, audience string, exp time.Time) string {
		t.Helper()
		tok, err := jwt.NewBuilder().
			Issuer(issuer).
			IssuedAt(time.Now().Add(-time.Hour)).
			Expiration(exp).
			Audience([]string{audience}).
			Subject("testuser").
			Claim("name", "Test User").
			Claim("roles", "admin").
			Claim("email", "test@example.com").
			Claim("picture", "http://example.com/pic.jpg").
			Build()
		require.NoError(t, err)
		signed, err := jwt.Sign(tok, jwt.WithKey(jwa.RS256(), privJWK))
		require.NoError(t, err)
		return string(signed)
	}

	t.Run("unexpired deprecated RS256 token is accepted with user claims and no violation", func(t *testing.T) {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/protected", nil)
		req.AddCookie(&http.Cookie{Name: cookieKeyAccessToken, Value: signRSA(a.authnConfig.Issuer, a.ClientID, time.Now().Add(time.Hour))})
		v := &violations{}

		code, user, err := a.checkServerCookies(w, req, v)
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, code)
		require.NotNil(t, user)
		assert.Equal(t, "testuser", user.Username)
		assert.Equal(t, "Test User", user.Name)
		assert.Equal(t, "admin", user.Roles)
		assert.Equal(t, "test@example.com", user.Email)
		assert.Equal(t, "http://example.com/pic.jpg", user.Picture)
		assert.Empty(t, v.authReason)
	})

	t.Run("expired deprecated RS256 token triggers refresh redirect without violation", func(t *testing.T) {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/protected", nil)
		req.AddCookie(&http.Cookie{Name: cookieKeyAccessToken, Value: signRSA(a.authnConfig.Issuer, a.ClientID, time.Now().Add(-time.Hour))})
		v := &violations{}

		code, user, err := a.checkServerCookies(w, req, v)
		require.NoError(t, err)
		assert.Equal(t, http.StatusFound, code)
		assert.Nil(t, user)
		assert.Contains(t, w.Header().Get("Location"), "/oauth2/authorize")
		assert.Empty(t, v.authReason)
	})

	t.Run("tampered RS256 token still returns 401 and records violation", func(t *testing.T) {
		tok := signRSA(a.authnConfig.Issuer, a.ClientID, time.Now().Add(time.Hour))
		// Mutate a non-trailing character in the signature (the final base64url
		// character of a 256-byte RSA signature carries unused padding bits).
		idx := len(tok) - 10
		if tok[idx] == 'A' {
			tok = tok[:idx] + "B" + tok[idx+1:]
		} else {
			tok = tok[:idx] + "A" + tok[idx+1:]
		}

		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/protected", nil)
		req.AddCookie(&http.Cookie{Name: cookieKeyAccessToken, Value: tok})
		v := &violations{}

		code, user, err := a.checkServerCookies(w, req, v)
		require.Error(t, err)
		assert.Equal(t, http.StatusUnauthorized, code)
		assert.Nil(t, user)
		assert.NotEmpty(t, v.authReason)
	})

	t.Run("deprecated token with wrong issuer still returns 401 and records violation", func(t *testing.T) {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/protected", nil)
		req.AddCookie(&http.Cookie{Name: cookieKeyAccessToken, Value: signRSA("https://evil.example.com/oauth2", a.ClientID, time.Now().Add(time.Hour))})
		v := &violations{}

		code, user, err := a.checkServerCookies(w, req, v)
		require.Error(t, err)
		assert.Equal(t, http.StatusUnauthorized, code)
		assert.Nil(t, user)
		assert.NotEmpty(t, v.authReason)
	})

	t.Run("deprecated token with wrong audience still returns 401 and records violation", func(t *testing.T) {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/protected", nil)
		req.AddCookie(&http.Cookie{Name: cookieKeyAccessToken, Value: signRSA(a.authnConfig.Issuer, "other-client", time.Now().Add(time.Hour))})
		v := &violations{}

		code, user, err := a.checkServerCookies(w, req, v)
		require.Error(t, err)
		assert.Equal(t, http.StatusUnauthorized, code)
		assert.Nil(t, user)
		assert.NotEmpty(t, v.authReason)
	})

	t.Run("unexpired deprecated ES384 P-384 token is accepted with user claims and no violation", func(t *testing.T) {
		oldECKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		require.NoError(t, err)
		oldECDER, err := x509.MarshalPKIXPublicKey(&oldECKey.PublicKey)
		require.NoError(t, err)
		oldECPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: oldECDER}))

		oldDK, err := config.ParseDeprecatedPublicKey(oldECPEM)
		require.NoError(t, err)
		prevKeys := a.deprecatedPublicKeys
		a.deprecatedPublicKeys = []config.DeprecatedPublicKey{oldDK}
		defer func() { a.deprecatedPublicKeys = prevKeys }()

		oldPrivJWK, err := jwk.Import(oldECKey)
		require.NoError(t, err)
		tok, err := jwt.NewBuilder().
			Issuer(a.authnConfig.Issuer).
			IssuedAt(time.Now().Add(-time.Hour)).
			Expiration(time.Now().Add(time.Hour)).
			Audience([]string{a.ClientID}).
			Subject("testuser").
			Claim("name", "Test User").
			Claim("roles", "admin").
			Claim("email", "test@example.com").
			Claim("picture", "http://example.com/pic.jpg").
			Build()
		require.NoError(t, err)
		signed, err := jwt.Sign(tok, jwt.WithKey(jwa.ES384(), oldPrivJWK))
		require.NoError(t, err)

		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/protected", nil)
		req.AddCookie(&http.Cookie{Name: cookieKeyAccessToken, Value: string(signed)})
		v := &violations{}

		code, user, err := a.checkServerCookies(w, req, v)
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, code)
		require.NotNil(t, user)
		assert.Equal(t, "testuser", user.Username)
		assert.Equal(t, "Test User", user.Name)
		assert.Equal(t, "admin", user.Roles)
		assert.Empty(t, v.authReason)
	})
}

func TestCheckServerCookies_RSAActiveKey(t *testing.T) {
	_, testServer := setupMockAuthnServer(t)
	a := newAuthModule(t, testServer, authTypeServerCookies)

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	privJWK, err := jwk.Import(rsaKey)
	require.NoError(t, err)
	pubJWK, err := privJWK.PublicKey()
	require.NoError(t, err)

	a.publicKey = pubJWK
	a.publicKeyAlg = jwa.RS256()

	tok, err := jwt.NewBuilder().
		Issuer(a.authnConfig.Issuer).
		IssuedAt(time.Now().Add(-time.Hour)).
		Expiration(time.Now().Add(time.Hour)).
		Audience([]string{a.ClientID}).
		Subject("testuser").
		Claim("name", "Test User").
		Claim("roles", "admin").
		Claim("email", "test@example.com").
		Claim("picture", "http://example.com/pic.jpg").
		Build()
	require.NoError(t, err)
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.RS256(), privJWK))
	require.NoError(t, err)

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req.AddCookie(&http.Cookie{Name: cookieKeyAccessToken, Value: string(signed)})
	v := &violations{}

	code, user, err := a.checkServerCookies(w, req, v)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, code)
	require.NotNil(t, user)
	assert.Equal(t, "testuser", user.Username)
	assert.Equal(t, "Test User", user.Name)
	assert.Equal(t, "admin", user.Roles)
	assert.Equal(t, "test@example.com", user.Email)
	assert.Equal(t, "http://example.com/pic.jpg", user.Picture)
	assert.Empty(t, v.authReason)
}
