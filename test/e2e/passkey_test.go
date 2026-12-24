package e2e

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/goccy/go-yaml"
	"github.com/stretchr/testify/require"

	"github.com/charleshuang3/caddypaw/pkg/authn/handlers/oidc"
	"github.com/charleshuang3/caddypaw/pkg/authn/handlers/oidc/passkeytest"
	authntestdata "github.com/charleshuang3/caddypaw/pkg/authn/testdata"
	"github.com/charleshuang3/caddypaw/test/e2e/testenv"
)

var csrfInputPattern = regexp.MustCompile(`name="csrf_token"\s+value="([^"]+)"`)

func postJSONWithOrigin(t *testing.T, client *http.Client, origin, targetURL string, body any, headers map[string]string) (*http.Response, []byte) {
	t.Helper()

	raw, err := json.Marshal(body)
	require.NoError(t, err)

	req, err := http.NewRequest(http.MethodPost, targetURL, bytes.NewReader(raw))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", origin)
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := client.Do(req)
	require.NoError(t, err)
	respBody, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	_ = resp.Body.Close()
	return resp, respBody
}

func findCookie(resp *http.Response, name string) *http.Cookie {
	for _, c := range resp.Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// writePasskeyGatewayYAML writes a gateway authn.yaml whose auth_url points at
// the Caddy gateway (rather than directly at authn) so /oauth2/authorize is
// also inspected by paw_waf.
func writePasskeyGatewayYAML(t *testing.T, c *testenv.Cluster, passkeyOrigin string) string {
	t.Helper()
	cfg := map[string]any{
		"issuer":                c.AuthnURL + "/oauth2",
		"auth_url":              passkeyOrigin + "/oauth2/authorize",
		"token_url":             c.AuthnURL + "/oauth2/token",
		"non_oidc_userinfo_url": c.AuthnURL + "/user/info",
		"firewall_url":          c.FirewallURL,
		"public_key_pem":        authntestdata.PublicKeyPEM,
	}
	data, err := yaml.Marshal(cfg)
	require.NoError(t, err)
	p := filepath.Join(t.TempDir(), "authn.yaml")
	require.NoError(t, os.WriteFile(p, data, 0o600))
	return p
}

// TestPasskeyOIDCLoginAndWAF exercises passkey registration and OIDC login
// end-to-end through Caddy with `paw_waf { preset default }` (OWASP CRS 4.x)
// sitting in front of the authn WebAuthn endpoints and `paw_auth` protecting
// the upstream app.
func TestPasskeyOIDCLoginAndWAF(t *testing.T) {
	// Derive the bind host and port from testenv.GatewayPort. Use "localhost"
	// rather than "127.0.0.1" for the origin and RP ID because WebAuthn rejects
	// IP-address RP IDs.
	bindHost, port, err := net.SplitHostPort(testenv.GatewayPort)
	require.NoError(t, err)
	passkeyOrigin := "http://localhost:" + port

	c := testenv.New(
		t,
		testenv.WithPasskey(oidc.PasskeyConfig{
			RPID:      "localhost",
			RPOrigins: []string{passkeyOrigin},
		}),
		testenv.WithAllowPasskeyLogin(true),
	)
	gwYAML := writePasskeyGatewayYAML(t, c, passkeyOrigin)

	caddyfile := `{
	authn_yaml_file {authn_yaml_file}
	order paw_waf before basic_auth
	order paw_auth before basic_auth
	skip_install_trust
}

{passkey_origin} {
	bind {bind_host}

	@authn path /user/* /oauth2/* /sso/* /static/*
	handle @authn {
		paw_waf {
			preset default
		}
		reverse_proxy {authn}
	}

	handle {
		paw_auth {
			server_cookies
			client_id e2e-client
			client_secret e2e-secret
			roles admin
			callback_url {passkey_origin}/paw/callback
		}
		reverse_proxy {upstream}
	}
}
`
	replacer := strings.NewReplacer(
		"{authn_yaml_file}", gwYAML,
		"{passkey_origin}", passkeyOrigin,
		"{bind_host}", bindHost,
	)
	c.StartCaddy(replacer.Replace(caddyfile))

	client := c.Client()
	auth := passkeytest.NewAuthenticator("localhost", passkeyOrigin)

	// 1. Password login on the passkey management page sets paw_manage_session.
	form := url.Values{
		"username": {testenv.TestUsername},
		"password": {testenv.TestPassword},
	}
	loginReq, err := http.NewRequest(http.MethodPost, passkeyOrigin+"/user/passkeys/login", strings.NewReader(form.Encode()))
	require.NoError(t, err)
	loginReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	loginReq.Header.Set("Origin", passkeyOrigin)
	loginResp, err := client.Do(loginReq)
	require.NoError(t, err)
	loginBody, err := io.ReadAll(loginResp.Body)
	require.NoError(t, err)
	_ = loginResp.Body.Close()
	require.Equal(t, http.StatusFound, loginResp.StatusCode, "body: %s", string(loginBody))
	require.NotNil(t, findCookie(loginResp, "paw_manage_session"), "expected paw_manage_session cookie")

	// 2. Fetch GET /user/passkeys and extract CSRF token.
	manageResp, err := client.Get(passkeyOrigin + "/user/passkeys")
	require.NoError(t, err)
	manageBody, err := io.ReadAll(manageResp.Body)
	require.NoError(t, err)
	_ = manageResp.Body.Close()
	require.Equal(t, http.StatusOK, manageResp.StatusCode)
	csrfMatches := csrfInputPattern.FindStringSubmatch(string(manageBody))
	require.Len(t, csrfMatches, 2, "expected csrf_token hidden input on /user/passkeys")
	csrfToken := csrfMatches[1]

	// Positive control: prove paw_waf { preset default } is actively inspecting
	// the authn routes before exercising WebAuthn flows through it.
	wafResp, err := client.Get(passkeyOrigin + "/user/passkeys?q=" + url.QueryEscape("1 UNION SELECT 1"))
	require.NoError(t, err)
	_ = wafResp.Body.Close()
	require.Equal(t, http.StatusForbidden, wafResp.StatusCode, "expected paw_waf to block SQLi probe on /user/passkeys")

	// 3. Register a passkey through paw_waf { preset default }.
	regBeginResp, regBeginBody := postJSONWithOrigin(
		t,
		client,
		passkeyOrigin,
		passkeyOrigin+"/user/passkeys/api/register/begin",
		map[string]any{},
		map[string]string{"X-CSRF-Token": csrfToken},
	)
	require.Equal(t, http.StatusOK, regBeginResp.StatusCode, "register/begin body: %s", string(regBeginBody))

	var regBegin struct {
		SessionID string `json:"session_id"`
		PublicKey struct {
			Challenge string `json:"challenge"`
			User      struct {
				ID string `json:"id"`
			} `json:"user"`
		} `json:"publicKey"`
	}
	require.NoError(t, json.Unmarshal(regBeginBody, &regBegin))
	require.NotEmpty(t, regBegin.SessionID)
	require.NotEmpty(t, regBegin.PublicKey.Challenge)
	require.NotEmpty(t, regBegin.PublicKey.User.ID)

	userHandle, err := base64.RawURLEncoding.DecodeString(regBegin.PublicKey.User.ID)
	require.NoError(t, err)
	auth.UserHandle = userHandle

	attestation := auth.CreateAttestation(t, regBegin.PublicKey.Challenge)
	regFinishResp, regFinishBody := postJSONWithOrigin(
		t,
		client,
		passkeyOrigin,
		passkeyOrigin+"/user/passkeys/api/register/finish",
		map[string]any{
			"session_id": regBegin.SessionID,
			"name":       "E2E Soft Authenticator",
			"credential": attestation,
		},
		map[string]string{"X-CSRF-Token": csrfToken},
	)
	require.Equal(t, http.StatusCreated, regFinishResp.StatusCode, "register/finish body: %s", string(regFinishBody))

	// 4. Access protected upstream GET /app/ -> 302 to /oauth2/authorize.
	appResp, err := client.Get(passkeyOrigin + "/app/")
	require.NoError(t, err)
	_ = appResp.Body.Close()
	require.Equal(t, http.StatusFound, appResp.StatusCode)
	authLoc := appResp.Header.Get("Location")
	require.Contains(t, authLoc, passkeyOrigin+"/oauth2/authorize")

	// 5. Follow redirect to login page -> extract state and verify passkey UI.
	loginPageResp, err := client.Get(authLoc)
	require.NoError(t, err)
	loginPageBody, err := io.ReadAll(loginPageResp.Body)
	require.NoError(t, err)
	_ = loginPageResp.Body.Close()
	require.Equal(t, http.StatusOK, loginPageResp.StatusCode)
	pageHTML := string(loginPageBody)
	require.Contains(t, pageHTML, "Sign in with Passkey")
	require.Contains(t, pageHTML, "Manage Passkeys")

	authURL, err := url.Parse(authLoc)
	require.NoError(t, err)
	state := authURL.Query().Get("state")
	require.NotEmpty(t, state)

	// 6. Authenticate via passkey through paw_waf { preset default }.
	loginBeginResp, loginBeginBody := postJSONWithOrigin(
		t,
		client,
		passkeyOrigin,
		passkeyOrigin+"/user/passkey/login/begin",
		map[string]any{"state": state},
		nil,
	)
	require.Equal(t, http.StatusOK, loginBeginResp.StatusCode, "login/begin body: %s", string(loginBeginBody))

	var loginBegin struct {
		SessionID string `json:"session_id"`
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	require.NoError(t, json.Unmarshal(loginBeginBody, &loginBegin))
	require.NotEmpty(t, loginBegin.SessionID)
	require.NotEmpty(t, loginBegin.PublicKey.Challenge)

	assertion := auth.SignAssertion(t, loginBegin.PublicKey.Challenge, true)
	loginFinishResp, loginFinishBody := postJSONWithOrigin(
		t,
		client,
		passkeyOrigin,
		passkeyOrigin+"/user/passkey/login/finish",
		map[string]any{
			"session_id": loginBegin.SessionID,
			"state":      state,
			"credential": assertion,
		},
		nil,
	)
	require.Equal(t, http.StatusOK, loginFinishResp.StatusCode, "login/finish body: %s", string(loginFinishBody))

	var loginFinish struct {
		RedirectURL string `json:"redirect_url"`
	}
	require.NoError(t, json.Unmarshal(loginFinishBody, &loginFinish))
	require.Contains(t, loginFinish.RedirectURL, passkeyOrigin+"/paw/callback?")

	// 7. Follow callback URL -> 302 back to /app/ with pwa_tok and pwa_ref cookies.
	cbResp, err := client.Get(loginFinish.RedirectURL)
	require.NoError(t, err)
	_ = cbResp.Body.Close()
	require.Equal(t, http.StatusFound, cbResp.StatusCode)
	require.Equal(t, "/app/", cbResp.Header.Get("Location"))
	require.NotNil(t, findCookie(cbResp, "pwa_tok"), "expected pwa_tok cookie")
	require.NotNil(t, findCookie(cbResp, "pwa_ref"), "expected pwa_ref cookie")

	// 8. Access GET /app/ with cookies -> 200 OK from upstream.
	finalResp, err := client.Get(passkeyOrigin + "/app/")
	require.NoError(t, err)
	finalBody, err := io.ReadAll(finalResp.Body)
	require.NoError(t, err)
	_ = finalResp.Body.Close()
	require.Equal(t, http.StatusOK, finalResp.StatusCode)
	require.Equal(t, "hello from upstream", string(finalBody))
	require.NotEmpty(t, c.Upstream.Requests())
}
