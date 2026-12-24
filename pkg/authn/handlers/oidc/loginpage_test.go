package oidc

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func useActualLoginPageTemplate(t *testing.T) {
	t.Helper()
	// No need to override, using the actual template defined in loginpage.go
}

func TestRenderLoginPage(t *testing.T) {
	useActualLoginPageTemplate(t)

	// Create a test provider with some configuration
	provider := &OpenIDProvider{
		config: &OIDCProviderConfig{
			Title: "Test Login",
		},
	}

	// Test cases
	tests := []struct {
		name               string
		state              string
		allowPasswordLogin bool
		allowGoogleLogin   bool
		allowPasskeyLogin  bool
		showManagePasskeys bool
		wantTitle          string
		wantState          string
		wantPasswordForm   bool
		wantGoogleButton   bool
		wantPasskeyButton  bool
		wantManageLink     bool
		wantOrDivider      int
		wantRememberChoice bool
		wantWebAuthnAC     bool
	}{
		{
			name:               "valid state with password and google",
			state:              "test-state-123",
			allowPasswordLogin: true,
			allowGoogleLogin:   true,
			wantTitle:          "Test Login",
			wantState:          "test-state-123",
			wantPasswordForm:   true,
			wantGoogleButton:   true,
			wantOrDivider:      1,
			wantRememberChoice: true,
		},
		{
			name:               "valid state with all three login options",
			state:              "test-state-123",
			allowPasswordLogin: true,
			allowGoogleLogin:   true,
			allowPasskeyLogin:  true,
			wantTitle:          "Test Login",
			wantState:          "test-state-123",
			wantPasswordForm:   true,
			wantGoogleButton:   true,
			wantPasskeyButton:  true,
			wantOrDivider:      2,
			wantRememberChoice: true,
			wantWebAuthnAC:     true,
		},
		{
			name:               "valid state with password and passkey",
			state:              "test-state-123",
			allowPasswordLogin: true,
			allowPasskeyLogin:  true,
			wantTitle:          "Test Login",
			wantState:          "test-state-123",
			wantPasswordForm:   true,
			wantPasskeyButton:  true,
			wantOrDivider:      1,
			wantRememberChoice: true,
			wantWebAuthnAC:     true,
		},
		{
			name:               "valid state with passkey and google",
			state:              "test-state-123",
			allowGoogleLogin:   true,
			allowPasskeyLogin:  true,
			wantTitle:          "Test Login",
			wantState:          "test-state-123",
			wantGoogleButton:   true,
			wantPasskeyButton:  true,
			wantOrDivider:      1,
			wantRememberChoice: true,
		},
		{
			name:               "valid state with only passkey login",
			state:              "test-state-123",
			allowPasskeyLogin:  true,
			wantTitle:          "Test Login",
			wantState:          "test-state-123",
			wantPasskeyButton:  true,
			wantOrDivider:      0,
			wantRememberChoice: false,
		},
		{
			name:               "manage passkeys link shown when ShowManagePasskeys is true",
			state:              "test-state-123",
			allowPasskeyLogin:  true,
			showManagePasskeys: true,
			wantTitle:          "Test Login",
			wantState:          "test-state-123",
			wantPasskeyButton:  true,
			wantManageLink:     true,
			wantOrDivider:      0,
			wantRememberChoice: false,
		},
		{
			name:               "valid state with only password login",
			state:              "test-state-123",
			allowPasswordLogin: true,
			allowGoogleLogin:   false,
			wantTitle:          "Test Login",
			wantState:          "test-state-123",
			wantPasswordForm:   true,
			wantGoogleButton:   false,
			wantOrDivider:      0,
		},
		{
			name:               "valid state with only Google login",
			state:              "test-state-123",
			allowPasswordLogin: false,
			allowGoogleLogin:   true,
			wantTitle:          "Test Login",
			wantState:          "test-state-123",
			wantPasswordForm:   false,
			wantGoogleButton:   true,
			wantOrDivider:      0,
		},
		{
			name:               "empty state with no login options",
			state:              "",
			allowPasswordLogin: false,
			allowGoogleLogin:   false,
			wantTitle:          "Test Login",
			wantState:          "",
			wantPasswordForm:   false,
			wantGoogleButton:   false,
			wantOrDivider:      0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Use httptest.ResponseRecorder to capture the output
			w := httptest.NewRecorder()
			err := provider.RenderLoginPage(w, &LoginPageData{
				Title:              provider.config.Title,
				State:              tt.state,
				AllowPasswordLogin: tt.allowPasswordLogin,
				AllowGoogleLogin:   tt.allowGoogleLogin,
				AllowPasskeyLogin:  tt.allowPasskeyLogin,
				ShowManagePasskeys: tt.showManagePasskeys,
			})

			require.NoError(t, err, "RenderLoginPage() should not return an error")

			// Check the response headers for Content-Type
			contentType := w.Header().Get("Content-Type")
			assert.Equal(t, "text/html; charset=utf-8", contentType, "Response Content-Type should be HTML")

			// Check the rendered output
			body := w.Body.String()
			expectedTitle := "<h2 id=\"loginTitle\">" + tt.wantTitle + "</h2>"
			assert.Contains(t, body, expectedTitle, "RenderLoginPage() output should contain title")

			// Check for password form
			if tt.wantPasswordForm {
				assert.Contains(t, body, "id=\"loginForm\"", "RenderLoginPage() output should contain password form when allowed")
				assert.Contains(t, body, "name=\"state\" value=\""+tt.wantState+"\"", "RenderLoginPage() output should contain state in form")
			} else {
				assert.NotContains(t, body, "id=\"loginForm\"", "RenderLoginPage() output should not contain password form when not allowed")
			}

			// Check for webauthn autocomplete on username input
			if tt.wantWebAuthnAC {
				assert.Contains(t, body, "autocomplete=\"username webauthn\"")
				assert.Contains(t, body, "aria-describedby=\"loginTitle\"")
			} else {
				assert.NotContains(t, body, "autocomplete=\"username webauthn\"")
			}

			// Check for passkey login button
			if tt.wantPasskeyButton {
				assert.Contains(t, body, "id=\"passkeyLoginBtn\"")
				assert.Contains(t, body, "id=\"passkeyError\"")
			} else {
				assert.NotContains(t, body, "id=\"passkeyLoginBtn\"")
			}

			// Check for manage passkeys link
			if tt.wantManageLink {
				assert.Contains(t, body, "href=\"/user/passkeys\"")
			} else {
				assert.NotContains(t, body, "href=\"/user/passkeys\"")
			}

			// Check for Google login button
			if tt.wantGoogleButton {
				assert.Contains(t, body, "class=\"google-login-button\"", "RenderLoginPage() output should contain Google login button when allowed")
			} else {
				assert.NotContains(t, body, "class=\"google-login-button\"", "RenderLoginPage() output should not contain Google login button when not allowed")
			}

			// Check exact OR divider count
			assert.Equal(t, tt.wantOrDivider, strings.Count(body, "class=\"or-divider\""), "unexpected number of OR dividers")

			// Remember-my-choice is only offered when there is a choice to remember.
			if tt.wantRememberChoice {
				assert.Contains(t, body, "id=\"rememberChoice\"", "RenderLoginPage() output should contain remember-choice checkbox when multiple login options are allowed")
			} else {
				assert.NotContains(t, body, "id=\"rememberChoice\"", "RenderLoginPage() output should not contain remember-choice checkbox when not multiple login options are allowed")
			}
		})
	}
}

func TestLoginPageDataMultipleLoginMethods(t *testing.T) {
	tests := []struct {
		name     string
		data     LoginPageData
		wantN    int
		wantMult bool
	}{
		{"none", LoginPageData{}, 0, false},
		{"password only", LoginPageData{AllowPasswordLogin: true}, 1, false},
		{"google only", LoginPageData{AllowGoogleLogin: true}, 1, false},
		{"passkey only", LoginPageData{AllowPasskeyLogin: true}, 1, false},
		{"password and google", LoginPageData{AllowPasswordLogin: true, AllowGoogleLogin: true}, 2, true},
		{"password and passkey", LoginPageData{AllowPasswordLogin: true, AllowPasskeyLogin: true}, 2, true},
		{"google and passkey", LoginPageData{AllowGoogleLogin: true, AllowPasskeyLogin: true}, 2, true},
		{"all three", LoginPageData{AllowPasswordLogin: true, AllowGoogleLogin: true, AllowPasskeyLogin: true}, 3, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.wantN, tt.data.LoginMethodCount())
			assert.Equal(t, tt.wantMult, tt.data.MultipleLoginMethods())
		})
	}
}
