package oidc

import (
	"net"
	"net/url"
	"strings"

	"github.com/go-webauthn/webauthn/protocol"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

type GoogleLogin struct {
	ClientID     string `yaml:"client_id"`
	ClientSecret string `yaml:"client_secret"`
	RedirectURI  string `yaml:"redirect_uri"`
}

var (
	// tests use this to override to test server
	tokenExchangeEndpoint string
)

func (g *GoogleLogin) oauth2Config() *oauth2.Config {
	endpoints := google.Endpoint
	if tokenExchangeEndpoint != "" {
		endpoints.TokenURL = tokenExchangeEndpoint
	}

	return &oauth2.Config{
		ClientID:     g.ClientID,
		ClientSecret: g.ClientSecret,
		RedirectURL:  g.RedirectURI,
		Scopes:       []string{"profile", "email", "openid"},
		Endpoint:     endpoints,
	}
}

type SSOConfig struct {
	Google GoogleLogin `yaml:"google"`
}

// PasskeyConfig configures the WebAuthn Relying Party settings.
type PasskeyConfig struct {
	RPID          string   `yaml:"rp_id,omitempty"`
	RPDisplayName string   `yaml:"rp_display_name,omitempty"`
	RPOrigins     []string `yaml:"rp_origins,omitempty"`
}

type OIDCProviderConfig struct {
	// Title of the OIDC Provider.
	Title string `yaml:"title"`

	// PrivateKeyPEM is an ECDSA P-384 (ES384) private key in PEM format
	PrivateKeyPEM string `yaml:"private_key_pem"`

	// DeprecatedPublicKeyPEMs lists retired signing public keys in PEM format
	// so refresh tokens signed by them trigger re-login without firewall bans.
	DeprecatedPublicKeyPEMs []string `yaml:"deprecated_public_key_pems,omitempty"`

	// OldPrivateKeyPEM accepts an old RSA or ECDSA P-384 private key in PEM
	// format so deployments upgrading signing keys can reuse the existing key
	// secret. Only its derived public key is used for verification and JWKS;
	// it is never used for signing and the private scalar is discarded.
	OldPrivateKeyPEM string `yaml:"old_private_key_pem,omitempty"`

	// Issuer is the url of this OIDC Provider.
	Issuer string `yaml:"issuer"`

	SSO SSOConfig `yaml:"sso"`

	Passkey PasskeyConfig `yaml:"passkey,omitempty"`
}

// ResolvePasskeyConfig derives effective WebAuthn Relying Party settings from
// Passkey, Issuer, and Title. It returns nil when rp_id is not explicitly set
// and the issuer hostname is empty, an IP address, or not a valid WebAuthn RP ID.
func (c *OIDCProviderConfig) ResolvePasskeyConfig() *PasskeyConfig {
	u, err := url.Parse(c.Issuer)
	if err != nil {
		u = nil
	}

	rpID := strings.ToLower(c.Passkey.RPID)
	if rpID == "" && u != nil {
		rpID = strings.ToLower(u.Hostname())
	}
	if c.Passkey.RPID == "" && (rpID == "" || net.ParseIP(rpID) != nil || protocol.ValidateRPID(rpID) != nil) {
		return nil
	}

	rpDisplayName := c.Passkey.RPDisplayName
	if rpDisplayName == "" {
		rpDisplayName = c.Title
	}

	var rpOrigins []string
	if len(c.Passkey.RPOrigins) > 0 {
		rpOrigins = make([]string, len(c.Passkey.RPOrigins))
		copy(rpOrigins, c.Passkey.RPOrigins)
	} else if u != nil && u.Scheme != "" && u.Host != "" {
		rpOrigins = []string{u.Scheme + "://" + u.Host}
	}

	return &PasskeyConfig{
		RPID:          rpID,
		RPDisplayName: rpDisplayName,
		RPOrigins:     rpOrigins,
	}
}

func (c *OIDCProviderConfig) Validate() {
	if c.Title == "" {
		logger.Fatal().Msg("OIDCProviderConfig: Title is missing")
	}
	if c.PrivateKeyPEM == "" {
		logger.Fatal().Msg("OIDCProviderConfig: PrivateKeyPEM is missing")
	}
	if _, pub, _, err := parseSigningKey(c.PrivateKeyPEM); err == nil {
		if _, err := parseAllDeprecatedPublicKeys(pub, c.OldPrivateKeyPEM, c.DeprecatedPublicKeyPEMs); err != nil {
			logger.Fatal().Err(err).Msg("OIDCProviderConfig: invalid deprecated signing key configuration")
		}
	} else {
		if c.OldPrivateKeyPEM != "" {
			if _, _, _, err := parseSigningKey(c.OldPrivateKeyPEM); err != nil {
				logger.Fatal().Err(err).Msg("OIDCProviderConfig: invalid old_private_key_pem")
			}
		}
		for i, pemStr := range c.DeprecatedPublicKeyPEMs {
			if _, err := parseDeprecatedPublicKey(pemStr); err != nil {
				logger.Fatal().Err(err).Int("index", i).Msg("OIDCProviderConfig: invalid deprecated_public_key_pems entry")
			}
		}
	}
	if c.Issuer == "" {
		logger.Fatal().Msg("OIDCProviderConfig: Issuer is missing")
	}
	if c.SSO.Google.ClientID == "" {
		logger.Fatal().Msg("OIDCProviderConfig: Google ClientID is missing")
	}
	if c.SSO.Google.ClientSecret == "" {
		logger.Fatal().Msg("OIDCProviderConfig: Google ClientSecret is missing")
	}
	if c.SSO.Google.RedirectURI == "" {
		logger.Fatal().Msg("OIDCProviderConfig: Google RedirectURI is missing")
	}
	if resolved := c.ResolvePasskeyConfig(); resolved != nil {
		if err := protocol.ValidateRPID(resolved.RPID); err != nil {
			logger.Fatal().Err(err).Msg("OIDCProviderConfig: invalid Passkey RPID")
		}
		if len(resolved.RPOrigins) == 0 {
			logger.Fatal().Msg("OIDCProviderConfig: Passkey RPOrigins is empty")
		}
		for _, origin := range resolved.RPOrigins {
			u, err := url.Parse(origin)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				logger.Fatal().Str("origin", origin).Msg("OIDCProviderConfig: invalid Passkey RPOrigins entry")
			}
		}
	}
}
