package oidc

import (
	"fmt"

	"github.com/gin-gonic/gin"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/rs/zerolog/log"

	"github.com/charleshuang3/caddypaw/pkg/authn/gormw"
	"github.com/charleshuang3/caddypaw/pkg/authn/storage"
)

var (
	logger = log.With().Str("component", "oidc-provider").Logger()
)

type OpenIDProvider struct {
	config *OIDCProviderConfig
	db     *gormw.DB

	privateKey jwk.Key
	publicKey  jwk.Key

	webAuthn *webauthn.WebAuthn

	authStateStorage      *storage.AuthStateStorage
	authCodeStorage       *storage.AuthCodeStorage
	passkeySessionStorage *storage.PasskeySessionStorage
	manageSessionStorage  *storage.ManageSessionStorage
}

// parseSigningKey parses a PEM-encoded ECDSA P-384 private key and derives
// its corresponding public key annotated with alg=ES384 and use=sig.
func parseSigningKey(pem string) (jwk.Key, jwk.Key, error) {
	priv, err := jwk.ParseKey([]byte(pem), jwk.WithPEM(true))
	if err != nil {
		return nil, nil, fmt.Errorf("failed to parse private key: %w", err)
	}

	ecKey, ok := priv.(jwk.ECDSAPrivateKey)
	if !ok {
		return nil, nil, fmt.Errorf("private key must be an ECDSA P-384 key, got %T", priv)
	}
	crv, ok := ecKey.Crv()
	if !ok || crv != jwa.P384() {
		return nil, nil, fmt.Errorf("ECDSA private key must use curve P-384, got %s", crv)
	}

	pub, err := priv.PublicKey()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to derive public key: %w", err)
	}
	if err := pub.Set(jwk.AlgorithmKey, jwa.ES384()); err != nil {
		return nil, nil, fmt.Errorf("failed to set algorithm on public key: %w", err)
	}
	if err := pub.Set(jwk.KeyUsageKey, jwk.ForSignature); err != nil {
		return nil, nil, fmt.Errorf("failed to set usage on public key: %w", err)
	}

	return priv, pub, nil
}

func NewOpenIDProvider(config *OIDCProviderConfig, db *gormw.DB) *OpenIDProvider {
	priv, pub, err := parseSigningKey(config.PrivateKeyPEM)
	if err != nil {
		logger.Fatal().Err(err).Msg("Failed to load signing key")
	}

	var wa *webauthn.WebAuthn
	if pkCfg := config.ResolvePasskeyConfig(); pkCfg != nil {
		wa, err = webauthn.New(&webauthn.Config{
			RPID:          pkCfg.RPID,
			RPDisplayName: pkCfg.RPDisplayName,
			RPOrigins:     pkCfg.RPOrigins,
		})
		if err != nil {
			logger.Fatal().Err(err).Msg("Failed to initialize WebAuthn")
		}
	}

	return &OpenIDProvider{
		config:                config,
		db:                    db,
		privateKey:            priv,
		publicKey:             pub,
		webAuthn:              wa,
		authStateStorage:      storage.NewAuthStateStorage(),
		authCodeStorage:       storage.NewAuthCodeStorage(),
		passkeySessionStorage: storage.NewPasskeySessionStorage(),
		manageSessionStorage:  storage.NewManageSessionStorage(),
	}
}

func (o *OpenIDProvider) RegisterHandlers(rg *gin.RouterGroup) {
	oauth2Routes := rg.Group("/oauth2")
	{
		// Authorization Endpoint
		oauth2Routes.GET("/authorize", o.handleAuthorize)
		// Token Endpoint
		oauth2Routes.POST("/token", o.handleToken)
		// UserInfo Endpoint. OIDC Core §5.3.1 requires both GET and POST.
		oauth2Routes.GET("/userinfo", o.handleUserInfo)
		oauth2Routes.POST("/userinfo", o.handleUserInfo)
		// Well-Known Configuration Endpoint
		oauth2Routes.GET("/.well-known/openid-configuration", o.handleWellKnownConfig)
		// JWKS Endpoint
		oauth2Routes.GET("/.well-known/jwks.json", o.handleJWKS)
	}

	// ---- Identity broker: SSO callback ----
	ssoRoutes := rg.Group("/sso")
	{
		ssoRoutes.GET("/google/callback", o.handleGoogleCallback)
	}

	// ---- Not standard oauth endpoints ----
	userRoutes := rg.Group("/user")
	{
		// Username + password login
		userRoutes.POST("/login", o.handleLogin)

		// Passkey (WebAuthn) login
		userRoutes.POST("/passkey/login/begin", o.handlePasskeyLoginBegin)
		userRoutes.POST("/passkey/login/finish", o.handlePasskeyLoginFinish)

		// Passkey (WebAuthn) self-service management
		userRoutes.GET("/passkeys", o.handlePasskeysPage)
		userRoutes.POST("/passkeys/login", o.handlePasskeysPasswordLogin)
		userRoutes.POST("/passkeys/logout", o.handlePasskeysLogout)
		userRoutes.POST("/passkeys/auth/begin", o.handlePasskeysAuthBegin)
		userRoutes.POST("/passkeys/auth/finish", o.handlePasskeysAuthFinish)
		userRoutes.GET("/passkeys/api/credentials", o.handlePasskeysList)
		userRoutes.POST("/passkeys/api/register/begin", o.handlePasskeysRegisterBegin)
		userRoutes.POST("/passkeys/api/register/finish", o.handlePasskeysRegisterFinish)
		userRoutes.PUT("/passkeys/api/credentials/:id", o.handlePasskeysRename)
		userRoutes.DELETE("/passkeys/api/credentials/:id", o.handlePasskeysDelete)

		// Username + password register page
		userRoutes.GET("/register", o.registerPage)

		// Username + password register request
		userRoutes.POST("/register", o.handleUserRegister)

		// Retrive user info from username + password for http basic auth allow client
		userRoutes.POST("/info", o.handleNotOIDCUserInfo)
	}
}
