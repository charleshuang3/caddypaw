package oidc

import (
	"bytes"
	"crypto"
	"errors"
	"fmt"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/rs/zerolog/log"

	"github.com/charleshuang3/caddypaw/pkg/authn/gormw"
	"github.com/charleshuang3/caddypaw/pkg/authn/storage"
)

var (
	logger = log.With().Str("component", "oidc-provider").Logger()
)

type deprecatedPublicKey struct {
	key  jwk.Key
	algs []jwa.SignatureAlgorithm
}

func parseDeprecatedPublicKey(pemStr string) (deprecatedPublicKey, error) {
	if strings.TrimSpace(pemStr) == "" {
		return deprecatedPublicKey{}, errors.New("deprecated public key cannot be empty")
	}

	pub, err := jwk.ParseKey([]byte(pemStr), jwk.WithPEM(true))
	if err != nil {
		return deprecatedPublicKey{}, fmt.Errorf("failed to parse deprecated public key: %w", err)
	}
	if isPriv, err := jwk.IsPrivateKey(pub); err != nil {
		return deprecatedPublicKey{}, fmt.Errorf("failed to inspect deprecated public key: %w", err)
	} else if isPriv {
		return deprecatedPublicKey{}, errors.New("deprecated key must be a public key, not a private key")
	}

	var algs []jwa.SignatureAlgorithm
	switch k := pub.(type) {
	case jwk.RSAPublicKey:
		algs = []jwa.SignatureAlgorithm{jwa.RS256(), jwa.RS384(), jwa.RS512()}
	case jwk.ECDSAPublicKey:
		crv, ok := k.Crv()
		if !ok {
			return deprecatedPublicKey{}, errors.New("ECDSA deprecated public key is missing curve")
		}
		switch crv {
		case jwa.P256():
			algs = []jwa.SignatureAlgorithm{jwa.ES256()}
		case jwa.P384():
			algs = []jwa.SignatureAlgorithm{jwa.ES384()}
		case jwa.P521():
			algs = []jwa.SignatureAlgorithm{jwa.ES512()}
		default:
			return deprecatedPublicKey{}, fmt.Errorf("unsupported ECDSA curve %s for deprecated public key", crv)
		}
	default:
		return deprecatedPublicKey{}, fmt.Errorf("unsupported deprecated public key type %T", pub)
	}

	if err := pub.Set(jwk.AlgorithmKey, algs[0]); err != nil {
		return deprecatedPublicKey{}, fmt.Errorf("failed to set algorithm on deprecated public key: %w", err)
	}
	if err := pub.Set(jwk.KeyUsageKey, jwk.ForSignature); err != nil {
		return deprecatedPublicKey{}, fmt.Errorf("failed to set usage on deprecated public key: %w", err)
	}

	return deprecatedPublicKey{
		key:  pub,
		algs: algs,
	}, nil
}

func parseDeprecatedPublicKeys(activePub jwk.Key, pems []string) ([]deprecatedPublicKey, error) {
	if len(pems) == 0 {
		return nil, nil
	}

	activeTP, err := activePub.Thumbprint(crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("failed to compute active public key thumbprint: %w", err)
	}

	keys := make([]deprecatedPublicKey, 0, len(pems))
	for i, pemStr := range pems {
		dk, err := parseDeprecatedPublicKey(pemStr)
		if err != nil {
			return nil, fmt.Errorf("deprecated_public_key_pems[%d]: %w", i, err)
		}
		tp, err := dk.key.Thumbprint(crypto.SHA256)
		if err != nil {
			return nil, fmt.Errorf("deprecated_public_key_pems[%d]: failed to compute thumbprint: %w", i, err)
		}
		if bytes.Equal(tp, activeTP) {
			return nil, fmt.Errorf("deprecated_public_key_pems[%d]: deprecated key must not match the current active public key", i)
		}
		keys = append(keys, dk)
	}
	return keys, nil
}

func parseAllDeprecatedPublicKeys(activePub jwk.Key, oldPrivPEM string, depPubPEMs []string) ([]deprecatedPublicKey, error) {
	keys, err := parseDeprecatedPublicKeys(activePub, depPubPEMs)
	if err != nil {
		return nil, err
	}
	if oldPrivPEM == "" {
		return keys, nil
	}

	_, oldPub, oldAlg, err := parseSigningKey(oldPrivPEM)
	if err != nil {
		return nil, fmt.Errorf("old_private_key_pem: %w", err)
	}

	activeTP, err := activePub.Thumbprint(crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("failed to compute active public key thumbprint: %w", err)
	}
	oldTP, err := oldPub.Thumbprint(crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("old_private_key_pem: failed to compute thumbprint: %w", err)
	}
	if bytes.Equal(oldTP, activeTP) {
		return nil, errors.New("old_private_key_pem: old key must not match the current active public key")
	}

	for _, dk := range keys {
		tp, err := dk.key.Thumbprint(crypto.SHA256)
		if err != nil {
			return nil, fmt.Errorf("failed to compute deprecated public key thumbprint: %w", err)
		}
		if bytes.Equal(tp, oldTP) {
			return keys, nil
		}
	}

	var algs []jwa.SignatureAlgorithm
	switch oldAlg {
	case jwa.RS256():
		algs = []jwa.SignatureAlgorithm{jwa.RS256(), jwa.RS384(), jwa.RS512()}
	case jwa.ES384():
		algs = []jwa.SignatureAlgorithm{jwa.ES384()}
	default:
		algs = []jwa.SignatureAlgorithm{oldAlg}
	}

	keys = append(keys, deprecatedPublicKey{
		key:  oldPub,
		algs: algs,
	})
	return keys, nil
}

func (o *OpenIDProvider) parseToken(raw string) (jwt.Token, error) {
	tok, err := jwt.Parse([]byte(raw), jwt.WithKey(o.signingAlg, o.publicKey))
	if err == nil || errors.Is(err, jwt.TokenExpiredError()) {
		return tok, err
	}

	for _, dk := range o.deprecatedPublicKeys {
		for _, alg := range dk.algs {
			depTok, depErr := jwt.Parse([]byte(raw), jwt.WithKey(alg, dk.key))
			if depErr == nil || errors.Is(depErr, jwt.TokenExpiredError()) {
				return depTok, depErr
			}
		}
	}

	return nil, err
}

type OpenIDProvider struct {
	config *OIDCProviderConfig
	db     *gormw.DB

	privateKey           jwk.Key
	publicKey            jwk.Key
	signingAlg           jwa.SignatureAlgorithm
	deprecatedPublicKeys []deprecatedPublicKey

	webAuthn *webauthn.WebAuthn

	authStateStorage      *storage.AuthStateStorage
	authCodeStorage       *storage.AuthCodeStorage
	passkeySessionStorage *storage.PasskeySessionStorage
	manageSessionStorage  *storage.ManageSessionStorage
}

// parseSigningKey parses a PEM-encoded ECDSA P-384 (ES384) or RSA (RS256,
// deprecated) private key and derives its corresponding public key annotated
// with alg and use=sig.
func parseSigningKey(pemStr string) (jwk.Key, jwk.Key, jwa.SignatureAlgorithm, error) {
	priv, err := jwk.ParseKey([]byte(pemStr), jwk.WithPEM(true))
	if err != nil {
		return nil, nil, jwa.SignatureAlgorithm{}, fmt.Errorf("failed to parse private key: %w", err)
	}
	isPriv, err := jwk.IsPrivateKey(priv)
	if err != nil {
		return nil, nil, jwa.SignatureAlgorithm{}, fmt.Errorf("failed to inspect private key: %w", err)
	}
	if !isPriv {
		return nil, nil, jwa.SignatureAlgorithm{}, errors.New("signing key must be a private key, not a public key")
	}

	var alg jwa.SignatureAlgorithm
	switch k := priv.(type) {
	case jwk.ECDSAPrivateKey:
		crv, ok := k.Crv()
		if !ok || crv != jwa.P384() {
			return nil, nil, jwa.SignatureAlgorithm{}, fmt.Errorf("ECDSA private key must use curve P-384, got %s", crv)
		}
		alg = jwa.ES384()
	case jwk.RSAPrivateKey:
		alg = jwa.RS256()
	default:
		return nil, nil, jwa.SignatureAlgorithm{}, fmt.Errorf("private key must be an ECDSA P-384 or RSA key, got %T", priv)
	}

	pub, err := priv.PublicKey()
	if err != nil {
		return nil, nil, jwa.SignatureAlgorithm{}, fmt.Errorf("failed to derive public key: %w", err)
	}
	if err := pub.Set(jwk.AlgorithmKey, alg); err != nil {
		return nil, nil, jwa.SignatureAlgorithm{}, fmt.Errorf("failed to set algorithm on public key: %w", err)
	}
	if err := pub.Set(jwk.KeyUsageKey, jwk.ForSignature); err != nil {
		return nil, nil, jwa.SignatureAlgorithm{}, fmt.Errorf("failed to set usage on public key: %w", err)
	}

	return priv, pub, alg, nil
}

func NewOpenIDProvider(config *OIDCProviderConfig, db *gormw.DB) *OpenIDProvider {
	priv, pub, alg, err := parseSigningKey(config.PrivateKeyPEM)
	if err != nil {
		logger.Fatal().Err(err).Msg("Failed to load signing key")
	}
	if alg == jwa.RS256() {
		logger.Warn().Msg("OIDC signing key is RSA (RS256, deprecated); rotate to an ECDSA P-384 key for ES384")
	}

	deprecatedKeys, err := parseAllDeprecatedPublicKeys(pub, config.OldPrivateKeyPEM, config.DeprecatedPublicKeyPEMs)
	if err != nil {
		logger.Fatal().Err(err).Msg("Failed to load deprecated public keys")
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
		signingAlg:            alg,
		deprecatedPublicKeys:  deprecatedKeys,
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
