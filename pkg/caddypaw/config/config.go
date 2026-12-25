package config

import (
	"bytes"
	"crypto"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/goccy/go-yaml"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jwt"
)

// DeprecatedPublicKey holds a retired signing public key paired with the
// signature algorithms pinned to its key type/curve.
type DeprecatedPublicKey struct {
	Key  jwk.Key
	Algs []jwa.SignatureAlgorithm
}

type AuthnConfig struct {
	Issuer                  string   `yaml:"issuer" json:"issuer"`
	AuthURL                 string   `yaml:"auth_url" json:"auth_url"`
	TokenURL                string   `yaml:"token_url" json:"token_url"`
	NonOIDCUserInfoURL      string   `yaml:"non_oidc_userinfo_url" json:"non_oidc_userinfo_url"`
	FirewallURL             string   `yaml:"firewall_url" json:"firewall_url"`
	PublicKeyPEM            string   `yaml:"public_key_pem" json:"public_key_pem"`
	DeprecatedPublicKeyPEMs []string `yaml:"deprecated_public_key_pems,omitempty" json:"deprecated_public_key_pems,omitempty"`
}

// ParseDeprecatedPublicKey parses a PEM-encoded retired public key and returns
// it with allowed signature algorithms pinned to its key type and curve.
func ParseDeprecatedPublicKey(pemStr string) (DeprecatedPublicKey, error) {
	if strings.TrimSpace(pemStr) == "" {
		return DeprecatedPublicKey{}, errors.New("deprecated public key cannot be empty")
	}

	pub, err := jwk.ParseKey([]byte(pemStr), jwk.WithPEM(true))
	if err != nil {
		return DeprecatedPublicKey{}, fmt.Errorf("fail to parse deprecated public key: %w", err)
	}
	if isPriv, err := jwk.IsPrivateKey(pub); err != nil {
		return DeprecatedPublicKey{}, fmt.Errorf("fail to inspect deprecated public key: %w", err)
	} else if isPriv {
		return DeprecatedPublicKey{}, errors.New("deprecated key must be a public key, not a private key")
	}

	switch k := pub.(type) {
	case jwk.RSAPublicKey:
		return DeprecatedPublicKey{
			Key:  pub,
			Algs: []jwa.SignatureAlgorithm{jwa.RS256(), jwa.RS384(), jwa.RS512()},
		}, nil
	case jwk.ECDSAPublicKey:
		crv, ok := k.Crv()
		if !ok {
			return DeprecatedPublicKey{}, errors.New("ECDSA deprecated public key is missing curve")
		}
		switch crv {
		case jwa.P256():
			return DeprecatedPublicKey{
				Key:  pub,
				Algs: []jwa.SignatureAlgorithm{jwa.ES256()},
			}, nil
		case jwa.P384():
			return DeprecatedPublicKey{
				Key:  pub,
				Algs: []jwa.SignatureAlgorithm{jwa.ES384()},
			}, nil
		case jwa.P521():
			return DeprecatedPublicKey{
				Key:  pub,
				Algs: []jwa.SignatureAlgorithm{jwa.ES512()},
			}, nil
		default:
			return DeprecatedPublicKey{}, fmt.Errorf("unsupported ECDSA curve %s for deprecated public key", crv)
		}
	default:
		return DeprecatedPublicKey{}, fmt.Errorf("unsupported deprecated public key type %T", pub)
	}
}

// parseAndValidateDeprecatedPublicKeys parses each PEM-encoded retired public
// key and rejects any key whose SHA-256 thumbprint matches activePub.
func parseAndValidateDeprecatedPublicKeys(activePub jwk.Key, pems []string) ([]DeprecatedPublicKey, error) {
	if len(pems) == 0 {
		return nil, nil
	}

	activeTP, err := activePub.Thumbprint(crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("fail to compute active public key thumbprint: %w", err)
	}

	keys := make([]DeprecatedPublicKey, 0, len(pems))
	for i, pemStr := range pems {
		k, err := ParseDeprecatedPublicKey(pemStr)
		if err != nil {
			return nil, fmt.Errorf("deprecated_public_key_pems[%d]: %w", i, err)
		}
		tp, err := k.Key.Thumbprint(crypto.SHA256)
		if err != nil {
			return nil, fmt.Errorf("deprecated_public_key_pems[%d]: fail to compute thumbprint: %w", i, err)
		}
		if bytes.Equal(tp, activeTP) {
			return nil, fmt.Errorf("deprecated_public_key_pems[%d]: deprecated key must not match the current active public key", i)
		}
		keys = append(keys, k)
	}
	return keys, nil
}

// parseActivePublicKey parses a PEM-encoded ECDSA P-384 (ES384) or RSA
// (RS256, deprecated) public key and returns it with its signature algorithm.
func parseActivePublicKey(pemStr string) (jwk.Key, jwa.SignatureAlgorithm, error) {
	pub, err := jwk.ParseKey([]byte(pemStr), jwk.WithPEM(true))
	if err != nil {
		return nil, jwa.SignatureAlgorithm{}, fmt.Errorf("fail to parse public key: %w", err)
	}
	isPriv, err := jwk.IsPrivateKey(pub)
	if err != nil {
		return nil, jwa.SignatureAlgorithm{}, fmt.Errorf("fail to inspect public key: %w", err)
	}
	if isPriv {
		return nil, jwa.SignatureAlgorithm{}, errors.New("public key must not be a private key")
	}

	switch k := pub.(type) {
	case jwk.ECDSAPublicKey:
		crv, ok := k.Crv()
		if !ok || crv != jwa.P384() {
			return nil, jwa.SignatureAlgorithm{}, fmt.Errorf("ECDSA public key must use curve P-384, got %s", crv)
		}
		return pub, jwa.ES384(), nil
	case jwk.RSAPublicKey:
		return pub, jwa.RS256(), nil
	default:
		return nil, jwa.SignatureAlgorithm{}, fmt.Errorf("public key must be an ECDSA P-384 or RSA key, got %T", pub)
	}
}

// ParseTokenWithFallback verifies tok against activeKey (activeAlg, defaulting
// to ES384 when unset) and falls back to each configured deprecated public key
// with full default claim validation. If verification fails only because the
// token is expired, the expired token and jwt.TokenExpiredError are returned
// immediately.
func ParseTokenWithFallback(tok string, activeKey jwk.Key, activeAlg jwa.SignatureAlgorithm, deprecatedKeys []DeprecatedPublicKey) (jwt.Token, error) {
	if activeAlg.String() == "" {
		activeAlg = jwa.ES384()
	}
	parsed, err := jwt.Parse([]byte(tok), jwt.WithKey(activeAlg, activeKey))
	if err == nil || errors.Is(err, jwt.TokenExpiredError()) {
		return parsed, err
	}

	raw := []byte(tok)
	for _, dk := range deprecatedKeys {
		for _, alg := range dk.Algs {
			depTok, depErr := jwt.Parse(raw, jwt.WithKey(alg, dk.Key))
			if depErr == nil || errors.Is(depErr, jwt.TokenExpiredError()) {
				return depTok, depErr
			}
		}
	}

	return nil, err
}

func LoadFromFile(path string) (*AuthnConfig, error) {
	res := &AuthnConfig{}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("fail to read file %q: %w", path, err)
	}

	err = yaml.Unmarshal(data, res)
	if err != nil {
		return nil, err
	}

	if res.Issuer == "" {
		return nil, errors.New("issuer cannot be empty")
	}

	if res.AuthURL == "" {
		return nil, errors.New("authURL cannot be empty")
	}

	if res.TokenURL == "" {
		return nil, errors.New("tokenURL cannot be empty")
	}

	if res.NonOIDCUserInfoURL == "" {
		return nil, errors.New("nonOIDCUserInfoURL cannot be empty")
	}

	res.FirewallURL = strings.TrimRight(res.FirewallURL, "/")
	if res.FirewallURL == "" {
		return nil, errors.New("firewallURL cannot be empty")
	}

	pub, _, err := parseActivePublicKey(res.PublicKeyPEM)
	if err != nil {
		return nil, err
	}

	if _, err := parseAndValidateDeprecatedPublicKeys(pub, res.DeprecatedPublicKeyPEMs); err != nil {
		return nil, err
	}

	return res, nil
}

// GetPublicKeyAndAlg parses the configured active public key and returns it
// paired with its signature algorithm (ES384 or deprecated RS256).
func (c *AuthnConfig) GetPublicKeyAndAlg() (jwk.Key, jwa.SignatureAlgorithm, error) {
	return parseActivePublicKey(c.PublicKeyPEM)
}

func (c *AuthnConfig) GetPublicKey() jwk.Key {
	key, _, _ := parseActivePublicKey(c.PublicKeyPEM)
	// LoadFromFile() already verified the key is valid.

	return key
}

// GetDeprecatedPublicKeys parses and validates the configured deprecated public
// keys against the current active public key.
func (c *AuthnConfig) GetDeprecatedPublicKeys() ([]DeprecatedPublicKey, error) {
	if len(c.DeprecatedPublicKeyPEMs) == 0 {
		return nil, nil
	}

	activePub, err := jwk.ParseKey([]byte(c.PublicKeyPEM), jwk.WithPEM(true))
	if err != nil {
		return nil, fmt.Errorf("fail to parse public key: %w", err)
	}

	return parseAndValidateDeprecatedPublicKeys(activePub, c.DeprecatedPublicKeyPEMs)
}
