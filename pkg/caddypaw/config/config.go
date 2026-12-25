package config

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/goccy/go-yaml"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
)

type AuthnConfig struct {
	Issuer             string `yaml:"issuer" json:"issuer"`
	AuthURL            string `yaml:"auth_url" json:"auth_url"`
	TokenURL           string `yaml:"token_url" json:"token_url"`
	NonOIDCUserInfoURL string `yaml:"non_oidc_userinfo_url" json:"non_oidc_userinfo_url"`
	FirewallURL        string `yaml:"firewall_url" json:"firewall_url"`
	PublicKeyPEM       string `yaml:"public_key_pem" json:"public_key_pem"`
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

	pub, err := jwk.ParseKey([]byte(res.PublicKeyPEM), jwk.WithPEM(true))
	if err != nil {
		return nil, fmt.Errorf("fail to parse public key: %w", err)
	}

	ecPub, ok := pub.(jwk.ECDSAPublicKey)
	if !ok {
		return nil, fmt.Errorf("public key must be an ECDSA P-384 key, got %T", pub)
	}
	crv, ok := ecPub.Crv()
	if !ok || crv != jwa.P384() {
		return nil, fmt.Errorf("ECDSA public key must use curve P-384, got %s", crv)
	}

	return res, nil
}

func (c *AuthnConfig) GetPublicKey() jwk.Key {
	key, _ := jwk.ParseKey([]byte(c.PublicKeyPEM), jwk.WithPEM(true))
	// LoadFromFile() already verify the key is valid.

	return key
}
