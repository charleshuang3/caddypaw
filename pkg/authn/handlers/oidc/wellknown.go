package oidc

import (
	"net/http"
	"slices"

	"github.com/gin-gonic/gin"
)

type wellKnownConfigResponse struct {
	Issuer                           string   `json:"issuer"`
	AuthorizationEndpoint            string   `json:"authorization_endpoint"`
	TokenEndpoint                    string   `json:"token_endpoint"`
	UserinfoEndpoint                 string   `json:"userinfo_endpoint"`
	JWKSURI                          string   `json:"jwks_uri"`
	ResponseTypes                    []string `json:"response_types_supported"`
	GrantTypes                       []string `json:"grant_types_supported"`
	TokenEndpointAuth                []string `json:"token_endpoint_auth_methods_supported"`
	IDTokenSigningAlgValuesSupported []string `json:"id_token_signing_alg_values_supported"`
	Scopes                           []string `json:"scopes_supported"`
}

// handleWellKnownConfig returns the OIDC configuration.
func (o *OpenIDProvider) handleWellKnownConfig(c *gin.Context) {
	algs := []string{o.signingAlg.String()}
	for _, dk := range o.deprecatedPublicKeys {
		if len(dk.algs) == 0 {
			continue
		}
		alg := dk.algs[0].String()
		if !slices.Contains(algs, alg) {
			algs = append(algs, alg)
		}
	}

	config := &wellKnownConfigResponse{
		Issuer:                           o.config.Issuer,
		AuthorizationEndpoint:            o.config.Issuer + "/authorize",
		TokenEndpoint:                    o.config.Issuer + "/token",
		UserinfoEndpoint:                 o.config.Issuer + "/userinfo",
		JWKSURI:                          o.config.Issuer + "/.well-known/jwks.json",
		ResponseTypes:                    []string{"code"}, // only code flow is supported
		GrantTypes:                       []string{"authorization_code", "refresh_token"},
		TokenEndpointAuth:                []string{"client_secret_post", "client_secret_basic"},
		IDTokenSigningAlgValuesSupported: algs,
		Scopes: []string{
			"openid",
			"profile",
			"offline_access",
			"email",
		},
	}
	c.JSON(http.StatusOK, config)
}

// handleJWKS returns the JSON Web Key Set for token verification.
func (o *OpenIDProvider) handleJWKS(c *gin.Context) {
	keys := make([]interface{}, 0, 1+len(o.deprecatedPublicKeys))
	keys = append(keys, o.publicKey)
	for _, dk := range o.deprecatedPublicKeys {
		keys = append(keys, dk.key)
	}
	jwks := map[string]interface{}{
		"keys": keys,
	}
	c.JSON(http.StatusOK, jwks)
}
