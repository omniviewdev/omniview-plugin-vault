package issuer

import (
	"context"
	"unicode"

	"github.com/omniviewdev/plugin-sdk/pkg/credential"

	"github.com/omniviewdev/omniview-plugin-vault/pkg/vault"
)

const (
	// TokenType is the credential type of a Vault login: the server that the token is for, and the token. The plugin owns it, so
	// that a token is for Vault and no other consumer takes it for a bearer token, and so that the address that the plugin sends it to
	// is the one that was stored with it, and not one that a setting can change afterwards.
	TokenType = "vault.token/v1"
	// The fields of TokenType.
	FieldAddress   = "address"
	FieldToken     = "token"
	FieldNamespace = "namespace"

	maxNamespaceBytes = 256
)

// Types are the credential types that the plugin declares under the profile: the Standard profile has the Vault login, which a
// person can store now and which the issuers take as their input in a release that follows; the others have none. Nothing reads
// it yet: the issuers sign in with the development token of the settings, as the Basic and the Extended profiles do (see
// config.Connector.Client).
func Types(profile Profile) []credential.Type {
	if profile != Standard {
		return nil
	}
	return []credential.Type{{
		ID: TokenType,
		Fields: []credential.Field{
			{Name: FieldAddress, Required: true, Format: "url"},
			{Name: FieldToken, Required: true, Secret: true, Format: "vault-token"},
			{Name: FieldNamespace, Required: false, Format: "vault-namespace"},
		},
		Validate: validateToken,
	}}
}

// validateToken says whether the material is a Vault login: an address that the plugin would send a token to (see
// vault.CheckAddress), a token and, if there is one, a namespace. It names no field and quotes no value.
func validateToken(_ context.Context, material credential.Material) error {
	address, token, namespace := string(material[FieldAddress]), material[FieldToken], string(material[FieldNamespace])
	if len(token) == 0 || vault.CheckAddress(address) != nil || len(namespace) > maxNamespaceBytes {
		return credential.ErrInvalidMaterial
	}
	for _, r := range namespace {
		if !unicode.IsPrint(r) {
			return credential.ErrInvalidMaterial
		}
	}
	return nil
}
