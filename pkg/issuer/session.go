package issuer

import (
	"context"
	"errors"
	"time"

	"github.com/omniviewdev/plugin-sdk/pkg/credential"

	"github.com/omniviewdev/omniview-plugin-vault/pkg/vault"
)

// InputName is the name of the input of the issuers of the Standard profile: the Vault login that they sign in with, a credential of
// TokenType that a person stored for the plugin.
const InputName = "vault"

// inputs are the inputs that the issuers of a profile declare: the Standard profile's takes the login, and the Basic profile's none.
func inputs(profile Profile) []credential.Slot {
	if profile != Standard {
		return nil
	}
	return []credential.Slot{{
		Name: InputName, Accepts: []string{TokenType},
		Title: "Vault login", Description: "The Vault server and token that the issuer signs in with.",
	}}
}

// inputFunc is how an issuer reads the credential of an input: the Input of the request of an issue, or of the operation of a renewal or
// a revocation. What it gives is good for the one call, and is wiped when the call has used it.
type inputFunc func(ctx context.Context, name string) (credential.Lease, error)

// session is the Vault login of one call: the client that is signed in, and what a failure of Vault means for the input.
type session struct {
	client *vault.Client
	// slot is the input that a refusal of the token is blamed on, so that the host says that the login needs attention and not the
	// issuer. It is empty for the development token of the settings, which no input holds.
	slot string
	// life is how long Vault says that the token has to live: zero for a token that does not end, and for a call that does not ask.
	life time.Duration
}

// connect signs in for one call that makes or renews a lease. The Standard profile signs in with the login of the input (see login), asks
// Vault how long the token has to live, and holds no client after the call; the Basic profile signs in with the token of the settings, as
// it always did. The question is the token's own lookup, which Vault's default policy allows: a token made without the default policy has
// to be allowed auth/token/lookup-self by its own policy, and is told as one that needs access (a person grants it, and the login is left
// as it is) and not as one that is to be signed in again, which only a token that Vault says it does not know is (see vault.Error).
func (d Deps) connect(ctx context.Context, profile Profile, input inputFunc) (*session, error) {
	if profile != Standard {
		client, err := d.Client(d.Settings())
		if err != nil {
			return nil, failure(ctx, nil, err)
		}
		return &session{client: client, slot: "", life: 0}, nil
	}
	s, err := d.login(ctx, input)
	if err != nil {
		return nil, err
	}
	if s.life, err = s.client.TokenLife(ctx); err != nil {
		d.Log.Warnw(ctx, "Vault did not answer the lookup of the token of the login, which says how long a lease may last: a token made without "+
			"Vault's default policy needs auth/token/lookup-self in its policy", "error", err.Error())
		return nil, s.fail(ctx, err)
	}
	return s, nil
}

// login signs in with the login that the input holds: its token, at its address and in its namespace, and asks Vault nothing. A login that
// is not one, which the type's check would have refused when it was stored, is invalid material, and a login that the host did not give is
// the input that is required, as the SDK says.
func (d Deps) login(ctx context.Context, input inputFunc) (*session, error) {
	lease, err := input(ctx, InputName)
	if err != nil {
		return nil, err
	}
	defer lease.Wipe()
	address, token, namespace := string(lease.Material[FieldAddress]), string(lease.Material[FieldToken]), string(lease.Material[FieldNamespace])
	if token == "" || vault.CheckAddress(address) != nil {
		return nil, credential.ErrInvalidMaterial
	}
	client, err := d.Login(d.Settings(), address, token, namespace)
	if err != nil {
		return nil, failure(ctx, nil, err)
	}
	return &session{client: client, slot: InputName, life: 0}, nil
}

// fail is the error that the SDK takes of a failure of Vault. A refusal of the token that is the login's is the login's to put right:
// the failure names the input, as the SDK's errors do for an issuer that reads one.
func (s *session) fail(ctx context.Context, err error) error {
	out := failure(ctx, s.client, err)
	var needs *credential.FailureError
	if s.slot != "" && errors.As(out, &needs) && needs.Slot == "" &&
		(needs.Kind == credential.ErrInteractionRequired || needs.Kind == credential.ErrAccessRequired) {
		return &credential.FailureError{Kind: needs.Kind, Slot: s.slot, SuggestedIssuer: needs.SuggestedIssuer}
	}
	return out
}

// signIn is the failure of a login that is not the one for what is asked: it has too little life left to make what is asked, or it is for
// another server than the one that made the lease to revoke. A person signs in again.
func (s *session) signIn() error {
	return &credential.FailureError{Kind: credential.ErrInteractionRequired, Slot: s.slot, SuggestedIssuer: nil}
}

// limit is how long a lease may last when the host will not take one that lasts longer than hostCap (zero when it set none) and Vault ends
// what a token made when the token ends: the shorter of the two, and zero when neither ends.
func (s *session) limit(hostCap time.Duration) time.Duration {
	switch {
	case s.life <= 0:
		return hostCap
	case hostCap <= 0 || s.life < hostCap:
		return s.life
	default:
		return hostCap
	}
}

// shortens says whether the token ends before the cap of the host does, so that what cannot be asked for is the login's to put right and
// not the recipe's.
func (s *session) shortens(hostCap time.Duration) bool {
	return s.life > 0 && (hostCap <= 0 || s.life < hostCap)
}
