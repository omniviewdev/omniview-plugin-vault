package issuer

import (
	"context"
	"errors"
	"net/http"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/omniviewdev/plugin-sdk/pkg/credential"

	"github.com/omniviewdev/omniview-plugin-vault/pkg/config"
	"github.com/omniviewdev/omniview-plugin-vault/pkg/vault"
)

// Only the class of a failure crosses to the host, and never a word of Vault's: the SDK drops the text of every error, and
// the host reads the class to decide whether to ask again. What a failure is mapped to, and what the host then does:
//
//	no token to sign in to Vault with                     a sign-in is required: the host parks the credential until a person resets it
//	Vault says that it does not know the token            the same (it has expired, was revoked or never was: see vault.Error)
//	Vault knows the token and its policies refuse         access is required: the host asks again after a wait. That includes the
//	                                                      lookup of the token's own life, which a token made without Vault's default
//	                                                      policy is not allowed unless its policy allows auth/token/lookup-self
//	the role, the mount or the lease is not there         not found: the issuer no longer has what it was asked for
//	Vault refuses the request as invalid                  invalid parameters: refused for good, and the credential is parked
//	an answer that is not what Vault says                 data loss: refused for good (for discovery, an answer that is invalid)
//	Vault cannot be reached, is sealed or is overloaded   unavailable (or the deadline): the host asks again after a wait
//	Vault could not end a lease (its secrets engine       unavailable: Vault keeps the lease, and the host asks again after a wait. Vault
//	failed to delete what it made, or its storage         answers every failure of a revocation as an invalid request (HTTP 400), whatever
//	failed)                                               failed, so a 400 here is not a request to refuse (see vault.RevokeError)
//	a configuration that cannot be used                   failed precondition: the host asks again after a wait, and it works
//	                                                      when a person has fixed the settings
//
// (backend/pkg/plugin/credential_issued.go of the host, issuerFailure and discoveryFailure, says what it makes of each class.)
//
// A revocation is told the same way (backend/pkg/plugin/credential_revoke.go of the host, classify, says what it makes of each class),
// except that a lease that is not there is not a failure of it: Vault answers success for a lease that it does not know, and the
// lease is revoked (see revoke).

// failure is the error that the SDK takes of an operation that did not succeed. The client is used to tell a token that Vault
// does not accept from one that it does when Vault refuses a request; it may be nil.
func failure(ctx context.Context, client *vault.Client, err error) error {
	if err == nil {
		return nil
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr // The caller gave up; whatever the transport said of it is not the cause.
	}
	var (
		refused   *vault.Error
		revoking  *vault.RevokeError
		transport *vault.TransportError
		answer    *vault.AnswerError
		bad       *vault.ConfigError
	)
	switch {
	case errors.Is(err, config.ErrNoToken):
		return signIn()
	case errors.As(err, &bad):
		return status.Error(codes.FailedPrecondition, "")
	case errors.As(err, &answer):
		return status.Error(codes.DataLoss, "")
	case errors.As(err, &transport):
		if transport.Timeout() {
			return status.Error(codes.DeadlineExceeded, "")
		}
		return status.Error(codes.Unavailable, "")
	case errors.As(err, &revoking):
		return status.Error(codes.Unavailable, "")
	case errors.As(err, &refused):
		return refusal(ctx, client, refused)
	default:
		return status.Error(codes.Internal, "")
	}
}

func signIn() error { return &credential.FailureError{Kind: credential.ErrInteractionRequired} }

func refusal(ctx context.Context, client *vault.Client, refused *vault.Error) error {
	switch refused.Status {
	case http.StatusUnauthorized, http.StatusForbidden:
		// Vault answers 403 both for a token it does not know and for a policy that does not allow the request. The one is
		// for a person to sign in again, the other for a person to grant access. TokenValid tells them apart, and does not take a
		// token that may not look itself up (one made without the default policy) for one that Vault does not know.
		if client != nil {
			if valid, err := client.TokenValid(ctx); err == nil && !valid {
				return signIn()
			}
		}
		return &credential.FailureError{Kind: credential.ErrAccessRequired}
	case http.StatusNotFound:
		return status.Error(codes.NotFound, "")
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		return credential.ErrInvalidParameters
	default:
		return status.Error(codes.Unavailable, "") // A 5xx (Vault is sealed, standing by or failing), a 429, a redirect.
	}
}

// notFound says whether the error is Vault saying that the path, the role or the lease is not there.
func notFound(err error) bool {
	var refused *vault.Error
	return errors.As(err, &refused) && refused.Status == http.StatusNotFound
}
