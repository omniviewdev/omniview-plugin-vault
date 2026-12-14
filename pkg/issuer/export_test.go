package issuer

import (
	"context"

	"github.com/omniviewdev/plugin-sdk/pkg/credential"
)

// RevokeWith is the Revoke of the issuers of the Standard profile for the lease that the host names by the revocation handle or, when it
// was built before the handle, by the state, with the login that the test gives as the input. The SDK sends a Revoke one or the other, and
// never both. The SDK's test host (credentialtest) calls a Revoke with no input, and what a Revoke needs is exactly the one that a host
// gives it: the login that it signs in to Vault with. What the SDK gives an issuer behind this (the input of the operation, and what it
// says of a missing one) is the SDK's to test, so the tests of the revocation start here.
func RevokeWith(ctx context.Context, deps Deps, handle, state []byte, input func(ctx context.Context, name string) (credential.Lease, error)) (credential.Observation, error) {
	return deps.revokeWith(ctx, handle, state, input)
}
