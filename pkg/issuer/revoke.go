package issuer

import (
	"context"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/omniviewdev/plugin-sdk/pkg/credential"
)

// revoke is the Revoke of the issuers of the Standard profile, which declare explicit revocation: the host calls it with the revocation
// handle that came back with the lease, and the login of the issuer's input, when it stops using the lease. Both issuers revoke the same
// way, by ending the lease in Vault (sys/leases/revoke, which waits for the secrets engine to finish): where Vault made the service account
// that a token is for, that deletes the account and its bindings, and where it made the IAM user of an access key, that deletes the user.
//
// The handle is all that the call needs of the lease, and the host keeps it in a durable record: the SDK sends it, and no state, to a host
// that negotiated credential.revocation-handle.v1. A host built before that sends the state that came back with the lease and no handle, and
// the issuer reads the same lease and server from it (see named). A lease that the issuer stated unrevocable is never asked for: the host
// settles it as unknown without a call.
//
// What it answers, and what the host then does (backend/pkg/plugin/credential_revoke.go of the host, classify):
//
//	the lease was revoked, or is gone                      revoked: Vault answers success for a lease that it does not know, so a lease that
//	                                                       expired, or that someone else revoked, is as revoked as one that this call ended
//	a host that has no handle asks for a lease with no     unknown: nothing was given to revoke the credential by, because revoking it
//	state, which was stated unrevocable                    ends nothing (see leaseState), and the host settles it as not known to be revoked
//	the login is for another Vault than the one that       sign-in is required, naming the input: the lease is not Vault's to end there, and
//	made the lease                                         Vault would claim that it had, so it is not asked; replacing the login puts it right
//	Vault does not know the login's token                  sign-in is required, naming the input
//	the policy of the login does not allow the request     access is required, naming the input
//	no login was given                                     the input that is required, as the SDK says
//	Vault cannot be reached, is sealed or is overloaded    unavailable, or the deadline: the host asks again after a wait
//	Vault could not end the lease (its secrets engine      unavailable: Vault keeps the lease, so the host asks again after a wait, and the
//	failed to delete what it made, as when the cloud or    revocation is made when what failed is back. Vault answers every failure of a
//	the cluster cannot be reached, or its storage failed)  revocation with HTTP 400, as it does for a request that is invalid, which this
//	                                                       one cannot be (see vault.RevokeError): the host is not told that it was refused
//	the handle or the state is not one that this plugin    failed precondition: the host asks again after a wait, which works when the plugin
//	made                                                   is the one that made it again
//
// It asks Vault nothing but the revocation, and not how long the token has left: a login with seconds to live ends a lease as well as one
// that has hours. It is idempotent, as the host repeats a revocation after any answer that is not final.
func (d Deps) revoke(ctx context.Context, op credential.LeaseOperation) (credential.Observation, error) {
	return d.revokeWith(ctx, op.RevocationHandle, op.IssuerPrivateState, op.Input)
}

// revokeWith is revoke for the handle and the state, and the way of reading the login, that it is given.
func (d Deps) revokeWith(ctx context.Context, handle, state []byte, input inputFunc) (credential.Observation, error) {
	if len(handle) == 0 && len(state) == 0 {
		// A host that has no handle gave no state with a credential that revoking its lease does not end (STS credentials, the token of a
		// service account that was there already, a role that could not be read), and asks all the same. Vault is not asked, and nothing
		// is claimed.
		d.Log.Debugw(ctx, "a credential that revoking its lease does not end has nothing to be revoked by")
		return credential.Observation{Outcome: credential.ObservationUnknown, ObservedAt: d.Now()}, nil
	}
	lease, err := named(handle, state)
	if err != nil {
		return credential.Observation{}, status.Error(codes.FailedPrecondition, "")
	}
	sess, err := d.login(ctx, input)
	if err != nil {
		return credential.Observation{}, err
	}
	if !lease.madeBy(sess.client) {
		d.Log.Warnw(ctx, "the login is for another Vault than the one that made the lease: the lease is not revoked",
			"lease", leaseRef(lease.Lease), "server", lease.Server, "namespace", lease.Namespace, "login", sess.client.Server(), "loginNamespace", sess.client.Namespace())
		return credential.Observation{}, sess.signIn()
	}
	if err = sess.client.Revoke(ctx, lease.Lease); err != nil {
		d.Log.Warnw(ctx, "Vault did not revoke a lease", "lease", leaseRef(lease.Lease), "error", err.Error())
		return credential.Observation{}, sess.fail(ctx, err)
	}
	d.Log.Infow(ctx, "revoked a lease", "lease", leaseRef(lease.Lease))
	return credential.Observation{Outcome: credential.ObservationRevoked, ObservedAt: d.Now()}, nil
}

// named is the lease that a Revoke is asked to end: the one that the revocation handle names, and, from a host that was built before the
// handle and so sends the state that came with the lease, the one that the state names. The SDK sends a call one or the other, never both.
func named(handle, state []byte) (revocationHandle, error) {
	if len(handle) != 0 {
		return decodeHandle(handle)
	}
	s, err := decodeState(state)
	return s.handle(), err
}
