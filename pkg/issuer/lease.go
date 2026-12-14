package issuer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/omniviewdev/omniview-plugin-vault/pkg/vault"
)

const (
	// capSlack is how far short of a cap the plugin keeps a lease. The SDK counts the cap from the moment that it received the
	// request, which is before the plugin asks Vault, so a lease of exactly the cap would end after it.
	capSlack = 250 * time.Millisecond

	// minRenewedLife is the least life that a renewed lease has left when the plugin has Vault's answer. The host will not take a lease
	// that has less than a second left when it receives it (minLeaseLife in its lease cache), and the SDK refuses one that has none as
	// data loss, which the host takes for a refusal for good and parks the recipe at.
	minRenewedLife = time.Second

	// stateVersion is the layout of the state that the issuer keeps with a lease. A state of another layout is not one that this plugin
	// made: the second names the server that made the lease, which a revocation by the state needs.
	stateVersion = 2
	// handleVersion is the layout of the revocation handle, which is its own: see revocationHandle.
	handleVersion = 1
	// maxHandleBytes is the most that the SDK takes of a revocation handle.
	maxHandleBytes = 512
	// maxLeaseIDBytes bounds a lease ID that is accepted back: Vault's are a mount, a role and 24 characters.
	maxLeaseIDBytes = 512
)

// leaseState is what renews a lease, which the issuer gives the host with the lease and the host gives back to Renew: the plugin itself keeps
// nothing between calls. It holds the lease and where Vault made it, and, for a lease that can be renewed, the credential itself, which the
// SDK wants back whole from a renewal. A host that negotiated the revocation handle (credential.revocation-handle.v1) keeps it in memory
// only, and never in its durable record, and names a lease to Revoke by the handle and not by it. A host built before the handle keeps
// it as it kept it, and gives it to Revoke too, which then reads the lease and the server from it.
//
// A credential that revoking its lease does not end has no state at all, for there is nothing to renew or to revoke it by: STS
// credentials, which are good until AWS ends them, and the token of a service account that already existed, which is good until it
// expires. The issuer states it unrevocable, and the host says that the revocation is unknown, which is the truth.
type leaseState struct {
	Version int `json:"v"`
	// Lease is the lease in Vault, by which it is renewed and revoked.
	Lease string `json:"lease"`
	// Server and Namespace are where Vault made the lease (vault.Client.Server and Namespace). Vault answers a request to end a lease that it
	// does not know as it answers one for a lease that is gone, with success, so a login for another server would be told that the lease
	// was revoked when it was not: only a login for this server is used to renew or to revoke the lease (see madeBy).
	Server    string `json:"server"`
	Namespace string `json:"ns,omitempty"`
	// Token is the material of the lease, kept only for a lease that can be renewed: renewing the lease in Vault extends it
	// and does not make new material, and the SDK wants the whole credential back from a renewal.
	Token string `json:"token,omitempty"`
	// AccessKeyID and SecretAccessKey are the material of an AWS lease, kept under the same rule as Token. (STS credentials, which
	// hold a session token too, have no state.)
	AccessKeyID     string `json:"akid,omitempty"`
	SecretAccessKey string `json:"sak,omitempty"`
}

// revocationHandle is how the plugin names a lease to the host so that the host can have it revoked (credential.revocation-handle.v1): the
// ID of the lease in Vault and where Vault made it, as the SDK's documentation has it, and nothing more. The host keeps it in a durable
// record, so that it can revoke after it restarted, and gives it back to Revoke and to nothing else. So it never holds what could serve
// the credential again (the token or the key of the lease, whether or not the lease can be renewed) or the login that signs in to Vault,
// and it is a value of its own and not the state or a slice of it. The SDK refuses a handle that contains a secret of the lease's own
// material, which is the one mistake that it can see.
type revocationHandle struct {
	Version int `json:"v"`
	// Lease is the lease in Vault, which sys/leases/revoke ends.
	Lease string `json:"lease"`
	// Server and Namespace are where Vault made the lease, as in leaseState: a login for another is not used to revoke it.
	Server    string `json:"server"`
	Namespace string `json:"ns,omitempty"`
}

// stateOf is the state of a lease that the client's server made, before the material of a lease that can be renewed is put in it.
func stateOf(client *vault.Client, leaseID string) leaseState {
	return leaseState{Lease: leaseID, Server: client.Server(), Namespace: client.Namespace()}
}

// handle is the revocation handle of the lease that the state is of: its ID and its server, and none of the material.
func (s leaseState) handle() revocationHandle {
	return revocationHandle{Lease: s.Lease, Server: s.Server, Namespace: s.Namespace}
}

// madeBy says whether the client is for the server, and the namespace, where Vault made the lease.
func (s leaseState) madeBy(client *vault.Client) bool {
	return s.Server == client.Server() && s.Namespace == client.Namespace()
}

// madeBy says whether the client is for the server, and the namespace, where Vault made the lease.
func (h revocationHandle) madeBy(client *vault.Client) bool {
	return h.Server == client.Server() && h.Namespace == client.Namespace()
}

// encode is the state as the host keeps it. It holds a token, when the lease is renewable, and so it is never logged.
func (s leaseState) encode() []byte {
	s.Version = stateVersion
	encoded, _ := json.Marshal(s) // Strings and a number: it cannot fail.
	return encoded
}

// encode is the handle as the host keeps it.
func (h revocationHandle) encode() []byte {
	h.Version = handleVersion
	encoded, _ := json.Marshal(h) // Strings and a number: it cannot fail.
	return encoded
}

// fits says whether the SDK takes the handle. It holds the lease ID (a mount and a role, which a person names), the server and the
// namespace, so that it can be longer than the limit where the names are very long: a lease that cannot be named to the host cannot be
// revoked by it, and the issuer ends the lease and refuses, and does not hand over a lease that nothing will end.
func (h revocationHandle) fits() bool { return len(h.encode()) <= maxHandleBytes }

var (
	errState  = errors.New("issuer: the state of the lease is not one that this plugin made")
	errHandle = errors.New("issuer: the revocation handle is not one that this plugin made")
)

func decodeState(encoded []byte) (leaseState, error) {
	var s leaseState
	if err := json.Unmarshal(encoded, &s); err != nil || s.Version != stateVersion || !namesLease(s.Lease, s.Server) {
		return leaseState{}, errState
	}
	return s, nil
}

func decodeHandle(encoded []byte) (revocationHandle, error) {
	var h revocationHandle
	if err := json.Unmarshal(encoded, &h); err != nil || h.Version != handleVersion || !namesLease(h.Lease, h.Server) {
		return revocationHandle{}, errHandle
	}
	return h, nil
}

// namesLease says whether a lease ID and a server are ones that a state or a handle can hold.
func namesLease(leaseID, server string) bool {
	return leaseID != "" && len(leaseID) <= maxLeaseIDBytes && server != ""
}

// leaseRef is how a lease is named in the log: a short digest of its ID, and never the ID. The ID is a secret of the lease, as the token
// is: whoever holds it and a token that may revoke or renew leases can end the lease or extend it. The digest tells one lease from
// another in the log.
func leaseRef(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:6])
}

// within is how long a lease may be asked to last when the host will not take one that lasts longer than limit, which is
// zero when the host set no limit. The answer is whole seconds, the unit that Vault takes, and a little short of the limit
// (see capSlack). It is false when the limit leaves no time at all.
func within(limit time.Duration) (time.Duration, bool) {
	if limit <= 0 {
		return 0, true
	}
	room := (limit - capSlack).Truncate(time.Second)
	return room, room > 0
}

// asked is how long to ask Vault for a lease to last: what a person or the role wants, kept within the limit of the host. It
// is zero when nothing says, and Vault then uses the role's default.
func asked(wanted, limit time.Duration) (time.Duration, bool) {
	room, ok := within(limit)
	if !ok {
		return 0, false
	}
	if room > 0 && (wanted == 0 || wanted > room) {
		return room, true
	}
	return wanted, true
}

// expiry is when a lease that Vault made at some moment after started, and that lasts for duration, ends no later than: the
// duration counted from started, in whole seconds. The cluster counts the life of a token from the second in which it made it,
// and cuts the time to whole seconds, so that a token can end up to a second before started+duration, but never after the
// start of the second that started is in.
func expiry(started time.Time, duration time.Duration) time.Time {
	return started.Add(duration).Truncate(time.Second)
}

// renewedLife is what a renewal of a lease comes to, given Vault's answer to the request to extend it by increment (zero when the host
// set no cap). Vault grants no more than the lease's own maximum (lease_max of the AWS engine, token_max_ttl of a Kubernetes role), so
// the renewal that reaches it is answered with the time that is left, which is less than was asked, and the next with nothing: the
// lease has come to the end of its renewable life.
//
// That is not a failure of the lease, and it is not one for the host to be refused. The answer is told in the two ways that the host
// reads (backend/pkg/plugin/credentialhost/lease_cache.go): a renewal that was capped is delivered with the expiry that Vault granted and
// as a lease that cannot be renewed, so that the host asks for a new one (an Issue) while this one is still good; and a renewal that
// leaves too little to deliver is failed as FailedPrecondition, which the host does not take for good (unlike data loss and invalid
// parameters, which park the recipe): it asks again after a wait, and as a renewal has failed it issues.
func renewedLife(ctx context.Context, log Logger, now func() time.Time, started time.Time, leaseID string, secret *vault.Secret, increment, limit time.Duration) (expires time.Time, renewable bool, err error) {
	if limit > 0 && secret.Duration > limit-capSlack {
		log.Warnw(ctx, "the renewed lease lasts longer than the host allows", "lease", leaseRef(leaseID), "lasts", secret.Duration, "cap", limit)
		return time.Time{}, false, status.Error(codes.DataLoss, "")
	}
	expires = expiry(started, secret.Duration)
	if left := expires.Sub(now()); secret.Duration <= 0 || left < minRenewedLife {
		log.Warnw(ctx, "the lease has no renewable life left: it is at the maximum that Vault allows it; the host makes a new one",
			"lease", leaseRef(leaseID), "lasts", secret.Duration, "left", left)
		return time.Time{}, false, status.Error(codes.FailedPrecondition, "")
	}
	capped := increment > 0 && secret.Duration < increment
	if capped {
		log.Infow(ctx, "Vault granted less than was asked: the lease is at the maximum that it allows, so it is not renewed again and the host makes a new one",
			"lease", leaseRef(leaseID), "asked", increment, "lasts", secret.Duration)
	}
	return expires, secret.Renewable && !capped, nil
}
