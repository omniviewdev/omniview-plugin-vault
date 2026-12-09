package issuer

import (
	"context"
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

	// stateVersion is the layout of the state that the issuer keeps with a lease.
	stateVersion = 1
	// maxLeaseIDBytes bounds a lease ID that is accepted back: Vault's are a mount, a role and 24 characters.
	maxLeaseIDBytes = 512
)

// leaseState is what the host keeps for the plugin with each lease, sealed, and gives back to renew or revoke it: the plugin
// itself keeps nothing between calls.
type leaseState struct {
	Version int `json:"v"`
	// Lease is the lease in Vault, by which it is renewed and revoked.
	Lease string `json:"lease"`
	// Ends says whether revoking the lease in Vault ends the credential itself: the service account that Vault made is deleted, the IAM
	// user that Vault made is deleted. It does not for the token of a service account that already existed, or for STS credentials,
	// which are good until they expire whatever Vault does with their lease. It is false when the plugin could not tell, and a
	// revocation then claims nothing.
	Ends bool `json:"ends,omitempty"`
	// Token is the material of the lease, kept only for a lease that can be renewed: renewing the lease in Vault extends it
	// and does not make new material, and the SDK wants the whole credential back from a renewal.
	Token string `json:"token,omitempty"`
	// AccessKeyID, SecretAccessKey and SessionToken are the material of an AWS lease, kept under the same rule as Token.
	AccessKeyID     string `json:"akid,omitempty"`
	SecretAccessKey string `json:"sak,omitempty"`
	SessionToken    string `json:"st,omitempty"`
}

// encode is the state as the host keeps it. It holds a token, when the lease is renewable, and so it is never logged.
func (s leaseState) encode() []byte {
	s.Version = stateVersion
	encoded, _ := json.Marshal(s) // Strings and a number: it cannot fail.
	return encoded
}

var errState = errors.New("issuer: the state of the lease is not one that this plugin made")

func decodeState(encoded []byte) (leaseState, error) {
	var s leaseState
	if err := json.Unmarshal(encoded, &s); err != nil || s.Version != stateVersion || s.Lease == "" || len(s.Lease) > maxLeaseIDBytes {
		return leaseState{}, errState
	}
	return s, nil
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
		log.Warnw(ctx, "the renewed lease lasts longer than the host allows", "lease", leaseID, "lasts", secret.Duration, "cap", limit)
		return time.Time{}, false, status.Error(codes.DataLoss, "")
	}
	expires = expiry(started, secret.Duration)
	if left := expires.Sub(now()); secret.Duration <= 0 || left < minRenewedLife {
		log.Warnw(ctx, "the lease has no renewable life left: it is at the maximum that Vault allows it; the host makes a new one",
			"lease", leaseID, "lasts", secret.Duration, "left", left)
		return time.Time{}, false, status.Error(codes.FailedPrecondition, "")
	}
	capped := increment > 0 && secret.Duration < increment
	if capped {
		log.Infow(ctx, "Vault granted less than was asked: the lease is at the maximum that it allows, so it is not renewed again and the host makes a new one",
			"lease", leaseID, "asked", increment, "lasts", secret.Duration)
	}
	return expires, secret.Renewable && !capped, nil
}
