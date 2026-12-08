package issuer

import (
	"encoding/json"
	"errors"
	"time"
)

const (
	// capSlack is how far short of a cap the plugin keeps a lease. The SDK counts the cap from the moment that it received the
	// request, which is before the plugin asks Vault, so a lease of exactly the cap would end after it.
	capSlack = 250 * time.Millisecond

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
