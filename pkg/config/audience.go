package config

import (
	"errors"
	"strings"

	"github.com/omniviewdev/plugin-sdk/pkg/credential"

	"github.com/omniviewdev/omniview-plugin-vault/pkg/vault"
)

// ErrAudienceForm is the answer for an entry of the kubernetes_audience setting that is not written mount=origin.
var ErrAudienceForm = errors.New("an entry is written mount=origin, such as kubernetes=https://api.example.com:6443: " +
	"the scheme, host and port at which your kubeconfig reaches the cluster, with no path")

// ParseAudience reads one entry of the kubernetes_audience setting: the mount of a Kubernetes secrets engine, an equals sign, and the
// origin (scheme, host and port, no path) at which the connections to the cluster that the engine is attached to reach it.
func ParseAudience(entry string) (mount string, origin credential.Claim, err error) {
	name, address, found := strings.Cut(entry, "=")
	mount = vault.CleanMount(name)
	if !found || !vault.ValidMount(mount) {
		return "", credential.Claim{}, ErrAudienceForm
	}
	if origin, err = audienceOrigin(address); err != nil {
		return "", credential.Claim{}, err
	}
	return mount, origin, nil
}

// audienceOrigin is the origin that an address names: an http or https one, in the form that the host compares. A slash that ends it
// is allowed, as people paste addresses with one; a path, a query and user information are not.
func audienceOrigin(address string) (credential.Claim, error) {
	origin, err := credential.Origin(strings.TrimSuffix(strings.TrimSpace(address), "/"))
	if err != nil || !(strings.HasPrefix(origin.Value, "https://") || strings.HasPrefix(origin.Value, "http://")) {
		return credential.Claim{}, ErrAudienceForm
	}
	return origin, nil
}

// audiences reads the entries of the setting into the origin of each mount. An entry that names a mount and says something that is
// not an origin is a mount with no audience, which is not the same as a mount with no entry: a person said what they wanted to
// say, and it is not the address that the engine uses for itself that is to be attested in its place. An entry that names no mount
// is left out, and the first entry of a mount is the one that counts. The setting's validator refuses all of these, so they are
// only values that were stored before it did.
func audiences(entries []string) map[string]credential.Claim {
	out := make(map[string]credential.Claim, len(entries))
	for _, entry := range entries {
		name, address, found := strings.Cut(entry, "=")
		mount := vault.CleanMount(name)
		if _, repeated := out[mount]; !found || !vault.ValidMount(mount) || repeated {
			continue
		}
		origin, err := audienceOrigin(address)
		if err != nil {
			origin = credential.Claim{}
		}
		out[mount] = origin
	}
	return out
}
