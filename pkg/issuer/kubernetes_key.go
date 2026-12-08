package issuer

import (
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/omniviewdev/plugin-sdk/pkg/credential"

	"github.com/omniviewdev/omniview-plugin-vault/pkg/vault"
)

// A candidate of the Kubernetes issuer is a role of a Vault Kubernetes secrets engine, and its key is the path that Vault
// serves the role's credentials at, which is what a person who knows Vault would write:
//
//	kubernetes/creds/view
//
// The Basic profile has no parameters, so the key also says whether the service account is bound in one namespace (the
// default) or in the whole cluster, as the query of that path would:
//
//	kubernetes/creds/view?cluster_role_binding=true
//
// Under the Extended profile the same choice is the parameter of that name, and it overrides the key's. Under the Standard
// profile the candidate is only the mount, and the role is a parameter too (see standardKey).
const (
	credsSegment = "/creds/"
	// clusterWide is the only option that a key carries.
	clusterWide = "cluster_role_binding=true"
	// maxKeyBytes is the SDK's limit for the key of a candidate.
	maxKeyBytes = 128
)

// key is a parsed candidate key.
type key struct {
	Mount              string
	Role               string
	ClusterRoleBinding bool
}

// String is the key as it is offered to the host.
func (k key) String() string {
	text := k.Mount + credsSegment + k.Role
	if k.ClusterRoleBinding {
		text += "?" + clusterWide
	}
	return text
}

// parseKey reads a key. It is false for any text that this issuer did not offer.
func parseKey(text string) (key, bool) {
	path, query, hasQuery := strings.Cut(text, "?")
	if hasQuery && query != clusterWide {
		return key{}, false
	}
	at := strings.LastIndex(path, credsSegment)
	if at < 0 {
		return key{}, false
	}
	k := key{Mount: path[:at], Role: path[at+len(credsSegment):], ClusterRoleBinding: hasQuery}
	if !vault.ValidMount(k.Mount) || !vault.ValidRole(k.Role) {
		return key{}, false
	}
	return k, true
}

// standardKey is the key of a request under the Standard profile, whose candidate is a mount and whose role is a parameter. A
// candidate that is not the path of a mount is one that was not offered; a role that is not a Vault role is invalid, which the
// host's check of the declaration cannot tell.
func standardKey(candidate string, parameters map[string]string) (key, error) {
	if !vault.ValidMount(candidate) {
		return key{}, status.Error(codes.NotFound, "")
	}
	role := parameters[ParamRole]
	if !vault.ValidRole(role) {
		return key{}, credential.ErrInvalidParameters
	}
	return key{Mount: candidate, Role: role, ClusterRoleBinding: false}, nil
}
