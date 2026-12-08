// Package issuer declares the credential issuers of the plugin: what Vault's secrets engines can make for another plugin
// to authenticate with, as the SDK's issuer API takes it.
//
// An issuer lists the roles that Vault offers (its candidates), asks Vault for credentials from one of them, reports how
// long they last and whether they can be renewed, and, where the host asks for it, revokes them. It holds no state of
// its own: what it needs to renew or revoke a lease comes back from the host as the lease's private state.
package issuer

import (
	"context"
	"fmt"
	"time"

	"github.com/omniviewdev/plugin-sdk/pkg/credential"

	"github.com/omniviewdev/omniview-plugin-vault/pkg/config"
	"github.com/omniviewdev/omniview-plugin-vault/pkg/vault"
)

// Profile is what the plugin declares to the host, which is fixed when the host binds the plugin and so cannot follow a
// setting, or what the host offers: a plugin is not told what the host negotiated until after its declarations are made, and a
// host that did not negotiate what a plugin declares fails the plugin's load. So the profile is chosen once, when the plugin
// starts (see ProfileEnvironment), and the default is the one that every host loads.
type Profile string

const (
	// Basic declares what every Omniview host that serves issuers serves today: leases that end of themselves (TTL-bound
	// revocation), and no typed parameters. A recipe names a candidate and a cap on the lease, so the candidate carries
	// what a parameter would: the mount and the role, and whether the service account is bound in a namespace or in the
	// whole cluster.
	Basic Profile = "basic"
	// Extended declares typed parameters (namespace, cluster role binding and TTL), explicit revocation through Vault,
	// and the AWS secrets engine. A host that has not negotiated the parameters and the AWS credential type refuses a
	// plugin that declares them, so this is for a host that has.
	Extended Profile = "extended"
	// Standard declares typed parameters (the role, the namespace and the cluster role binding) and the AWS secrets engine. The
	// leases end of themselves (TTL-bound revocation), and a candidate is a mount, because the role is a parameter. It needs a
	// host that has negotiated the parameters and the AWS credential type. It also declares the credential type of a Vault login
	// (TokenType), which a person stores, and the issuers take it as their input (InputName): they sign in to Vault with that token, at
	// the address that it holds, and never with the token of the settings. It needs a host that gives an issuer its inputs.
	Standard Profile = "standard"
)

// ProfileEnvironment names the environment variable that chooses the profile. It is read once, when the plugin starts: like
// the Kubernetes plugin's development switch for credentials, it has to be set on the command that starts the host.
const ProfileEnvironment = "OMNIVIEW_VAULT_ISSUER_PROFILE"

// ParseProfile reads the value of ProfileEnvironment. Nothing is the Basic profile.
func ParseProfile(text string) (Profile, error) {
	switch Profile(text) {
	case "", Basic:
		return Basic, nil
	case Standard:
		return Standard, nil
	case Extended:
		return Extended, nil
	default:
		return "", fmt.Errorf("%s is %q: it is %q, %q or %q", ProfileEnvironment, text, Basic, Standard, Extended)
	}
}

// Logger is the part of the SDK's logger that the issuers use. They log what happened to a lease (its ID, the role and the
// expiry) and never a token, and nothing of what Vault's secrets contain.
type Logger interface {
	Debugw(ctx context.Context, msg string, keyValues ...any)
	Infow(ctx context.Context, msg string, keyValues ...any)
	Warnw(ctx context.Context, msg string, keyValues ...any)
}

// Deps is what the issuers need of the plugin around them.
type Deps struct {
	// Settings is what the plugin's settings say now.
	Settings func() config.Settings
	// Client is the client of the Vault server that the settings name, signed in with the development token of the settings. The Basic
	// and Extended profiles use it; the Standard profile does not.
	Client func(config.Settings) (*vault.Client, error)
	// Login is the client for a login that the host gave the plugin as an input: the address, the token and the namespace of the
	// credential. The Standard profile uses it.
	Login func(settings config.Settings, address, token, namespace string) (*vault.Client, error)
	// Now is the time. The SDK's test harness moves it.
	Now func() time.Time
	// Log says what happened.
	Log Logger
}

// All are the issuers that the plugin declares under the profile. The AWS issuer is declared only by the Standard and Extended
// profiles: a host that has not negotiated the AWS credential type refuses the declarations of a plugin that names it, and the Basic
// profile is what such a host can load.
func All(deps Deps, profile Profile) []credential.Issuer {
	issuers := []credential.Issuer{Kubernetes(deps, profile)}
	if profile == Standard || profile == Extended {
		issuers = append(issuers, AWS(deps, profile))
	}
	return issuers
}
