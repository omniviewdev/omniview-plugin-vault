// Package issuer declares the credential issuers of the plugin: what Vault's secrets engines can make for another plugin
// to authenticate with, as the SDK's issuer API takes it.
//
// An issuer lists what Vault offers (its candidates), asks Vault for credentials from a role, reports how long they last and whether
// they can be renewed, and, where the host asks for it, revokes them. It holds no state of its own: what it needs to renew a lease comes
// back from the host as the lease's private state, and what it needs to revoke it, as the revocation handle that it gave the host with
// the lease (or, for a host that has no handle, as the state).
package issuer

import (
	"context"
	"fmt"
	"time"

	"github.com/omniviewdev/plugin-sdk/pkg/credential"

	"github.com/omniviewdev/omniview-plugin-vault/pkg/config"
	"github.com/omniviewdev/omniview-plugin-vault/pkg/vault"
)

// Profile is what the plugin declares to the host, which is fixed when the host binds the plugin and so cannot follow a setting, or
// what the host offers: a plugin is not told what the host negotiated until after its declarations are made, and a host that did not
// negotiate what a plugin declares fails the plugin's load. So the profile is chosen once, when the plugin starts (see
// ProfileEnvironment).
type Profile string

const (
	// Standard declares typed parameters (the role, the namespace and the cluster role binding), the AWS secrets engine, the credential
	// type of a Vault login (TokenType), which a person stores, and explicit revocation. A candidate is a mount, because the role is a
	// parameter. The issuers take the login as their input (InputName): they sign in to Vault with that token, at the address that it
	// holds, and never with the token of the settings, and they revoke a lease with it. Each lease that they make is named to the host by a
	// revocation handle, or stated unrevocable. It needs a host that has negotiated the parameters, the AWS credential type, the inputs of
	// a revocation and the revocation handle, and that serves issuers that revoke. It is the default.
	Standard Profile = "standard"
	// Basic declares what a host that offers none of that serves: leases that end of themselves (TTL-bound revocation), and no typed
	// parameters. A recipe names a candidate and a cap on the lease, so the candidate carries what a parameter would: the mount and the
	// role, and whether the service account is bound in a namespace or in the whole cluster. It has no AWS issuer and no input: it signs
	// in with the token of the settings.
	Basic Profile = "basic"
)

// ProfileEnvironment names the environment variable that chooses the profile. It is read once, when the plugin starts: like
// the Kubernetes plugin's development switch for credentials, it has to be set on the command that starts the host.
const ProfileEnvironment = "OMNIVIEW_VAULT_ISSUER_PROFILE"

// ParseProfile reads the value of ProfileEnvironment. Nothing is the Standard profile.
func ParseProfile(text string) (Profile, error) {
	switch Profile(text) {
	case "", Standard:
		return Standard, nil
	case Basic:
		return Basic, nil
	default:
		return "", fmt.Errorf("%s is %q: it is %q or %q", ProfileEnvironment, text, Standard, Basic)
	}
}

// Logger is the part of the SDK's logger that the issuers use. They log what happened to a lease (a short digest of its ID, the role
// and the expiry) and never a token, and nothing of what Vault's secrets contain.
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
	// profile uses it; the Standard profile does not.
	Client func(config.Settings) (*vault.Client, error)
	// Login is the client for a login that the host gave the plugin as an input: the address, the token and the namespace of the
	// credential. The Standard profile uses it.
	Login func(settings config.Settings, address, token, namespace string) (*vault.Client, error)
	// Now is the time. The SDK's test harness moves it.
	Now func() time.Time
	// Log says what happened.
	Log Logger
}

// All are the issuers that the plugin declares under the profile. The AWS issuer is declared only by the Standard profile: a host that
// has not negotiated the AWS credential type refuses the declarations of a plugin that names it, and the Basic profile is what such a
// host can load.
func All(deps Deps, profile Profile) []credential.Issuer {
	issuers := []credential.Issuer{Kubernetes(deps, profile)}
	if profile == Standard {
		issuers = append(issuers, AWS(deps))
	}
	return issuers
}
