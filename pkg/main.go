// Command plugin is the Omniview plugin for HashiCorp Vault. It declares credential issuers: Vault's secrets engines make
// short-lived credentials (today, Kubernetes service account tokens), and the host serves them to the connections of other
// plugins that are bound to one.
package main

import (
	"context"
	"os"
	"time"

	"github.com/omniviewdev/plugin-sdk/pkg/credential"
	"github.com/omniviewdev/plugin-sdk/pkg/sdk"

	"github.com/omniviewdev/omniview-plugin-vault/pkg/config"
	"github.com/omniviewdev/omniview-plugin-vault/pkg/issuer"
)

// pluginID is the ID of the plugin, which is the id of plugin.yaml.
const pluginID = "vault"

func main() {
	// What the plugin declares to the host is fixed when the host binds it, before the host hydrates the plugin's settings, so
	// the choice of declarations is made from the environment, once, here.
	profile, err := issuer.ParseProfile(os.Getenv(issuer.ProfileEnvironment))
	if err != nil {
		panic(err)
	}

	plugin := sdk.NewPlugin(sdk.PluginOpts{ID: pluginID, Settings: config.Declarations(), Debug: false})
	configLog := plugin.Log.Named("config")
	connector := &config.Connector{
		Env:  os.Getenv,
		Warn: func(message string, keyValues ...any) { configLog.Warnw(context.Background(), message, keyValues...) },
	}
	deps := issuer.Deps{
		Settings: config.FromProvider(plugin.SettingsProvider),
		Client:   connector.Client,
		Login:    connector.Login,
		Now:      time.Now,
		Log:      plugin.Log.Named("issuer"),
	}
	if err = credential.RegisterPlugin(plugin, credential.PluginOpts{Types: issuer.Types(profile), Issuers: issuer.All(deps, profile), Slots: nil}); err != nil {
		panic(err)
	}
	plugin.Log.Infow(context.Background(), "the Vault plugin starts", "issuerProfile", string(profile))
	plugin.Serve()
}
