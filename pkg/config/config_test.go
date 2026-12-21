package config_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	pluginsettings "github.com/omniviewdev/plugin-sdk/settings"

	"github.com/omniviewdev/omniview-plugin-vault/pkg/config"
	"github.com/omniviewdev/omniview-plugin-vault/pkg/vault"
)

func environment(values map[string]string) func(string) string {
	return func(name string) string { return values[name] }
}

func write(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestTheTokenIsReadFromTheFileThenTheEnvironmentAndNothingElse(t *testing.T) {
	file := write(t, "token", "hvs.from-file\n")
	empty := write(t, "empty", " \n")
	c := &config.Connector{Env: environment(map[string]string{"VAULT_TOKEN": "hvs.from-env", "OTHER": "hvs.other"})}
	settings := func(mutate func(*config.Settings)) config.Settings {
		s := config.Defaults()
		s.Address = "https://vault.example.com:8200"
		mutate(&s)
		return s
	}

	for name, tc := range map[string]struct {
		settings config.Settings
		want     error
	}{
		"a file":                     {settings(func(s *config.Settings) { s.TokenFile = file }), nil},
		"the environment":            {settings(func(*config.Settings) {}), nil},
		"another variable":           {settings(func(s *config.Settings) { s.TokenEnv = "OTHER" }), nil},
		"a variable that is not set": {settings(func(s *config.Settings) { s.TokenEnv = "NOT_SET" }), config.ErrNoToken},
		"no variable":                {settings(func(s *config.Settings) { s.TokenEnv = "" }), config.ErrNoToken},
		"an empty file is no token, even with a variable set": {settings(func(s *config.Settings) { s.TokenFile = empty }), config.ErrNoToken},
	} {
		_, err := c.Client(tc.settings)
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}

	var bad *vault.ConfigError
	if _, err := c.Client(settings(func(s *config.Settings) { s.TokenFile = filepath.Join(t.TempDir(), "missing") })); !errors.As(err, &bad) {
		t.Errorf("a file that cannot be read: %v", err)
	}
	huge := write(t, "huge", string(make([]byte, 8192)))
	if _, err := c.Client(settings(func(s *config.Settings) { s.TokenFile = huge })); !errors.As(err, &bad) {
		t.Errorf("a file that is too large to hold a token: %v", err)
	}
}

func TestAClientIsKeptWhileNothingThatWentIntoItChanges(t *testing.T) {
	tokenFile := write(t, "token", "hvs.one")
	authority := write(t, "ca.pem", "not a certificate")
	c := &config.Connector{Env: environment(nil)}
	s := config.Defaults()
	s.Address, s.TokenFile = "https://vault.example.com:8200", tokenFile

	first, err := c.Client(s)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := c.Client(s); again != first {
		t.Error("the same settings made another client")
	}

	// A token that something rewrites in the file is the next request's.
	if err = os.WriteFile(tokenFile, []byte("hvs.two"), 0o600); err != nil {
		t.Fatal(err)
	}
	second, err := c.Client(s)
	if err != nil || second == first {
		t.Fatalf("a replaced token did not make a new client (%v)", err)
	}

	changed := s
	changed.VaultNamespace = "team-a"
	if third, _ := c.Client(changed); third == second {
		t.Error("another namespace did not make a new client")
	}

	// An authority file that holds no certificate is a failure, and it is the failure of the file and not a cached client's.
	s.CACert = authority
	var bad *vault.ConfigError
	if _, err = c.Client(s); !errors.As(err, &bad) {
		t.Errorf("a file of authorities with no certificate: %v", err)
	}
}

func TestTheAddressAndTheAuthorityFallBackToTheEnvironmentThenToTheDefault(t *testing.T) {
	file := write(t, "token", "hvs.t")
	for name, tc := range map[string]struct {
		env     map[string]string
		address string
		ok      bool
	}{
		"the setting":     {map[string]string{"VAULT_ADDR": "https://ignored.example.com"}, "https://vault.example.com:8200", true},
		"the environment": {map[string]string{"VAULT_ADDR": "https://env.example.com:8200"}, "", true},
		"the default":     {nil, "", true},
		"a bad one":       {map[string]string{"VAULT_ADDR": "http://env.example.com:8200"}, "", false},
	} {
		s := config.Defaults()
		s.Address, s.TokenFile = tc.address, file
		_, err := (&config.Connector{Env: environment(tc.env)}).Client(s)
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
	}

	// An authority that the environment names is read.
	s := config.Defaults()
	s.TokenFile = file
	_, err := (&config.Connector{Env: environment(map[string]string{"VAULT_CACERT": filepath.Join(t.TempDir(), "missing.pem")})}).Client(s)
	var bad *vault.ConfigError
	if !errors.As(err, &bad) {
		t.Errorf("an authority file that is not there: %v", err)
	}
}

// provider is the SDK's settings provider with the plugin's declarations, as the SDK makes it for a plugin.
func provider(t *testing.T) pluginsettings.Provider {
	t.Helper()
	return pluginsettings.NewProvider(pluginsettings.ProviderOpts{
		PluginID: "vault", PluginSettings: config.Pages(),
	})
}

func TestSettingsStartAtTheirDefaultsAndFollowAChange(t *testing.T) {
	p := provider(t)
	read := config.FromProvider(p)
	if got := read(); got.Address != "" || got.TokenEnv != "VAULT_TOKEN" || got.KubernetesNamespace != "default" ||
		len(got.Mounts) != 1 || got.Mounts[0] != "kubernetes" || got.RequestTimeout != 15*time.Second {
		t.Fatalf("defaults: %+v", got)
	}

	for id, value := range map[string]any{
		config.SettingAddress: " https://vault.example.com:8200 ", config.SettingTokenFile: "/tmp/token", config.SettingTokenEnv: "MY_TOKEN",
		config.SettingVaultNamespace: "/admin/", config.SettingMounts: []string{"k8s-a/", "/k8s-b", "k8s-a", " "}, config.SettingKubernetesNamespace: "apps",
		config.SettingRequestTimeout: 30, config.SettingCACert: "/tmp/ca.pem",
	} {
		if err := p.SetSetting(id, value); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
	}
	got := read()
	if got.Address != "https://vault.example.com:8200" || got.TokenFile != "/tmp/token" || got.TokenEnv != "MY_TOKEN" || got.VaultNamespace != "admin" ||
		got.KubernetesNamespace != "apps" || got.RequestTimeout != 30*time.Second || got.CACert != "/tmp/ca.pem" {
		t.Fatalf("after a change: %+v", got)
	}
	if len(got.Mounts) != 2 || got.Mounts[0] != "k8s-a" || got.Mounts[1] != "k8s-b" {
		t.Fatalf("mounts are cleaned: %q", got.Mounts)
	}
}

func TestTheSettingsRefuseWhatCannotWork(t *testing.T) {
	p := provider(t)
	for id, value := range map[string]any{
		config.SettingAddress:             "http://vault.example.com:8200",
		config.SettingTokenEnv:            "1BAD",
		config.SettingMounts:              []string{"../sys"},
		config.SettingKubernetesNamespace: "Not A Namespace",
		config.SettingRequestTimeout:      0,
	} {
		if err := p.SetSetting(id, value); err == nil {
			t.Errorf("%s = %v was accepted", id, value)
		}
	}
	for id, value := range map[string]any{
		config.SettingAddress: "", config.SettingTokenEnv: "", config.SettingMounts: []string{"kubernetes", "team/k8s"}, config.SettingRequestTimeout: 120,
	} {
		if err := p.SetSetting(id, value); err != nil {
			t.Errorf("%s = %v was refused: %v", id, value, err)
		}
	}
}

func TestTokenSettingsAreForDevelopmentAndNothingIsMarkedSensitiveBecauseNoneHoldsASecret(t *testing.T) {
	for _, setting := range config.Declarations() {
		switch setting.ID {
		case config.SettingTokenFile, config.SettingTokenEnv:
			if !setting.DevOnly {
				t.Errorf("%s is a development setting", setting.ID)
			}
		}
		if setting.Type == pluginsettings.Password {
			t.Errorf("%s asks for a password: a setting never holds the token", setting.ID)
		}
	}
}

func TestPagesGroupEverySettingAndKeepTheDevelopmentOnesAdvanced(t *testing.T) {
	pages := config.Pages()
	if len(pages) != 1 || pages[0].ID != "plugin" {
		t.Fatalf("pages: %+v", pages)
	}
	if err := pluginsettings.ValidateCategories(pages); err != nil {
		t.Fatal(err)
	}
	groups := map[string]bool{}
	for _, g := range pages[0].Groups {
		groups[g.ID] = true
	}
	for _, setting := range pages[0].OrderedSettings() {
		if !groups[setting.Group] {
			t.Errorf("%s is in group %q, which the page does not declare", setting.ID, setting.Group)
		}
		if strings.Contains(setting.Label, "(") {
			t.Errorf("%s label %q carries a qualifier; use a group", setting.ID, setting.Label)
		}
		if setting.Group == "development" && !setting.Advanced {
			t.Errorf("%s: development settings are advanced", setting.ID)
		}
	}
	if len(pages[0].Settings) != len(config.Declarations()) {
		t.Errorf("a page holds %d settings, the plugin declares %d", len(pages[0].Settings), len(config.Declarations()))
	}
}
