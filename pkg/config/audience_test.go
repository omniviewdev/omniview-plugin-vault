package config_test

import (
	"testing"

	"github.com/omniviewdev/omniview-plugin-vault/pkg/config"
)

func TestAnAudienceEntryIsAMountAndTheOriginThatYourKubeconfigReachesItsClusterAt(t *testing.T) {
	for entry, want := range map[string][2]string{
		"kubernetes=https://api.example.com:6443":       {"kubernetes", "https://api.example.com:6443"},
		" team/k8s/ = HTTPS://API.Example.com ":         {"team/k8s", "https://api.example.com:443"},
		"/kubernetes/=https://api.example.com:6443/":    {"kubernetes", "https://api.example.com:6443"}, // A slash that ends an address is pasted along with it.
		"kubernetes=http://127.0.0.1:8001":              {"kubernetes", "http://127.0.0.1:8001"},
		"kubernetes=https://[2001:db8::10]:6443":        {"kubernetes", "https://[2001:db8::10]:6443"},
		"k8s-prod_1.v2=https://bücher.example.com:6443": {"k8s-prod_1.v2", "https://xn--bcher-kva.example.com:6443"},
		"kubernetes=https://kubernetes.default.svc":     {"kubernetes", "https://kubernetes.default.svc:443"}, // A person's word is taken for what it is.
	} {
		mount, origin, err := config.ParseAudience(entry)
		if err != nil || mount != want[0] || origin.Value != want[1] {
			t.Errorf("%q: %q %q, %v; want %q %q", entry, mount, origin.Value, err, want[0], want[1])
		}
	}
	for _, entry := range []string{
		"", "kubernetes", "kubernetes=", "=https://api.example.com", " =https://api.example.com", "https://api.example.com:6443",
		"kubernetes=api.example.com:6443", "kubernetes=https://", "kubernetes=https://api.example.com/path", "kubernetes=https://api.example.com//",
		"kubernetes=https://api.example.com:6443?x=1", "kubernetes=https://api.example.com#x", "kubernetes=https://user:pw@api.example.com",
		"kubernetes=ftp://api.example.com", "kubernetes=ssh://api.example.com", "kubernetes=https://api.example.com:99999",
		"../sys=https://api.example.com", "k8s/../sys=https://api.example.com", "a b=https://api.example.com", "kubernetes=https://api.example.com=x",
	} {
		if mount, origin, err := config.ParseAudience(entry); err == nil {
			t.Errorf("%q was accepted as %q %q", entry, mount, origin.Value)
		}
	}
}

func TestTheAudienceSettingIsValidatedAndReadIntoTheOriginOfEachMount(t *testing.T) {
	p := provider(t)
	read := config.FromProvider(p)
	if got := read(); len(got.KubernetesAudience) != 0 {
		t.Fatalf("by default there is no audience of a mount's own: %v", got.KubernetesAudience)
	}

	if err := p.SetSetting(config.SettingKubernetesAudience, []string{
		"kubernetes=https://api.prod.example.com:6443", " ", "team/k8s=https://api.team.example.com",
	}); err != nil {
		t.Fatal(err)
	}
	got := read().KubernetesAudience
	if len(got) != 2 || got["kubernetes"].Value != "https://api.prod.example.com:6443" || got["team/k8s"].Value != "https://api.team.example.com:443" {
		t.Fatalf("the audience of each mount: %v", got)
	}

	for name, value := range map[string][]string{
		"an entry that is not written mount=origin": {"kubernetes"},
		"an address with a path":                    {"kubernetes=https://api.example.com/clusters/c-1"},
		"a mount that is not one":                   {"../sys=https://api.example.com"},
		"a mount that is written twice":             {"kubernetes=https://a.example.com", "/kubernetes/=https://b.example.com"},
	} {
		if err := p.SetSetting(config.SettingKubernetesAudience, value); err == nil {
			t.Errorf("%s was accepted: %q", name, value)
		}
	}
	// What was refused did not replace what was set.
	if got = read().KubernetesAudience; len(got) != 2 {
		t.Errorf("a refused value changed the setting: %v", got)
	}
}
