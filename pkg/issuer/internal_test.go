package issuer

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/omniviewdev/plugin-sdk/pkg/credential"

	"github.com/omniviewdev/omniview-plugin-vault/pkg/vault"
)

func TestAKeyIsThePathOfTheCredentialsAndRoundTrips(t *testing.T) {
	for text, want := range map[string]key{
		"kubernetes/creds/view":                           {Mount: "kubernetes", Role: "view"},
		"kubernetes/creds/view?cluster_role_binding=true": {Mount: "kubernetes", Role: "view", ClusterRoleBinding: true},
		"team/k8s/creds/ro-1.v2":                          {Mount: "team/k8s", Role: "ro-1.v2"},
		"creds/creds/creds":                               {Mount: "creds", Role: "creds"},
		"a/creds/b/creds/view":                            {Mount: "a/creds/b", Role: "view"}, // the last /creds/ is the one that ends the mount
	} {
		got, ok := parseKey(text)
		if !ok || got != want || got.String() != text {
			t.Errorf("%q: %+v %v (%q)", text, got, ok, got.String())
		}
	}
	for _, text := range []string{
		"", "view", "/creds/view", "kubernetes/creds", "kubernetes/creds/", "kubernetes/creds/view/", "kubernetes/creds/a/b", "k8s//creds/view",
		"kubernetes/creds/view?", "kubernetes/creds/view?cluster_role_binding=false", "kubernetes/creds/view?cluster_role_binding=true&x=1",
		"kubernetes/creds/view?ttl=1", "kubernetes/creds/view#x", "kubernetes/creds/-view", "../creds/view", "k8s/../sys/creds/view", "k8s/creds/vie w",
		"kubernetes/creds/view?cluster_role_binding=true?",
	} {
		if got, ok := parseKey(text); ok {
			t.Errorf("%q was accepted as %+v", text, got)
		}
	}
}

func TestACapIsKeptToWholeSecondsWithRoomForTheTimeBeforeThePluginAsksVault(t *testing.T) {
	for _, tc := range []struct {
		limit time.Duration
		room  time.Duration
		ok    bool
	}{
		{0, 0, true},
		{time.Hour, 3599 * time.Second, true},
		{10 * time.Minute, 599 * time.Second, true},
		{1500 * time.Millisecond, time.Second, true},
		{1250 * time.Millisecond, time.Second, true},
		{capSlack, 0, false},
		{time.Second, 0, false},
		{time.Millisecond, 0, false},
	} {
		room, ok := within(tc.limit)
		if room != tc.room || ok != tc.ok {
			t.Errorf("within(%v) = %v, %v; want %v, %v", tc.limit, room, ok, tc.room, tc.ok)
		}
	}
	for _, tc := range []struct {
		wanted, limit time.Duration
		ask           time.Duration
		ok            bool
	}{
		{0, 0, 0, true},
		{30 * time.Minute, 0, 30 * time.Minute, true},
		{0, time.Hour, 3599 * time.Second, true},
		{30 * time.Minute, time.Hour, 30 * time.Minute, true},
		{2 * time.Hour, time.Hour, 3599 * time.Second, true},
		{30 * time.Minute, time.Second, 0, false},
	} {
		ask, ok := asked(tc.wanted, tc.limit)
		if ask != tc.ask || ok != tc.ok {
			t.Errorf("asked(%v, %v) = %v, %v; want %v, %v", tc.wanted, tc.limit, ask, ok, tc.ask, tc.ok)
		}
	}
}

func TestTheStateOfALeaseRoundTripsAndOnlyAnEncodingOfThePluginIsTaken(t *testing.T) {
	state := leaseState{Lease: "kubernetes/creds/view/abc", Token: "tok", Ends: true}
	got, err := decodeState(state.encode())
	if err != nil || got.Lease != state.Lease || got.Token != "tok" || !got.Ends {
		t.Fatalf("%+v, %v", got, err)
	}
	if again, err := decodeState(leaseState{Lease: "x"}.encode()); err != nil || again.Ends {
		t.Fatalf("a lease that is not known to end the credential: %+v, %v", again, err)
	}
	for name, encoded := range map[string][]byte{
		"nothing":          nil,
		"text":             []byte("kubernetes/creds/view/abc"),
		"another layout":   []byte(`{"v":2,"lease":"x"}`),
		"no layout":        []byte(`{"lease":"x"}`),
		"no lease":         []byte(`{"v":1}`),
		"a lease too long": []byte(`{"v":1,"lease":"` + strings.Repeat("x", maxLeaseIDBytes+1) + `"}`),
		"something else":   []byte(`[1,2]`),
		"a number":         []byte(`1`),
	} {
		if _, err := decodeState(encoded); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestAnIssuedLeaseKeepsTheTokenInItsStateOnlyWhenItCanBeRenewedAndSaysWhetherRevokingItEndsTheToken(t *testing.T) {
	expires := time.Unix(1_800_000_000, 0)
	for _, renewable := range []bool{false, true} {
		for _, ends := range []bool{false, true} {
			issued := lease("the-token", &vault.Secret{LeaseID: "kubernetes/creds/view/abc", Renewable: renewable}, expires, credential.Claim{}, false, ends)
			state, err := decodeState(issued.IssuerPrivateState)
			if err != nil || state.Lease != "kubernetes/creds/view/abc" || state.Ends != ends {
				t.Fatalf("renewable=%v ends=%v: %+v, %v", renewable, ends, state, err)
			}
			if renewable != (state.Token == "the-token") || (!renewable && strings.Contains(string(issued.IssuerPrivateState), "the-token")) {
				t.Errorf("renewable=%v: the state holds the token: %v", renewable, state.Token != "")
			}
			if issued.Renewable != renewable || len(issued.Target) != 0 {
				t.Errorf("renewable=%v: %+v", renewable, issued)
			}
		}
	}
}

func TestAnAddressIsAnAudienceOnlyWhenItIsAnOriginThatEveryClientReachesTheClusterAt(t *testing.T) {
	for address, want := range map[string]string{
		"https://api.k8s.example.com:6443":     "https://api.k8s.example.com:6443",
		"https://K8S.Example.com":              "https://k8s.example.com:443",
		"HTTPS://k8s.example.com:6443/":        "https://k8s.example.com:6443",
		" https://k8s.example.com:6443 ":       "https://k8s.example.com:6443",
		"http://k8s.example.com:8001":          "http://k8s.example.com:8001",
		"https://bücher.example.com:6443":      "https://xn--bcher-kva.example.com:6443",
		"https://203.0.113.10:6443":            "https://203.0.113.10:6443",
		"https://[2001:db8::10]:6443":          "https://[2001:db8::10]:6443",
		"https://k8s.example.com.:6443":        "", // the canonical form of a name has no trailing dot, and an origin that has one is refused
		"https://eks.us-east-1.amazonaws.com":  "https://eks.us-east-1.amazonaws.com:443",
		"https://k8s.example.com/":             "https://k8s.example.com:443",
		"https://k8s.example.com:6443/?":       "", // a query that is empty is still a query
		"https://k8s.example.com/clusters/c-1": "",
		"https://k8s.example.com#x":            "",
		"k8s.example.com:6443":                 "",
		"https://":                             "",
		"://x":                                 "",
		"ftp://k8s.example.com":                "",
		"https://k8s.example.com:99999":        "",
		"":                                     "",
		// Credentials in an address never reach a claim, which is public: the address is not an origin at all.
		"https://user:secret@k8s.example.com:6443": "",
		// Where only Vault's own network knows the name.
		"https://127.0.0.1:6443": "", "https://[::1]:6443": "", "https://localhost:6443": "", "https://10.0.0.1:6443": "",
		"https://kubernetes.default.svc": "", "https://k8s:6443": "", "https://k8s.lan:6443": "",
	} {
		claim, ok := publicOrigin(address)
		if want == "" {
			if ok {
				t.Errorf("%q was taken as %+v", address, claim)
			}
			continue
		}
		if !ok || claim.Kind != credential.ClaimOrigin || claim.Value != want {
			t.Errorf("%q: %+v %v, want %q", address, claim, ok, want)
		}
	}
}

func TestAHostIsPublicWhenAnyClientWouldFindTheSameServerAtIt(t *testing.T) {
	for host, want := range map[string]bool{
		"k8s.example.com": true, "api.k8s.example.com": true, "K8S.EXAMPLE.COM": true, "k8s.example.com.": true, "k8s.corp": true, "xn--bcher-kva.example.com": true,
		"8.8.8.8": true, "203.0.113.10": true, "2001:db8::10": true, "2606:4700:4700::1111": true, "::ffff:8.8.8.8": true,
		// An address that is not routed on the internet, or is another machine from where another client stands.
		"127.0.0.1": false, "127.1.2.3": false, "::1": false, "0.0.0.0": false, "::": false,
		"10.96.0.1": false, "172.16.0.1": false, "172.31.255.255": false, "192.168.0.1": false, "fd00::1": false, "::ffff:10.0.0.1": false,
		"100.64.0.1": false, "100.127.255.255": false, "169.254.1.1": false, "fe80::1": false, "fe80::1%eth0": false,
		"224.0.0.1": false, "255.255.255.255": false,
		// The edges of the ranges that are not public are not widened.
		"172.15.255.255": true, "172.32.0.1": true, "100.63.255.255": true, "100.128.0.1": true, "11.0.0.1": true, "192.169.0.1": true,
		// A name that no resolver of the internet answers for.
		"localhost": false, "kubernetes": false, "k8s": false, "kubernetes.default.svc": false, "kubernetes.default.svc.cluster.local": false,
		"master.lan": false, "mac.local": false, "api.localhost": false, "k8s.internal": false, "router.home.arpa": false,
		"svc": false, "local": false, "k8s.svc.example.com": true, "notsvc.com": true, "x.notlocal": true,
	} {
		if got := publicHost(host); got != want {
			t.Errorf("publicHost(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestDurationsAreTimesOrSecondsAndAlwaysPositive(t *testing.T) {
	for text, want := range map[string]time.Duration{"30m": 30 * time.Minute, "1h30m": 90 * time.Minute, "1500": 1500 * time.Second, "3600": time.Hour, "10s": 10 * time.Second} {
		if got, err := duration(text); err != nil || got != want {
			t.Errorf("%q = %v, %v", text, got, err)
		}
	}
	for _, text := range []string{"", "soon", "0", "-5", "-5m", "0s", "1.5", "99999999999", "100000h", "1h "} {
		if _, err := duration(text); err == nil {
			t.Errorf("%q was accepted", text)
		}
	}
}

func TestTextFromVaultIsPrintableAndShort(t *testing.T) {
	if got := text("view\x00\n\t(ok)", 256); got != "view(ok)" {
		t.Errorf("%q", got)
	}
	if got := text(strings.Repeat("é", 200), 256); len(got) > 256 || strings.ContainsRune(got, '\uFFFD') {
		t.Errorf("%d bytes, %q", len(got), got[len(got)-4:])
	}
}

func TestAMountIsTakenFromTheIDOfALease(t *testing.T) {
	for id, want := range map[string]string{"kubernetes/creds/view/abc": "kubernetes", "team/k8s/creds/view/abc": "team/k8s"} {
		if got, ok := mountOf(id); !ok || got != want {
			t.Errorf("%q: %q %v", id, got, ok)
		}
	}
	for _, id := range []string{"", "view/abc", "/creds/view/abc", "../creds/view/abc", "a b/creds/x"} {
		if got, ok := mountOf(id); ok {
			t.Errorf("%q gave %q", id, got)
		}
	}
}

func TestARoleIsReadFromTheAnswerOfVault(t *testing.T) {
	r := roleOf("view", map[string]any{
		"kubernetes_role_type": "ClusterRole", "kubernetes_role_name": "view", "allowed_kubernetes_namespaces": []any{"default"},
		"token_default_ttl": json.Number("3600"), "token_max_ttl": json.Number("28800"), "generated_role_rules": "  ",
	})
	if !r.bindsInCluster() || r.onlyNamespace() != "default" || r.defaultTTL != time.Hour || r.maxTTL != 8*time.Hour || r.generated {
		t.Errorf("%+v", r)
	}
	for name, role := range map[string]*role{
		"a wildcard": roleOf("x", map[string]any{"allowed_kubernetes_namespaces": []any{"*"}}),
		"two":        roleOf("x", map[string]any{"allowed_kubernetes_namespaces": []any{"a", "b"}}),
		"a selector": roleOf("x", map[string]any{"allowed_kubernetes_namespaces": []any{"a"}, "allowed_kubernetes_namespace_selector": "env=prod"}),
		"none":       roleOf("x", map[string]any{"allowed_kubernetes_namespaces": nil}),
		"nothing":    nil,
	} {
		if only := role.onlyNamespace(); only != "" {
			t.Errorf("%s: only namespace %q", name, only)
		}
	}
	if roleOf("x", map[string]any{"generated_role_rules": "rules: []"}).generated != true {
		t.Error("a role with rules of its own generates its Role")
	}
	var absent *role
	if absent.bindsInCluster() {
		t.Error("a role that could not be read is not known to bind a ClusterRole")
	}
}

func TestAnAWSKeyIsThePathOfTheCredentialsAndRoundTrips(t *testing.T) {
	for text, want := range map[string]awsKey{
		"aws/creds/iam":         {Mount: "aws", Kind: "creds", Role: "iam"},
		"aws/sts/deploy":        {Mount: "aws", Kind: "sts", Role: "deploy"},
		"team/aws/sts/deploy":   {Mount: "team/aws", Kind: "sts", Role: "deploy"},
		"team/aws/creds/ro-1.2": {Mount: "team/aws", Kind: "creds", Role: "ro-1.2"},
		"creds/creds/creds":     {Mount: "creds", Kind: "creds", Role: "creds"},
		"sts/sts/sts":           {Mount: "sts", Kind: "sts", Role: "sts"},
		// Of two of the words that end a mount, the last is the one that does: what follows it is a role, and a role has no slash.
		"a/creds/b/sts/c":   {Mount: "a/creds/b", Kind: "sts", Role: "c"},
		"a/sts/b/creds/c":   {Mount: "a/sts/b", Kind: "creds", Role: "c"},
		"a/creds/b/creds/c": {Mount: "a/creds/b", Kind: "creds", Role: "c"},
	} {
		got, ok := parseAWSKey(text)
		if !ok || got != want || got.String() != text {
			t.Errorf("%q: %+v %v (%q)", text, got, ok, got.String())
		}
	}
	// A key is put into the path of a request that is made with the plugin's token, so what is accepted is exactly a mount and a role.
	for _, text := range []string{
		"", "iam", "aws/iam", "aws/creds", "aws/creds/", "aws/sts/", "/creds/iam", "/sts/deploy", "aws/creds/iam/", "aws/sts/deploy/",
		"aws/creds/a/b", "aws//creds/iam", "aws/creds//iam", "../creds/iam", "aws/../sys/creds/iam", "aws/./creds/iam", "aws/creds/../roles/iam",
		"aws/sts/../creds/iam", "aws/creds/..", "aws/creds/.", "aws/creds/-iam", "aws/creds/iam-", "aws/creds/.iam", "aws/creds/iam.",
		"aws/creds/iam?x=1", "aws/creds/iam#x", "aws/creds/ia m", "aws/creds/iam\n", "a b/creds/iam", "aws/creds/iam%2f..", "aws/creds/i\x00am",
		"aws/other/iam", "aws/credentials/iam", "aws/creds/" + strings.Repeat("x", 129), strings.Repeat("a", 129) + "/creds/iam",
		"aws/creds/iam?cluster_role_binding=true", "sys/leases/revoke", "aws/config/root", "aws/roles/iam",
	} {
		if got, ok := parseAWSKey(text); ok {
			t.Errorf("%q was accepted as %+v", text, got)
		}
	}
}
