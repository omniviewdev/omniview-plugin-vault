package vault_test

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/omniviewdev/omniview-plugin-vault/pkg/vault"
	"github.com/omniviewdev/omniview-plugin-vault/pkg/vault/vaulttest"
)

const goodToken = "hvs.test-token"

// writeCertificate writes the certificate of a test server to a file, as a person names a certificate authority.
func writeCertificate(t *testing.T, server *httptest.Server) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(path, certificate, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// newServer is a server with an engine at kubernetes/ that has two roles and a token that may do anything.
func newServer(t *testing.T) *vaulttest.Server {
	t.Helper()
	s := vaulttest.New(t, nil)
	s.Token(goodToken)
	s.Mount("kubernetes", "https://127.0.0.1:6443")
	s.SetRole("kubernetes", "view", vaulttest.Role{Type: "ClusterRole", RoleName: "view", Namespaces: []string{"*"}, DefaultTTL: time.Hour, MaxTTL: 8 * time.Hour})
	s.SetRole("kubernetes", "edit", vaulttest.Role{Type: "ClusterRole", RoleName: "edit", Namespaces: []string{"default"}, DefaultTTL: 30 * time.Minute})
	return s
}

func clientOf(t *testing.T, s *vaulttest.Server, token string) *vault.Client {
	t.Helper()
	c, err := vault.New(vault.Config{Address: s.URL(), CACert: s.CAFile(), Timeout: 5 * time.Second}, token)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestRequestsCarryTheTokenAndTheNamespaceAndTheShapeThatVaultTakes(t *testing.T) {
	s := newServer(t)
	c, err := vault.New(vault.Config{Address: s.URL(), CACert: s.CAFile(), Namespace: "team-a"}, goodToken)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()

	names, err := c.List(ctx, "kubernetes/roles")
	if err != nil || len(names) != 2 || names[0] != "edit" || names[1] != "view" {
		t.Fatalf("List = %v, %v", names, err)
	}
	secret, err := c.Write(ctx, "kubernetes/creds/view", map[string]any{"kubernetes_namespace": "default", "ttl": 900})
	if err != nil {
		t.Fatal(err)
	}
	if secret.LeaseID == "" || secret.Duration != 900*time.Second || secret.Renewable {
		t.Fatalf("Write = %v", secret)
	}
	if token, _ := secret.Data["service_account_token"].(string); token == "" {
		t.Fatal("the secret holds no token")
	}
	if err = c.Revoke(ctx, secret.LeaseID); err != nil {
		t.Fatal(err)
	}

	requests := s.Requests()
	if len(requests) != 3 {
		t.Fatalf("requests = %d", len(requests))
	}
	for _, r := range requests {
		if r.Token != goodToken || r.Namespace != "team-a" {
			t.Errorf("%s %s sent token %q and namespace %q", r.Method, r.Path, r.Token, r.Namespace)
		}
	}
	if list := requests[0]; list.Method != http.MethodGet || list.Query.Get("list") != "true" {
		t.Errorf("a list is a GET with list=true, was %s %v", list.Method, list.Query)
	}
	if write := requests[1]; write.Method != http.MethodPut || write.Body["kubernetes_namespace"] != "default" {
		t.Errorf("write: %s %v", write.Method, write.Body)
	}
	if revoke := requests[2]; revoke.Path != "sys/leases/revoke" || revoke.Body["lease_id"] != secret.LeaseID || revoke.Body["sync"] != true {
		t.Errorf("a revocation is made to finish before it answers: %v", revoke.Body)
	}
}

func TestRenewAsksForAnIncrementInSeconds(t *testing.T) {
	s := newServer(t)
	s.Renewable(true)
	c := clientOf(t, s, goodToken)
	made, err := c.Write(t.Context(), "kubernetes/creds/view", map[string]any{"kubernetes_namespace": "default"})
	if err != nil {
		t.Fatal(err)
	}
	renewed, err := c.Renew(t.Context(), made.LeaseID, 90*time.Minute)
	if err != nil || renewed.Duration != 90*time.Minute || !renewed.Renewable {
		t.Fatalf("Renew = %v, %v", renewed, err)
	}
	if body := s.Requests()[1].Body; fmt.Sprint(body["increment"]) != "5400" {
		t.Errorf("the increment is in seconds: %v", body["increment"])
	}
	if _, err = c.Renew(t.Context(), made.LeaseID, 0); err != nil {
		t.Fatal(err)
	}
	if body := s.Requests()[2].Body; body["increment"] != nil {
		t.Errorf("no increment is sent when none is asked for: %v", body)
	}
}

func TestAListThatHoldsNothingIsEmptyAndOneThatNoMountServesIsAnError(t *testing.T) {
	s := newServer(t)
	s.Mount("empty", "")
	c := clientOf(t, s, goodToken)

	names, err := c.List(t.Context(), "empty/roles")
	if err != nil || len(names) != 0 {
		t.Fatalf("an engine with no roles: %v, %v", names, err)
	}
	_, err = c.List(t.Context(), "nowhere/roles")
	var failure *vault.Error
	if !errors.As(err, &failure) || failure.Status != http.StatusNotFound || len(failure.Messages) == 0 {
		t.Fatalf("a mount that is not there: %v", err)
	}
}

// Vault's handler of a synchronous revocation answers every failure of it with a 400, as it does for a request that is invalid, so the
// status says nothing of it: a revocation that failed is told from a refusal by the operation that it was.
func TestARevocationThatVaultCouldNotCarryOutIsARevokeErrorWhateverItsText(t *testing.T) {
	for name, text := range map[string]string{
		"the engine cannot reach the cloud":   vaulttest.RevokeFailsAWS,
		"the engine cannot reach the cluster": vaulttest.RevokeFailsKubernetes,
		"the storage cannot give the lease":   vaulttest.RevokeFailsToRead("kubernetes/creds/view/abc"),
		"a text of another kind":              "something else",
	} {
		s := newServer(t)
		c := clientOf(t, s, goodToken)
		s.Fail("sys/leases/revoke", http.StatusBadRequest, 0, text)

		err := c.Revoke(t.Context(), "kubernetes/creds/view/abc")

		var revoke *vault.RevokeError
		var refused *vault.Error
		if !errors.As(err, &revoke) || !errors.As(err, &refused) || refused.Status != http.StatusBadRequest {
			t.Errorf("%s: Revoke = %v: a failed revocation is a RevokeError, which is Vault's answer as well", name, err)
		}
	}

	// The other answers of Vault are what they are, to a revocation as to any request.
	for name, status := range map[string]int{"a policy that refuses": http.StatusForbidden, "a route that is not there": http.StatusNotFound,
		"vault is sealed": http.StatusServiceUnavailable, "a failure of vault": http.StatusInternalServerError} {
		s := newServer(t)
		c := clientOf(t, s, goodToken)
		s.Fail("sys/leases/revoke", status, 0, "something")

		err := c.Revoke(t.Context(), "kubernetes/creds/view/abc")

		var revoke *vault.RevokeError
		var refused *vault.Error
		if errors.As(err, &revoke) || !errors.As(err, &refused) || refused.Status != status {
			t.Errorf("%s: Revoke = %v", name, err)
		}
	}

	// It is the revocation that is told so: the 400 of a renewal that Vault refuses is a refusal.
	s := newServer(t)
	c := clientOf(t, s, goodToken)
	s.Fail("sys/leases/renew", http.StatusBadRequest, 0, "lease is not renewable")
	_, err := c.Renew(t.Context(), "kubernetes/creds/view/abc", time.Hour)
	var revoke *vault.RevokeError
	if errors.As(err, &revoke) {
		t.Errorf("a renewal that Vault refuses is not a failed revocation: %v", err)
	}
}

// The ID of a lease is a secret of the lease, and Vault names it in some of its failures, which the plugin logs.
func TestTheIDOfALeaseIsNotInTheTextOfAFailureOfARenewalOrARevocation(t *testing.T) {
	const id = "kubernetes/creds/view/uXO7UttbsDcvUyxHqGnFePYR"
	s := newServer(t)
	c := clientOf(t, s, goodToken)
	s.Fail("sys/leases/revoke", http.StatusBadRequest, 0, vaulttest.RevokeFailsToRead(id), "also "+id)
	s.Fail("sys/leases/renew", http.StatusBadRequest, 0, vaulttest.RevokeFailsToRead(id))

	_, renewal := c.Renew(t.Context(), id, time.Hour)
	revocation := c.Revoke(t.Context(), id)

	for name, err := range map[string]error{"a renewal": renewal, "a revocation": revocation} {
		if err == nil || strings.Contains(err.Error(), id) || strings.Contains(err.Error(), "uXO7UttbsDcvUyxHqGnFePYR") {
			t.Errorf("%s: %v", name, err)
		}
		var refused *vault.Error
		if !errors.As(err, &refused) || !strings.Contains(err.Error(), "failed to read lease entry") {
			t.Errorf("%s: the rest of Vault's text is kept for the log: %v", name, err)
		}
	}
}

func TestARefusalKeepsTheStatusAndTheTextOfVault(t *testing.T) {
	s := newServer(t)
	s.Token("hvs.narrow", "kubernetes/roles")
	c := clientOf(t, s, "hvs.narrow")

	_, err := c.Write(t.Context(), "kubernetes/creds/view", map[string]any{"kubernetes_namespace": "default"})
	var failure *vault.Error
	if !errors.As(err, &failure) || failure.Status != http.StatusForbidden || !strings.Contains(failure.Error(), "permission denied") {
		t.Fatalf("a token that the policy does not allow: %v", err)
	}
	// The token is never in what a failure says.
	if strings.Contains(err.Error(), "hvs.narrow") {
		t.Fatal("an error holds the token")
	}
}

func TestTokenValidTellsAnUnknownTokenFromOneThatAPolicyRefuses(t *testing.T) {
	s := newServer(t)
	s.Token("hvs.narrow", "kubernetes/roles")
	// Tokens made without Vault's default policy: Vault knows them, and refuses the lookup of themselves unless their policy allows it.
	s.TokenWithoutDefaultPolicy("hvs.nodefault", "kubernetes/")
	s.TokenWithoutDefaultPolicy("hvs.nodefault-lookup", "kubernetes/", "auth/token/lookup-self")

	for token, want := range map[string]bool{
		goodToken: true, "hvs.narrow": true, "hvs.nodefault": true, "hvs.nodefault-lookup": true, "hvs.expired": false,
	} {
		valid, err := clientOf(t, s, token).TokenValid(t.Context())
		if err != nil || valid != want {
			t.Errorf("TokenValid(%s) = %v, %v; want %v", token, valid, err, want)
		}
	}
	s.Fail("auth/token/lookup-self", http.StatusServiceUnavailable, 0, "Vault is sealed")
	if _, err := clientOf(t, s, goodToken).TokenValid(t.Context()); err == nil {
		t.Error("a Vault that cannot answer does not say that the token is invalid")
	}
}

// Vault tells a token that it does not know from a policy that refuses a request only in the text of its 403. The first row below is what
// Vault 1.21.1 answered for a token that was never made, for one that had expired and for one that was revoked; "a policy that refuses" is
// what it answered for the lookup of itself by a token made without the default policy and for any other request that a policy does not
// allow; and "a request with no token" is what it answered to one that sent none.
func TestAnUnknownTokenIsTheRefusalThatCallsTheTokenInvalidAndNoOtherAnswer(t *testing.T) {
	for name, tc := range map[string]struct {
		answer vault.Error
		want   bool
	}{
		"a token that Vault does not know": {vault.Error{Status: http.StatusForbidden, Messages: []string{"2 errors occurred:\n\t* permission denied\n\t* invalid token"}}, true},
		"two answers, one of them that":    {vault.Error{Status: http.StatusForbidden, Messages: []string{"permission denied", "invalid token"}}, true},
		"a policy that refuses":            {vault.Error{Status: http.StatusForbidden, Messages: []string{"1 error occurred:\n\t* permission denied"}}, false},
		"a request with no token":          {vault.Error{Status: http.StatusForbidden, Messages: []string{"permission denied"}}, false},
		"a refusal that says nothing":      {vault.Error{Status: http.StatusForbidden}, false},
		"the words of another status":      {vault.Error{Status: http.StatusNotFound, Messages: []string{"invalid token"}}, false},
	} {
		if got := tc.answer.UnknownToken(); got != tc.want {
			t.Errorf("%s: UnknownToken() = %v, want %v", name, got, tc.want)
		}
	}
}

// A token made without the default policy may look itself up, and so be capped by its own life, only when its policy says so: otherwise
// the lookup is refused as a policy refuses, which is not Vault saying that the token is not known.
func TestATokenMadeWithoutTheDefaultPolicyMayLookItselfUpOnlyWhenItsPolicySaysSo(t *testing.T) {
	s := newServer(t)
	s.TokenWithoutDefaultPolicy("hvs.nodefault", "kubernetes/")
	s.TokenWithoutDefaultPolicy("hvs.nodefault-lookup", "kubernetes/", "auth/token/lookup-self")
	s.TokenLife("hvs.nodefault-lookup", 45*time.Minute)

	_, err := clientOf(t, s, "hvs.nodefault").TokenLife(t.Context())
	var refused *vault.Error
	if !errors.As(err, &refused) || refused.Status != http.StatusForbidden || refused.UnknownToken() {
		t.Fatalf("a token that may not look itself up is refused as a policy refuses: %v", err)
	}
	if _, err = clientOf(t, s, "hvs.nodefault").Read(t.Context(), "kubernetes/roles/view"); err != nil {
		t.Errorf("the token may do what its policy says: %v", err)
	}
	if life, lifeErr := clientOf(t, s, "hvs.nodefault-lookup").TokenLife(t.Context()); lifeErr != nil || life != 45*time.Minute {
		t.Errorf("a token whose policy allows the lookup: %v, %v", life, lifeErr)
	}
	_, err = clientOf(t, s, "hvs.expired").TokenLife(t.Context())
	if !errors.As(err, &refused) || refused.Status != http.StatusForbidden || !refused.UnknownToken() {
		t.Fatalf("a token that Vault does not know is refused as one: %v", err)
	}
}

func TestACertificateThatIsNotTrustedIsNeverAccepted(t *testing.T) {
	s := newServer(t)
	// A person's environment may say to skip the verification: the plugin takes nothing of the sort from it.
	t.Setenv("VAULT_SKIP_VERIFY", "true")
	t.Setenv("VAULT_ADDR", "http://127.0.0.1:1")

	c, err := vault.New(vault.Config{Address: s.URL()}, goodToken)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.List(t.Context(), "kubernetes/roles")
	var transport *vault.TransportError
	if !errors.As(err, &transport) {
		t.Fatalf("without the authority of the server: %v", err)
	}
	if len(s.Requests()) != 0 {
		t.Fatal("a request reached a server that the client could not verify")
	}
	if _, err = clientOf(t, s, goodToken).List(t.Context(), "kubernetes/roles"); err != nil {
		t.Fatalf("with its authority: %v", err)
	}
}

func TestTheEnvironmentGivesTheClientNeitherATokenNorANamespace(t *testing.T) {
	s := newServer(t)
	t.Setenv("VAULT_TOKEN", "hvs.from-the-environment")
	t.Setenv("VAULT_NAMESPACE", "from-the-environment")

	if _, err := clientOf(t, s, "").List(t.Context(), "kubernetes/roles"); err == nil {
		t.Fatal("a client that was given no token used one")
	}
	if r := s.Requests()[0]; r.Token != "" || r.Namespace != "" {
		t.Fatalf("sent token %q and namespace %q", r.Token, r.Namespace)
	}
}

func TestARedirectIsNotFollowedAndTheTokenGoesNowhereElse(t *testing.T) {
	var elsewhere []string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		elsewhere = append(elsewhere, r.Header.Get("X-Vault-Token"))
	}))
	defer other.Close()
	standby := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer standby.Close()

	c, err := vault.New(vault.Config{Address: standby.URL, CACert: writeCertificate(t, standby)}, goodToken)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Read(t.Context(), "kubernetes/config")
	var failure *vault.Error
	if !errors.As(err, &failure) || failure.Status != http.StatusTemporaryRedirect {
		t.Fatalf("a redirect: %v", err)
	}
	if len(elsewhere) != 0 {
		t.Fatalf("the token was sent to %d other servers", len(elsewhere))
	}
}

func TestAddressesAreCheckedAndAPlainOneIsForTheLoopbackOnly(t *testing.T) {
	for _, address := range []string{
		"https://vault.example.com:8200", "https://vault.example.com", "http://127.0.0.1:8200", "http://localhost:8200", "http://[::1]:8200", "https://127.0.0.1:8200/",
	} {
		if err := vault.CheckAddress(address); err != nil {
			t.Errorf("%s: %v", address, err)
		}
	}
	for _, address := range []string{
		"", "vault.example.com:8200", "ftp://vault.example.com", "http://vault.example.com:8200", "http://10.0.0.5:8200", "https://", "https://user:pw@vault.example.com",
		"https://vault.example.com/v1", "https://vault.example.com?x=1", "https://vault.example.com#frag", "http://localhost.example.com:8200",
	} {
		if err := vault.CheckAddress(address); err == nil {
			t.Errorf("%q was accepted", address)
		} else {
			var bad *vault.ConfigError
			if !errors.As(err, &bad) {
				t.Errorf("%q: %T is not a ConfigError", address, err)
			}
		}
	}
}

func TestARequestEndsWhenItsTimeIsUpOrItsCallerGivesUp(t *testing.T) {
	s := newServer(t)
	s.Delay("kubernetes/roles", 5*time.Second)
	c, err := vault.New(vault.Config{Address: s.URL(), CACert: s.CAFile(), Timeout: 150 * time.Millisecond}, goodToken)
	if err != nil {
		t.Fatal(err)
	}

	started := time.Now()
	_, err = c.List(t.Context(), "kubernetes/roles")
	var transport *vault.TransportError
	if !errors.As(err, &transport) || !transport.Timeout() {
		t.Fatalf("a server that does not answer: %v", err)
	}
	if elapsed := time.Since(started); elapsed > 3*time.Second {
		t.Fatalf("the timeout did not bound the request: %v", elapsed)
	}

	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(50*time.Millisecond, cancel)
	if _, err = c.List(ctx, "kubernetes/roles"); !errors.Is(err, context.Canceled) {
		t.Fatalf("a caller that gives up: %v", err)
	}
}

func TestATimeoutOutsideWhatIsAcceptedIsRefused(t *testing.T) {
	for _, timeout := range []time.Duration{-time.Second, vault.MaxTimeout + time.Second} {
		if _, err := vault.New(vault.Config{Address: "https://vault.example.com", Timeout: timeout}, goodToken); err == nil {
			t.Errorf("%v was accepted", timeout)
		}
	}
}

func TestAFailureOfVaultIsNotRetried(t *testing.T) {
	s := newServer(t)
	s.Fail("kubernetes/creds", http.StatusInternalServerError, 0, "boom")
	c := clientOf(t, s, goodToken)
	_, err := c.Write(t.Context(), "kubernetes/creds/view", map[string]any{"kubernetes_namespace": "default"})
	var failure *vault.Error
	if !errors.As(err, &failure) || failure.Status != http.StatusInternalServerError {
		t.Fatal(err)
	}
	if n := s.Count(http.MethodPut, "kubernetes/creds/view"); n != 1 {
		t.Fatalf("the request was made %d times: asking again makes another lease", n)
	}
}

func TestAnAnswerThatIsNotWhatVaultSaysIsAnAnswerError(t *testing.T) {
	for name, body := range map[string]string{
		"not JSON":               "<html>a proxy</html>",
		"a lease duration":       `{"lease_id":"x","lease_duration":"soon","data":{}}`,
		"a negative duration":    `{"lease_id":"x","lease_duration":-5}`,
		"data that is a list":    `{"lease_id":"x","lease_duration":5,"data":["a"]}`,
		"a duration that is big": `{"lease_id":"x","lease_duration":99999999999999999999}`,
	} {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, body) }))
		c, err := vault.New(vault.Config{Address: server.URL, CACert: writeCertificate(t, server)}, goodToken)
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.Read(t.Context(), "kubernetes/config")
		var answer *vault.AnswerError
		if !errors.As(err, &answer) {
			t.Errorf("%s: %v", name, err)
		}
		server.Close()
	}
}

func TestASecretIsNeverShownByFormattingIt(t *testing.T) {
	s := newServer(t)
	c := clientOf(t, s, goodToken)
	secret, err := c.Write(t.Context(), "kubernetes/creds/view", map[string]any{"kubernetes_namespace": "default"})
	if err != nil {
		t.Fatal(err)
	}
	token, _ := secret.Data["service_account_token"].(string)
	for _, shown := range []string{fmt.Sprintf("%v", secret), fmt.Sprintf("%+v", secret), fmt.Sprintf("%#v", secret), fmt.Sprintf("%s", secret), fmt.Sprintf("%v", *secret)} {
		if strings.Contains(shown, token) || !strings.Contains(shown, secret.LeaseID) {
			t.Errorf("formatted as %q", shown)
		}
	}
}

func TestMountsAndRolesAreOnlyEverNamesOfThePathSegmentsOfVault(t *testing.T) {
	for _, mount := range []string{"kubernetes", "k8s-prod", "team/k8s", "a.b/c_d", "KUBE"} {
		if !vault.ValidMount(mount) {
			t.Errorf("mount %q was refused", mount)
		}
	}
	for _, mount := range []string{"", "/kubernetes", "kubernetes/", "a//b", "../sys", "a/./b", "a/..", "k8s?x=1", "k8s#x", "a b", "a%2fb", strings.Repeat("a", 129)} {
		if vault.ValidMount(mount) {
			t.Errorf("mount %q was accepted", mount)
		}
	}
	for _, role := range []string{"view", "Reader_1", "a-b.c", "x"} {
		if !vault.ValidRole(role) {
			t.Errorf("role %q was refused", role)
		}
	}
	for _, role := range []string{"", "-a", "a-", ".a", "a.", "a/b", "a b", "../x", "a?b", strings.Repeat("a", 129)} {
		if vault.ValidRole(role) {
			t.Errorf("role %q was accepted", role)
		}
	}
	if got := vault.CleanMount(" /team/k8s/ "); got != "team/k8s" {
		t.Errorf("CleanMount = %q", got)
	}
}
