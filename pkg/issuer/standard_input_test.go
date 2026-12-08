package issuer_test

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/omniviewdev/plugin-sdk/pkg/credential"
	"github.com/omniviewdev/plugin-sdk/pkg/credential/credentialtest"

	"github.com/omniviewdev/omniview-plugin-vault/pkg/config"
	"github.com/omniviewdev/omniview-plugin-vault/pkg/issuer"
)

// The issuers of the Standard profile sign in with the Vault login that the host gives them as their input, and with nothing of the
// plugin's settings but the authorities and the timeout. What the SDK's harness hands over is what the host hands over: a lease of the
// credential that a person stored, good for one call.

func viewParameters() map[string]string { return map[string]string{"role": "view"} }

// slotOf is the input that a failure names, or empty when it names none.
func slotOf(err error) string {
	var failure *credential.FailureError
	if errors.As(err, &failure) {
		return failure.Slot
	}
	return ""
}

func TestStandardSignsInAtTheAddressAndTheNamespaceOfTheLoginAndNotOfTheSettings(t *testing.T) {
	r := newRig(t, issuer.Standard)
	r.set(func(s *config.Settings) { s.Address, s.VaultNamespace = "https://127.0.0.1:1", "of-the-settings" })
	attempt := credentialtest.Attempt{MaxTTL: time.Hour, Parameters: viewParameters(), Inputs: map[string]credential.Lease{
		issuer.InputName: loginLease(r.vault.URL(), issuerToken, "team/a"),
	}}

	if _, _, err := r.issue("kubernetes", attempt); err != nil {
		t.Fatalf("the address of the login is the one that is used: %v", err)
	}
	for _, request := range r.vault.Requests() {
		if request.Namespace != "team/a" || request.Token != issuerToken {
			t.Errorf("%s was sent with namespace %q: the login says team/a", request.Path, request.Namespace)
		}
	}
	r.assertNoTokens()
}

func TestStandardIsToldNoLoginAsTheInputIsRequiredAndAsksVaultNothing(t *testing.T) {
	r := newRig(t, issuer.Standard)
	for name, check := range map[string]func() error{
		"kubernetes": func() error {
			_, _, err := r.issue("kubernetes", credentialtest.Attempt{MaxTTL: time.Hour, Parameters: viewParameters(), Inputs: map[string]credential.Lease{}})
			return err
		},
		"aws": func() error {
			r := newAWSRigFor(t, issuer.Standard)
			_, _, err := r.issueAWS(awsMount, credentialtest.Attempt{MaxTTL: time.Hour, Parameters: map[string]string{"role": "iam"}, Inputs: map[string]credential.Lease{}})
			if n := len(r.vault.Requests()); n != 0 {
				t.Errorf("aws: Vault was asked %d times", n)
			}
			return err
		},
	} {
		err := check()
		if got := seen(err); got != "not configured" || slotOf(err) != issuer.InputName {
			t.Errorf("%s: %s (%v), the input %q", name, got, err, slotOf(err))
		}
	}
	if n := len(r.vault.Requests()); n != 0 {
		t.Errorf("Vault was asked %d times, and the settings of the plugin hold a token that it must not use", n)
	}
}

// A login without a token or an address is not delivered to the issuer at all: the SDK refuses a lease whose required fields are empty.
func TestStandardRefusesALoginThatIsNotOneAsInvalidMaterialBeforeVaultIsAsked(t *testing.T) {
	r := newRig(t, issuer.Standard)
	for name, login := range map[string]credential.Lease{
		"plain http off a loopback": loginLease("http://vault.example.com:8200", issuerToken, ""),
		"an address with a path":    loginLease(r.vault.URL()+"/v1/sys", issuerToken, ""),
	} {
		_, _, err := r.issue("kubernetes", credentialtest.Attempt{MaxTTL: time.Hour, Parameters: viewParameters(), Inputs: map[string]credential.Lease{issuer.InputName: login}})
		if got := seen(err); got != "refused for good" {
			t.Errorf("%s: %s (%v)", name, got, err)
		}
	}
	if n := len(r.vault.Requests()); n != 0 {
		t.Errorf("Vault was asked %d times", n)
	}
	r.assertNoTokens()
}

func TestStandardBlamesTheLoginForATokenThatVaultDoesNotKnowAndForOneWhosePoliciesRefuse(t *testing.T) {
	r := newRig(t, issuer.Standard)
	r.vault.Token("hvs.limited", "sys/")
	r.vault.TokenWithoutDefaultPolicy("hvs.nodefault", "kubernetes/")
	for name, tc := range map[string]struct {
		token, want string
	}{
		"a token that Vault does not know":    {"hvs.unknown", "sign-in required"},
		"a token whose policies do not allow": {"hvs.limited", "access required"},
		// Vault knows it, and refuses the lookup of the token as it refuses what a policy does not allow: it is not a token to replace.
		"a token that may not look itself up": {"hvs.nodefault", "access required"},
	} {
		attempt := credentialtest.Attempt{MaxTTL: time.Hour, Parameters: viewParameters(), Inputs: map[string]credential.Lease{
			issuer.InputName: loginLease(r.vault.URL(), tc.token, ""),
		}}
		_, _, err := r.issue("kubernetes", attempt)
		if got := seen(err); got != tc.want || slotOf(err) != issuer.InputName {
			t.Errorf("%s: %s (%v), the failure names the input %q", name, got, err, slotOf(err))
		}
	}
	if got := len(r.vault.Leases()); got != 0 {
		t.Errorf("nothing was made: %d leases", got)
	}
}

// A lease may last no longer than its token (Vault revokes what a token made when the token ends), and the token says how long it has
// left only to a policy that allows auth/token/lookup-self, which Vault's default policy does. A token made without the default policy
// that does not is access for a person to grant: the login is left as it is, nothing is asked of Vault that could make a lease, the log
// says what to grant, and the next attempt works once the policy of the token allows the lookup.
func TestStandardAsksForAccessToTheLookupOfATokenMadeWithoutTheDefaultPolicyAndWorksOnceItIsGranted(t *testing.T) {
	r := newRig(t, issuer.Standard)
	const token = "hvs.nodefault"
	r.vault.TokenWithoutDefaultPolicy(token, "kubernetes/")
	attempt := credentialtest.Attempt{MaxTTL: time.Hour, Parameters: viewParameters(), Inputs: map[string]credential.Lease{
		issuer.InputName: loginLease(r.vault.URL(), token, ""),
	}}

	_, _, err := r.issue("kubernetes", attempt)

	if got := seen(err); got != "access required" || slotOf(err) != issuer.InputName {
		t.Fatalf("%s (%v), the failure names the input %q", got, err, slotOf(err))
	}
	if n := r.credsRequests(); n != 0 {
		t.Errorf("credentials were asked of Vault %d times, with a token whose life is not known", n)
	}
	logged := r.log.text()
	if !strings.Contains(logged, "auth/token/lookup-self") || strings.Contains(logged, token) {
		t.Errorf("the log says what to grant, and holds no token:\n%s", logged)
	}

	// A person adds the path to the policy that the token has, which is not another token.
	r.vault.TokenWithoutDefaultPolicy(token, "kubernetes/", "auth/token/lookup-self")
	r.vault.TokenLife(token, 40*time.Minute)
	_, lease, err := r.issueOffered("kubernetes", attempt)
	if err != nil {
		t.Fatalf("the next attempt: %v", err)
	}
	if left := expiryOf(t, lease).Sub(r.clock.Now()); left > 40*time.Minute {
		t.Errorf("the lease lasts %v, and the token has 40 minutes", left)
	}
	if request := r.last(); request.Token != token {
		t.Error("the lease was asked for with another token than the login's")
	}
}

func TestStandardKeepsALeaseWithinWhatItsLoginHasLeftBecauseVaultRevokesWhatATokenMadeWhenItEnds(t *testing.T) {
	r := newRig(t, issuer.Standard)
	for name, tc := range map[string]struct {
		life time.Duration
		want string // the ttl that was asked, in seconds, or empty for one that was not capped by the login
	}{
		"half an hour":               {30 * time.Minute, "1799"},
		"longer than the host's cap": {5 * time.Hour, "3599"},
		"a token that does not end":  {0, "3599"},
	} {
		r.vault.TokenLife(issuerToken, tc.life)
		_, lease, err := r.issue("kubernetes", credentialtest.Attempt{MaxTTL: time.Hour, Parameters: viewParameters()})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := fmt.Sprint(r.last().Body["ttl"]); got != tc.want {
			t.Errorf("%s: the ttl that was asked is %s, want %s", name, got, tc.want)
		}
		limit := time.Hour
		if tc.life > 0 && tc.life < limit {
			limit = tc.life
		}
		if left := expiryOf(t, lease).Sub(r.clock.Now()); left > limit {
			t.Errorf("%s: the lease lasts %v, and the login has %v", name, left, tc.life)
		}
	}
}

func TestStandardAsksForNoLeaseOfALoginThatEndsTooSoonAndSaysThatAPersonSignsInAgain(t *testing.T) {
	r := newRig(t, issuer.Standard)
	r.vault.TokenLife(issuerToken, 5*time.Minute)

	_, _, err := r.issue("kubernetes", credentialtest.Attempt{MaxTTL: time.Hour, Parameters: viewParameters()})

	if got := seen(err); got != "sign-in required" || slotOf(err) != issuer.InputName {
		t.Errorf("%s (%v), the failure names the input %q", got, err, slotOf(err))
	}
	if n := r.credsRequests(); n != 0 {
		t.Errorf("Vault was asked %d times for credentials", n)
	}

	// A cap of the host that is too short is the recipe's to put right, as it was, and not the login's.
	r.vault.TokenLife(issuerToken, 0)
	_, _, err = r.issueOffered("kubernetes", credentialtest.Attempt{MaxTTL: 5 * time.Minute, Parameters: viewParameters()})
	if got := seen(err); got != "refused for good" || slotOf(err) != "" {
		t.Errorf("%s (%v)", got, err)
	}
}

func TestStandardSignsInAgainWithTheLoginOfTheHostToRenewALeaseAndLogsNoToken(t *testing.T) {
	r := newAWSRigFor(t, issuer.Standard)
	if err := os.WriteFile(r.tokenFile, []byte("hvs.not-the-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, _, err := r.issueAWS(awsMount, credentialtest.Attempt{MaxTTL: time.Hour, Parameters: map[string]string{"role": "iam"}})
	if err != nil {
		t.Fatal(err)
	}
	r.h.Advance(10 * time.Minute)
	requests := len(r.vault.Requests())

	var renewed credential.Lease
	_, err = r.h.Renew(t.Context(), result, credentialtest.Attempt{MaxTTL: time.Hour, Inputs: r.login(), Lease: &renewed})
	t.Cleanup(renewed.Wipe)

	if err != nil {
		t.Fatalf("a renewal is given the input as an issue is: %v", err)
	}
	for _, request := range r.vault.Requests()[requests:] {
		if request.Token != issuerToken {
			t.Errorf("%s was signed in with another token than the login's", request.Path)
		}
	}
	r.assertNoAWSKeys()
	if strings.Contains(r.log.text(), issuerToken) {
		t.Error("the log holds the token of the login")
	}
}
