package issuer

import (
	"context"
	"net/netip"
	"net/url"
	"strings"

	"github.com/omniviewdev/plugin-sdk/pkg/credential"

	"github.com/omniviewdev/omniview-plugin-vault/pkg/config"
	"github.com/omniviewdev/omniview-plugin-vault/pkg/vault"
)

// audienceOf is the origin of the Kubernetes API server that the tokens of the engine at the mount are for, as the issuer attests it
// to the host (credential.IssuedLease.Target, and the target claims of each candidate). The host refuses to serve a token to a
// connection whose server is not within it, and when nothing is attested it pins the first server that the consumer reports for
// the binding and holds later uses to that one. It is an attestation by the issuer for the host to review, and neither proof nor a
// grant.
//
// What counts, in order:
//
//   - the kubernetes_audience setting of the mount: what a person says that their kubeconfig reaches the cluster at;
//   - the address that the engine itself reaches the cluster at (kubernetes_host), when it is one that clients other than Vault would
//     reach the cluster at too (publicOrigin);
//   - nothing.
//
// A wrong audience is worse than none. The host refuses every use of the credential for a server that the audience does not name, so
// an address that only Vault uses (an in-cluster name, a private address, a proxy's address that several clusters share) would
// break the binding for every connection, while no audience only leaves the first-use pin in its place.
func audienceOf(ctx context.Context, client *vault.Client, s config.Settings, mount string) (credential.Claim, bool) {
	if claim, said := s.KubernetesAudience[mount]; said {
		return claim, claim.Value != ""
	}
	secret, err := client.Read(ctx, mount+"/config")
	if err != nil || secret == nil {
		return credential.Claim{}, false
	}
	host, _ := secret.Data["kubernetes_host"].(string)
	return publicOrigin(host)
}

// publicOrigin is the claim for the address of a cluster, when the address is an origin and not something narrower or broader, and
// is one that any client reaches the cluster at. It is not when it holds user information, a path, a query or a fragment (a path
// names a cluster among those that a proxy serves, and the origin is all of them), and not when the host is one that only Vault's
// own network knows (see publicHost).
func publicOrigin(address string) (credential.Claim, bool) {
	u, err := url.Parse(strings.TrimSpace(address))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.Opaque != "" ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || !publicHost(u.Hostname()) {
		return credential.Claim{}, false
	}
	claim, err := credential.Origin(u.Scheme + "://" + u.Host)
	return claim, err == nil
}

// localSuffixes end the names that only some networks resolve: a name inside a cluster (.svc, and .cluster.local with it), the names
// of a link or a home network, and the names that were set aside for private use.
var localSuffixes = []string{".svc", ".local", ".localhost", ".internal", ".lan", ".home.arpa"}

// carrierGradeNAT is the range that providers share between their customers (RFC 6598): not routed on the internet, and not private
// in the sense that netip.Addr.IsPrivate knows.
var carrierGradeNAT = netip.MustParsePrefix("100.64.0.0/10")

// publicHost says whether the host is one that clients everywhere use for the same server: an address that is routed on the internet,
// or a name with a dot in it that no network's own naming claims. An address that is loopback, private, link-local or shared, a name
// with no dot (which only a search list of one network completes) and a name that ends in a suffix of localSuffixes are not: the same
// text is another machine, or none, from where another client stands.
func publicHost(host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		return ip.Zone() == "" && ip.IsGlobalUnicast() && !ip.IsPrivate() && !carrierGradeNAT.Contains(ip)
	}
	name := strings.TrimSuffix(strings.ToLower(host), ".")
	if !strings.Contains(name, ".") {
		return false
	}
	for _, suffix := range localSuffixes {
		if strings.HasSuffix(name, suffix) {
			return false
		}
	}
	return true
}
