package issuer

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/omniviewdev/plugin-sdk/pkg/credential"

	"github.com/omniviewdev/omniview-plugin-vault/pkg/vault"
)

const (
	// roleReaders is how many roles are read at the same time when the candidates are listed.
	roleReaders = 8
	// roleType values of the Vault Kubernetes secrets engine.
	clusterRoleType = "ClusterRole"
)

// role is what the plugin knows of a role of the Kubernetes secrets engine: the part of its configuration that decides
// what a request for its credentials may be, and what they are like. It is read when the candidates are listed, and again
// when credentials are asked for, because the role may have changed between.
type role struct {
	name string
	// roleType is Role or ClusterRole, which the role's kubernetes_role_name is, or empty.
	roleType string
	// roleName is the Role or ClusterRole that the generated service account is bound to.
	roleName string
	// serviceAccount is the existing service account that the role makes tokens for, or empty when it makes accounts.
	serviceAccount string
	// generated is whether the role makes the Role that it binds from rules of its own.
	generated bool
	// namespaces are the namespaces that the role allows, "*" for all of them.
	namespaces []string
	// selector is the label selector of the namespaces that the role allows, or empty.
	selector string
	// defaultTTL and maxTTL are the role's own limits on a token's life, zero when it sets none.
	defaultTTL, maxTTL time.Duration
}

func roleOf(name string, data map[string]any) *role {
	r := &role{name: name}
	r.roleType, _ = data["kubernetes_role_type"].(string)
	r.roleName, _ = data["kubernetes_role_name"].(string)
	r.serviceAccount, _ = data["service_account_name"].(string)
	rules, _ := data["generated_role_rules"].(string)
	r.generated = strings.TrimSpace(rules) != ""
	r.selector, _ = data["allowed_kubernetes_namespace_selector"].(string)
	if list, ok := data["allowed_kubernetes_namespaces"].([]any); ok {
		for _, item := range list {
			if text, ok := item.(string); ok {
				r.namespaces = append(r.namespaces, text)
			}
		}
	}
	r.defaultTTL, r.maxTTL = seconds(data["token_default_ttl"]), seconds(data["token_max_ttl"])
	return r
}

// seconds reads a number of seconds that Vault answers as a JSON number.
func seconds(value any) time.Duration {
	number, ok := value.(json.Number)
	if !ok {
		return 0
	}
	n, err := number.Int64()
	if err != nil || n <= 0 {
		return 0
	}
	return time.Duration(n) * time.Second
}

// onlyNamespace is the one namespace that the role allows, when it allows exactly one and names it: Vault then needs no
// namespace in the request. It is empty for a role that allows more, a wildcard or a selector.
func (r *role) onlyNamespace() string {
	if r == nil || r.selector != "" || len(r.namespaces) != 1 || strings.ContainsAny(r.namespaces[0], "*?") {
		return ""
	}
	return r.namespaces[0]
}

// bindsInCluster says whether a request for the role's credentials can ask for a binding in the whole cluster: Vault
// allows it only for a role that binds a ClusterRole.
func (r *role) bindsInCluster() bool { return r != nil && r.roleType == clusterRoleType }

// roles reads the role of each name, a few at a time. A role that cannot be read is nil in the answer: the plugin can still
// offer it, with less to say.
func readRoles(ctx context.Context, client *vault.Client, mount string, names []string) map[string]*role {
	var (
		mu    sync.Mutex
		wg    sync.WaitGroup
		found = make(map[string]*role, len(names))
		slots = make(chan struct{}, roleReaders)
	)
	for _, name := range names {
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			var r *role
			if secret, err := client.Read(ctx, mount+"/roles/"+name); err == nil && secret != nil {
				r = roleOf(name, secret.Data)
			}
			mu.Lock()
			found[name] = r
			mu.Unlock()
		}()
	}
	wg.Wait()
	return found
}

// includes says whether any origin among the claims is the audience's.
func includes(claims []credential.Claim, audience credential.Claim) bool {
	return slices.ContainsFunc(claims, func(c credential.Claim) bool { return c == audience })
}

// origins are the claims of the kind that an audience has.
func origins(claims []credential.Claim) []credential.Claim {
	return slices.DeleteFunc(slices.Clone(claims), func(c credential.Claim) bool { return c.Kind != credential.ClaimOrigin })
}
