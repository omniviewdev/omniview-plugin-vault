// Package vaulttest is a Vault server in miniature, for the tests of what talks to Vault. It speaks the parts of Vault's HTTP
// API that the plugin uses (a Kubernetes secrets engine, the leases, the token lookup) over TLS, with the answers and the
// failures that a real server gives: the bodies were recorded from Vault 1.21 with a Kubernetes secrets engine attached to
// a kind cluster, and the integration tests (build tag "integration") run the plugin against that real thing.
//
// It is a test double and it behaves as one: it holds its state in memory, it makes up tokens that no cluster accepts, and
// it knows nothing of policies but which paths a token may use.
package vaulttest

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Role is a role of the Kubernetes secrets engine, with the fields of it that Vault answers.
type Role struct {
	// Type is "Role", "ClusterRole" or empty.
	Type           string
	RoleName       string
	ServiceAccount string
	GeneratedRules string
	Namespaces     []string
	Selector       string
	DefaultTTL     time.Duration
	MaxTTL         time.Duration
}

// Lease is a lease that the server made.
type Lease struct {
	ID          string
	Mount       string
	Role        string
	Namespace   string
	ClusterWide bool
	// Token is the service account token that the lease delivered.
	Token   string
	Expires time.Time
	// Ends is the latest that the lease can be extended to (the engine's lease_max, a role's token_max_ttl), or zero when nothing limits it.
	Ends      time.Time
	Renewable bool
	Renewals  int
	Revoked   bool
}

// Request is a request that the server received, with the headers that matter and the JSON body, if it had one.
type Request struct {
	Method    string
	Path      string
	Query     url.Values
	Token     string
	Namespace string
	Body      map[string]any
}

type engine struct {
	host  string
	roles map[string]Role
}

type failure struct {
	prefix string
	status int
	errors []string
	raw    string
	times  int // zero is every time
	spent  bool
	delay  time.Duration
}

type latency struct {
	prefix  string
	d       time.Duration
	advance func(time.Duration)
}

// Server is the server. Make one with New; it stops when the test ends.
type Server struct {
	http   *httptest.Server
	caFile string
	now    func() time.Time

	mu            sync.Mutex
	tokens        map[string][]string
	lives         map[string]time.Duration
	noDefault     map[string]bool
	engines       map[string]*engine
	aws           map[string]*awsEngine
	awsIssued     []AWSIssued
	leases        map[string]*Lease
	order         []string
	requests      []Request
	failures      []*failure
	latencies     []latency
	renewable     bool
	grantDuration time.Duration
	sequence      int
}

// New starts a server that tells the time by now (time.Now when it is nil).
func New(t testing.TB, now func() time.Time) *Server {
	t.Helper()
	if now == nil {
		now = time.Now
	}
	s := &Server{
		now: now, tokens: map[string][]string{}, lives: map[string]time.Duration{}, noDefault: map[string]bool{}, engines: map[string]*engine{}, leases: map[string]*Lease{},
	}
	s.http = httptest.NewUnstartedServer(http.HandlerFunc(s.serve))
	s.http.Config.ErrorLog = log.New(io.Discard, "", 0) // A client that does not trust the certificate makes the server log each handshake.
	s.http.StartTLS()
	t.Cleanup(s.http.Close)
	s.caFile = filepath.Join(t.TempDir(), "ca.pem")
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.http.Certificate().Raw})
	if err := os.WriteFile(s.caFile, certificate, 0o600); err != nil {
		t.Fatal(err)
	}
	return s
}

// URL is the address of the server, https://127.0.0.1:port.
func (s *Server) URL() string { return s.http.URL }

// CAFile is the path of a PEM file with the certificate of the server, which is its own authority.
func (s *Server) CAFile() string { return s.caFile }

// Token makes a token that the server accepts for the path prefixes (every path when there are none). A path is without the
// /v1/ prefix: "kubernetes/creds", "sys/leases". The lookup of the token itself is always allowed, as Vault's default policy allows it.
func (s *Server) Token(token string, allowed ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens[token] = allowed
	delete(s.noDefault, token)
}

// TokenWithoutDefaultPolicy makes a token that the server accepts for the path prefixes only, as a token made with `-no-default-policy`
// is: it may look itself up ("auth/token/lookup-self") only when a prefix says so, and is refused the lookup as it is refused any other
// path that its policy does not allow, with "permission denied" and no word of the token being invalid. As Token's, a token that has no
// prefix is one that may do everything.
func (s *Server) TokenWithoutDefaultPolicy(token string, allowed ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens[token] = allowed
	s.noDefault[token] = true
}

// TokenLife says how long the token has left, as the lookup of the token answers: the token is one that the server accepts, and a token
// that has no life set is one that does not end, as a root token does not.
func (s *Server) TokenLife(token string, life time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lives[token] = life
}

// ForgetToken makes the server forget a token, as one that has expired is forgotten.
func (s *Server) ForgetToken(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.tokens, token)
}

// Mount attaches a Kubernetes secrets engine at the mount, to the cluster at host (the engine's kubernetes_host, or empty
// for an engine that says none).
func (s *Server) Mount(mount, host string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.engines[mount] = &engine{host: host, roles: map[string]Role{}}
}

// SetRole makes or replaces a role of the engine at the mount.
func (s *Server) SetRole(mount, name string, role Role) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.engines[mount].roles[name] = role
}

// DeleteRole removes a role.
func (s *Server) DeleteRole(mount, name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.engines[mount].roles, name)
}

// Renewable decides whether the leases that the server makes from now on can be renewed (they cannot, as the leases of the
// real Kubernetes engine cannot).
func (s *Server) Renewable(renewable bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.renewable = renewable
}

// GrantDuration makes every lease that the server makes from now on last that long, whatever was asked for; zero stops it.
func (s *Server) GrantDuration(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.grantDuration = d
}

// Fail makes the requests to the path (a prefix) fail with the status and the errors, the next times times, or every time
// when times is zero.
func (s *Server) Fail(prefix string, status, times int, errs ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failures = append(s.failures, &failure{prefix: prefix, status: status, errors: errs, times: times})
}

// What Vault answers a synchronous revocation (sys/leases/revoke with sync) that its secrets engine could not carry out: HTTP 400, as it
// does for a request that is invalid, whatever failed, and it keeps the lease. Make the server answer so with
// Fail("sys/leases/revoke", 400, times, text). Both texts were recorded from Vault 1.21.1: with the AWS secrets engine attached to an
// emulator that was stopped, and with the Kubernetes engine's address for its cluster made one that nothing listens at.
const (
	RevokeFailsAWS = "failed to revoke entry: resp: (*logical.Response)(nil) err: RequestError: send request failed\n" +
		"caused by: Post \"http://127.0.0.1:14666/\": dial tcp 127.0.0.1:14666: connect: connection refused"
	RevokeFailsKubernetes = "failed to revoke entry: resp: (*logical.Response)(nil) err: 1 error occurred:\n" +
		"\t* failed to delete ServiceAccount 'default/v-token-view-1797252467-ewzvzccvof7guyqt8zykrpoz': Delete " +
		"\"https://127.0.0.1:1/api/v1/namespaces/default/serviceaccounts/v-token-view-1797252467-ewzvzccvof7guyqt8zykrpoz\": " +
		"dial tcp 127.0.0.1:1: connect: connection refused\n\n"
)

// RevokeFailsToRead is Vault's text for a revocation that failed because its storage could not give the entry of the lease, which names the
// lease. Its format is the one in Vault's source (vault/expiration.go, loadEntryInternal); it was not recorded.
func RevokeFailsToRead(leaseID string) string {
	return "failed to read lease entry " + leaseID + ": context deadline exceeded"
}

// Answer makes the requests to the path (a prefix) get the status and this body as it is, the next times times, or every
// time when times is zero: an answer that Vault gives and that has to be read, rather than an error.
func (s *Server) Answer(prefix string, status, times int, raw string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failures = append(s.failures, &failure{prefix: prefix, status: status, raw: raw, times: times})
}

// Delay makes the requests to the path (a prefix) wait that long, or until the client gives up, before they are answered.
func (s *Server) Delay(prefix string, d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failures = append(s.failures, &failure{prefix: prefix, delay: d})
}

// Latency makes the time d pass, by calling advance (which moves the clock that the server and the client tell the time by), between the
// moment that the server has worked out its answer to a request to the path (a prefix) and the moment that the client has it, as a
// network and a busy client take.
func (s *Server) Latency(prefix string, d time.Duration, advance func(time.Duration)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.latencies = append(s.latencies, latency{prefix: prefix, d: d, advance: advance})
}

// Requests are the requests that the server received, oldest first.
func (s *Server) Requests() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.requests)
}

// Count is how many requests were made to the path with the method.
func (s *Server) Count(method, path string) int {
	n := 0
	for _, r := range s.Requests() {
		if r.Method == method && r.Path == path {
			n++
		}
	}
	return n
}

// Leases are the leases that the server made, oldest first.
func (s *Server) Leases() []Lease {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Lease, 0, len(s.order))
	for _, id := range s.order {
		out = append(out, *s.leases[id])
	}
	return out
}

// Expire makes the server forget the lease, as Vault does when a lease ends of itself: it expired, and its engine deleted what it had made. It
// says whether the server held it. A request to revoke a lease that is gone is answered with success, as Vault 1.21 answers it for a
// lease that never was and for one that was revoked already.
func (s *Server) Expire(leaseID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, held := s.leases[leaseID]; !held {
		return false
	}
	delete(s.leases, leaseID)
	s.order = slices.DeleteFunc(s.order, func(id string) bool { return id == leaseID })
	return true
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	var body map[string]any
	if len(raw) != 0 {
		decoder := json.NewDecoder(strings.NewReader(string(raw)))
		decoder.UseNumber()
		_ = decoder.Decode(&body)
	}
	path := strings.TrimPrefix(r.URL.Path, "/v1/")
	token := r.Header.Get("X-Vault-Token")

	s.mu.Lock()
	s.requests = append(s.requests, Request{Method: r.Method, Path: path, Query: r.URL.Query(), Token: token, Namespace: r.Header.Get("X-Vault-Namespace"), Body: body})
	answer, delay := s.matchFailure(path)
	s.mu.Unlock()
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
			return
		}
	}
	if answer != nil {
		if answer.raw != "" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(answer.status)
			_, _ = io.WriteString(w, answer.raw)
			return
		}
		respondErrors(w, answer.status, answer.errors...)
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	defer func() {
		for _, l := range s.latencies {
			if strings.HasPrefix(path, l.prefix) {
				l.advance(l.d)
			}
		}
	}()
	allowed, known := s.tokens[token]
	permitted := len(allowed) == 0 || slices.ContainsFunc(allowed, func(prefix string) bool { return strings.HasPrefix(path, prefix) })
	switch {
	case !known:
		respondErrors(w, http.StatusForbidden, "2 errors occurred:\n\t* permission denied\n\t* invalid token\n\n")
		return
	case !permitted && (path != "auth/token/lookup-self" || s.noDefault[token]):
		respondErrors(w, http.StatusForbidden, "1 error occurred:\n\t* permission denied\n\n")
		return
	}
	if path == "auth/token/lookup-self" {
		respond(w, http.StatusOK, map[string]any{"data": map[string]any{"id": "[redacted]", "policies": []string{"default"}, "ttl": int64(s.lives[token] / time.Second)}})
		return
	}
	s.route(w, r, path, body)
}

// matchFailure is the failure that answers a request for the path, with one of its uses taken, and how long the request is
// held first. It is called with the lock held.
func (s *Server) matchFailure(path string) (answer *failure, delay time.Duration) {
	for _, f := range s.failures {
		if f.spent || !strings.HasPrefix(path, f.prefix) {
			continue
		}
		if f.delay > 0 {
			delay = max(delay, f.delay)
			continue
		}
		if answer == nil {
			answer = f
			if f.times > 0 {
				f.times--
				f.spent = f.times == 0
			}
		}
	}
	return answer, delay
}

func (s *Server) route(w http.ResponseWriter, r *http.Request, path string, body map[string]any) {
	switch {
	case path == "sys/leases/renew":
		s.renew(w, body)
		return
	case path == "sys/leases/revoke":
		s.revoke(w, body)
		return
	case path == "sys/leases/lookup":
		s.lookup(w, body)
		return
	}
	if s.awsRoute(w, r, path, body) {
		return
	}
	mount, rest, found := s.engineFor(path)
	if !found {
		respondErrors(w, http.StatusNotFound, fmt.Sprintf("no handler for route %q. route entry not found.", path))
		return
	}
	e := s.engines[mount]
	switch {
	case rest == "roles" && r.Method == http.MethodGet && r.URL.Query().Get("list") == "true":
		names := make([]string, 0, len(e.roles))
		for name := range e.roles {
			names = append(names, name)
		}
		slices.Sort(names)
		if len(names) == 0 {
			respondErrors(w, http.StatusNotFound)
			return
		}
		respond(w, http.StatusOK, map[string]any{"data": map[string]any{"keys": names}})
	case strings.HasPrefix(rest, "roles/") && r.Method == http.MethodGet:
		name := strings.TrimPrefix(rest, "roles/")
		role, ok := e.roles[name]
		if !ok {
			respondErrors(w, http.StatusNotFound)
			return
		}
		respond(w, http.StatusOK, map[string]any{"data": roleData(name, role)})
	case rest == "config" && r.Method == http.MethodGet:
		data := map[string]any{"disable_local_ca_jwt": true}
		if e.host != "" {
			data["kubernetes_host"] = e.host
		}
		respond(w, http.StatusOK, map[string]any{"data": data})
	case strings.HasPrefix(rest, "creds/") && (r.Method == http.MethodPut || r.Method == http.MethodPost):
		s.creds(w, mount, strings.TrimPrefix(rest, "creds/"), body)
	default:
		respondErrors(w, http.StatusNotFound, fmt.Sprintf("unsupported path %q", path))
	}
}

// engineFor finds the engine whose mount is the longest prefix of the path.
func (s *Server) engineFor(path string) (mount, rest string, found bool) {
	for m := range s.engines {
		if strings.HasPrefix(path, m+"/") && len(m) > len(mount) {
			mount, rest, found = m, strings.TrimPrefix(path, m+"/"), true
		}
	}
	return mount, rest, found
}

func roleData(name string, role Role) map[string]any {
	namespaces := role.Namespaces
	if namespaces == nil {
		namespaces = []string{}
	}
	return map[string]any{
		"name": name, "kubernetes_role_type": role.Type, "kubernetes_role_name": role.RoleName, "service_account_name": role.ServiceAccount,
		"generated_role_rules": role.GeneratedRules, "allowed_kubernetes_namespaces": namespaces,
		"allowed_kubernetes_namespace_selector": role.Selector, "token_default_ttl": int64(role.DefaultTTL / time.Second),
		"token_max_ttl": int64(role.MaxTTL / time.Second), "name_template": "", "extra_labels": nil, "extra_annotations": nil, "token_default_audiences": nil,
	}
}

func (s *Server) creds(w http.ResponseWriter, mount, name string, body map[string]any) {
	role, ok := s.engines[mount].roles[name]
	if !ok {
		respondErrors(w, http.StatusBadRequest, fmt.Sprintf("role '%s' does not exist", name))
		return
	}
	namespace, _ := body["kubernetes_namespace"].(string)
	only := ""
	if len(role.Namespaces) == 1 && !strings.Contains(role.Namespaces[0], "*") && role.Selector == "" {
		only = role.Namespaces[0]
	}
	switch {
	case namespace == "" && only == "":
		respondErrors(w, http.StatusInternalServerError, "1 error occurred:\n\t* error verifying namespace: 'kubernetes_namespace' is required unless the Vault role has a single namespace specified\n\n")
		return
	case namespace == "":
		namespace = only
	case !slices.Contains(role.Namespaces, namespace) && !slices.Contains(role.Namespaces, "*"):
		respondErrors(w, http.StatusBadRequest, fmt.Sprintf("kubernetes_namespace '%s' is not present in role's allowed_kubernetes_namespaces or does not match role's label selector allowed_kubernetes_namespace_selector", namespace))
		return
	}
	clusterWide, _ := body["cluster_role_binding"].(bool)
	if clusterWide && role.Type != "ClusterRole" {
		respondErrors(w, http.StatusBadRequest, "cluster_role_binding requires the role's kubernetes_role_type to be ClusterRole")
		return
	}
	ttl := seconds(body["ttl"])
	if ttl == 0 {
		ttl = role.DefaultTTL
	}
	if ttl == 0 {
		ttl = time.Hour
	}
	var warnings []string
	if role.MaxTTL > 0 && ttl > role.MaxTTL {
		warnings = append(warnings, fmt.Sprintf("ttl of %v is greater than the role's token_max_ttl of %v; capping accordingly", ttl, role.MaxTTL))
		ttl = role.MaxTTL
	}
	if ttl < 10*time.Minute {
		respondErrors(w, http.StatusInternalServerError, fmt.Sprintf("1 error occurred:\n\t* failed to create a service account token for %s/v-token-%s: TokenRequest.authentication.k8s.io \"\" is invalid: spec.expirationSeconds: Invalid value: %d: may not specify a duration less than 10 minutes\n\n", namespace, name, int64(ttl/time.Second)))
		return
	}
	if s.grantDuration > 0 {
		ttl = s.grantDuration
	}
	s.sequence++
	lease := &Lease{
		ID: fmt.Sprintf("%s/creds/%s/%s", mount, name, randomText(18)), Mount: mount, Role: name, Namespace: namespace, ClusterWide: clusterWide,
		Token: "eyJ" + randomText(60) + "." + randomText(40) + "." + randomText(30), Expires: s.now().Add(ttl), Renewable: s.renewable,
	}
	if role.MaxTTL > 0 {
		lease.Ends = s.now().Add(role.MaxTTL)
	}
	s.leases[lease.ID] = lease
	s.order = append(s.order, lease.ID)
	data := map[string]any{
		"service_account_name":      "v-token-" + name + "-" + strconv.Itoa(s.sequence),
		"service_account_namespace": namespace,
		"service_account_token":     lease.Token,
	}
	respond(w, http.StatusOK, map[string]any{
		"lease_id": lease.ID, "renewable": lease.Renewable, "lease_duration": int64(ttl / time.Second), "data": data, "warnings": warnings,
		"wrap_info": nil, "auth": nil, "mount_type": "kubernetes",
	})
}

func (s *Server) liveLease(body map[string]any) (*Lease, bool) {
	id, _ := body["lease_id"].(string)
	lease, ok := s.leases[id]
	return lease, ok && !lease.Revoked && lease.Expires.After(s.now())
}

// renew extends the lease as Vault does: by the increment, or by what the engine's default is when none is asked, and no further than the
// lease's maximum. The renewal that is asked for more than is left is granted what is left (and says so in a warning), the lease is
// whole seconds, and one that has less than a second left to its maximum is refused.
func (s *Server) renew(w http.ResponseWriter, body map[string]any) {
	lease, ok := s.liveLease(body)
	switch {
	case !ok:
		respondErrors(w, http.StatusBadRequest, "invalid lease")
	case !lease.Renewable:
		respondErrors(w, http.StatusBadRequest, "lease is not renewable")
	default:
		increment := seconds(body["increment"])
		if increment == 0 {
			increment = time.Hour
		}
		var warnings []string
		if !lease.Ends.IsZero() {
			left := lease.Ends.Sub(s.now())
			if left < time.Second {
				respondErrors(w, http.StatusBadRequest, "past the max TTL, cannot renew")
				return
			}
			if increment > left {
				increment = left.Truncate(time.Second)
				warnings = append(warnings, fmt.Sprintf("TTL of %q exceeded the effective max_ttl of %q; TTL value is capped accordingly", seconds(body["increment"]), increment))
			}
		}
		lease.Expires = s.now().Add(increment)
		lease.Renewals++
		respond(w, http.StatusOK, map[string]any{"lease_id": lease.ID, "renewable": lease.Renewable, "lease_duration": int64(increment / time.Second), "warnings": warnings})
	}
}

func (s *Server) revoke(w http.ResponseWriter, body map[string]any) {
	if id, _ := body["lease_id"].(string); s.leases[id] != nil {
		s.leases[id].Revoked = true
	}
	w.WriteHeader(http.StatusNoContent) // Vault answers the same for a lease that is gone.
}

func (s *Server) lookup(w http.ResponseWriter, body map[string]any) {
	lease, ok := s.liveLease(body)
	if !ok {
		respondErrors(w, http.StatusBadRequest, "invalid lease")
		return
	}
	respond(w, http.StatusOK, map[string]any{"data": map[string]any{
		"id": lease.ID, "renewable": lease.Renewable, "ttl": int64(lease.Expires.Sub(s.now()) / time.Second), "expire_time": lease.Expires.Format(time.RFC3339Nano),
	}})
}

// seconds reads a duration in seconds that a client sent as a number or as text such as 3600 or 1h.
func seconds(value any) time.Duration {
	switch v := value.(type) {
	case json.Number:
		n, _ := v.Int64()
		return time.Duration(n) * time.Second
	case string:
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
		n, _ := strconv.ParseInt(v, 10, 64)
		return time.Duration(n) * time.Second
	}
	return 0
}

func respond(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func respondErrors(w http.ResponseWriter, status int, errs ...string) {
	if errs == nil {
		errs = []string{}
	}
	respond(w, status, map[string]any{"errors": errs})
}

func randomText(n int) string {
	raw := make([]byte, n)
	_, _ = rand.Read(raw)
	return strings.NewReplacer("-", "a", "_", "b").Replace(base64.RawURLEncoding.EncodeToString(raw))[:n]
}
