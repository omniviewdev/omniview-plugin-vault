package issuer

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/omniviewdev/plugin-sdk/pkg/credential"

	"github.com/omniviewdev/omniview-plugin-vault/pkg/config"
	"github.com/omniviewdev/omniview-plugin-vault/pkg/vault"
)

// KubernetesID is the ID of the issuer of Kubernetes service account tokens.
const KubernetesID = "kubernetes"

// The parameters of the Kubernetes issuer under the Standard and Extended profiles, which are the values that Vault's Kubernetes
// secrets engine takes of a request for credentials (and, under Standard, the role to ask them of).
const (
	// ParamRole is the role of the secrets engine to ask for credentials of. Only the Standard profile has it: a candidate is
	// there a mount, and the role is a value that the person gives, as it is in Vault's own commands. The Basic and Extended
	// profiles offer the roles that Vault lists instead.
	ParamRole = "role"
	// ParamNamespace is the namespace of the cluster to make the service account in.
	ParamNamespace = "namespace"
	// ParamClusterRoleBinding is "true" to bind the service account in the whole cluster and "false" to bind it in the
	// namespace. Vault allows it only for a role that binds a ClusterRole.
	ParamClusterRoleBinding = "cluster_role_binding"
	// ParamTTL is how long the token should last, as a duration (30m, 2h) or a number of seconds. It is kept within the
	// longest lease that the host allows. The Standard profile has none: the cap of the host is the limit, and the role's own
	// default the wish.
	ParamTTL = "ttl"
)

const (
	// kubernetesMinTTL is the shortest life that the Kubernetes API gives a token (a TokenRequest), and so the shortest that
	// Vault can ask for. A host whose cap on a lease is shorter cannot be served: the plugin refuses before it asks Vault.
	kubernetesMinTTL = 10 * time.Minute
	// maxCandidates is the SDK's limit on the candidates of one issuer.
	maxCandidates = 128
	// discardTimeout bounds the revocation of a lease that was made and cannot be delivered.
	discardTimeout = 10 * time.Second
)

// kubernetes issues the service account tokens of Vault's Kubernetes secrets engine.
type kubernetes struct {
	Deps
	profile Profile
}

// Kubernetes is the issuer of Kubernetes service account tokens (core.bearer/v1) from the roles of Vault's Kubernetes secrets
// engine. What it declares depends on the profile.
func Kubernetes(deps Deps, profile Profile) credential.Issuer {
	k := &kubernetes{Deps: deps, profile: profile}
	issuer := credential.Issuer{
		ID: KubernetesID, Produces: credential.TypeBearer, Revocation: credential.TTLBound,
		Title: "Kubernetes service account", Category: credential.CategoryKubernetes, Icon: "key-round",
		Description: "A short-lived Kubernetes service account token, made by a role of a Vault Kubernetes secrets engine.",
		Requires:    inputs(profile), Discover: k.discover, Issue: k.issue, Renew: k.renew,
	}
	switch profile {
	case Standard:
		issuer.Parameters = []credential.Field{
			roleParameter("Kubernetes"), namespaceParameter(), clusterRoleBindingParameter(),
		}
	case Extended:
		issuer.Parameters = []credential.Field{namespaceParameter(), clusterRoleBindingParameter(), ttlParameter()}
		issuer.Revocation = credential.Explicit
		issuer.Revoke = k.revoke
	case Basic:
	}
	return issuer
}

// The presentation of the parameters, which the Kubernetes and AWS issuers share: what a person reads on the form that asks for them.

// roleParameter is the role of a secrets engine, which engine names ("Kubernetes" or "AWS").
func roleParameter(engine string) credential.Field {
	return credential.Field{
		Name: ParamRole, Required: true, Format: "vault-role", Label: "Role",
		Help: "The role of the " + engine + " secrets engine to ask for credentials.", Placeholder: "my-role",
	}
}

func ttlParameter() credential.Field {
	return credential.Field{
		Name: ParamTTL, Format: "duration", Label: "Lifetime", Placeholder: "30m",
		Help: "How long the credentials last, such as 30m or 2h. Left empty, the role's own default.",
	}
}

func namespaceParameter() credential.Field {
	return credential.Field{
		Name: ParamNamespace, Format: "kubernetes-namespace", Label: "Namespace", Placeholder: "default",
		Help: "The Kubernetes namespace to make the service account in. Left empty, the role's own default.",
	}
}

func clusterRoleBindingParameter() credential.Field {
	return credential.Field{
		Name: ParamClusterRoleBinding, Format: "boolean", Label: "Binding",
		Help: "Where the service account is bound. The whole cluster only works for a role that binds a ClusterRole.",
		Choices: []credential.Choice{
			{Value: "false", Label: "In the namespace"},
			{Value: "true", Label: "In the whole cluster"},
		},
	}
}

// discover lists the roles of the configured mounts as candidates; under the Standard profile it lists the mounts and does not ask
// Vault (see mounts). A mount that cannot be read is left out and logged, unless no mount can be: then the failure of the first is
// the answer.
func (k *kubernetes) discover(ctx context.Context) ([]credential.Candidate, error) {
	s := k.Settings()
	if k.profile == Standard {
		return k.mounts(ctx, s), nil
	}
	client, err := k.Client(s)
	if err != nil {
		return nil, discovery(failure(ctx, nil, err))
	}
	var (
		candidates []credential.Candidate
		failed     error
		listed     int
	)
	for _, mount := range s.Mounts {
		found, err := k.candidates(ctx, client, s, mount)
		if err != nil {
			k.Log.Warnw(ctx, "the roles of a mount could not be listed", "mount", mount, "error", err.Error())
			if failed == nil {
				failed = err
			}
			continue
		}
		listed++
		candidates = append(candidates, found...)
	}
	if listed == 0 && failed != nil {
		return nil, discovery(failure(ctx, client, failed))
	}
	slices.SortFunc(candidates, func(a, b credential.Candidate) int { return strings.Compare(a.Key, b.Key) })
	if len(candidates) > maxCandidates {
		k.Log.Warnw(ctx, "Vault has more roles than the host can be offered; the rest are left out", "offered", maxCandidates, "roles", len(candidates))
		candidates = candidates[:maxCandidates]
	}
	return candidates, nil
}

// mounts offers the mounts of the settings as candidates, which is all that the Standard profile has to offer: the role is a
// parameter of the request, so nothing is listed and Vault is not asked (no token is needed to see them). A mount that is not
// the path of one is left out, and logged.
func (k *kubernetes) mounts(ctx context.Context, s config.Settings) []credential.Candidate {
	var out []credential.Candidate
	for _, mount := range s.Mounts {
		if !vault.ValidMount(mount) {
			k.Log.Warnw(ctx, "a mount in the settings is not a path of a mount", "mount", mount)
			continue
		}
		var claims []credential.Claim
		if audience, said := s.KubernetesAudience[mount]; said && audience.Value != "" {
			claims = []credential.Claim{audience}
		}
		out = append(out, credential.Candidate{Key: mount, Metadata: credential.Metadata{
			Type: credential.TypeBearer, IdentityLabel: text(fmt.Sprintf("Service account token (Kubernetes secrets engine %s/)", mount), credentialLabelBytes),
			Provenance: text(fmt.Sprintf("HashiCorp Vault, Kubernetes secrets engine %s/", mount), credentialLabelBytes), PrivilegeTier: nil, TargetClaims: claims,
		}})
	}
	slices.SortFunc(out, func(a, b credential.Candidate) int { return strings.Compare(a.Key, b.Key) })
	return slices.CompactFunc(out, func(a, b credential.Candidate) bool { return a.Key == b.Key })
}

// requested is the role that a request is for: under the Standard profile the candidate is the mount and the role is the
// parameter of that name, and under the others the candidate is the path of the role. A request for what this issuer did not
// offer is not found.
func (k *kubernetes) requested(in credential.IssueRequest) (key, error) {
	if k.profile == Standard {
		return standardKey(in.CandidateKey, in.Parameters)
	}
	offered, ok := parseKey(in.CandidateKey)
	if !ok {
		return key{}, status.Error(codes.NotFound, "")
	}
	return offered, nil
}

// discovery turns the class that means "the issuer does not declare this" into the one that means "it failed", because a mount
// that does not exist is not an issuer that does not.
func discovery(err error) error {
	if status.Code(err) == codes.NotFound {
		return status.Error(codes.FailedPrecondition, "")
	}
	return err
}

func (k *kubernetes) candidates(ctx context.Context, client *vault.Client, s config.Settings, mount string) ([]credential.Candidate, error) {
	if !vault.ValidMount(mount) {
		return nil, &vault.ConfigError{Reason: "a mount in the settings is not a path of a mount"}
	}
	names, err := client.List(ctx, mount+"/roles")
	if err != nil {
		return nil, err
	}
	slices.Sort(names)
	names = slices.Compact(names)
	var claims []credential.Claim
	if audience, ok := audienceOf(ctx, client, s, mount); ok {
		claims = []credential.Claim{audience}
	}
	details := readRoles(ctx, client, mount, names)
	provenance := text(fmt.Sprintf("HashiCorp Vault at %s, Kubernetes secrets engine %s/", client.Address(), mount), credentialLabelBytes)
	var out []credential.Candidate
	for _, name := range names {
		if !vault.ValidRole(name) {
			continue
		}
		r := details[name]
		both := k.profile == Basic && r.bindsInCluster() // The Basic profile offers such a role twice: in one namespace, and cluster-wide.
		variants := []bool{false}
		if both {
			variants = append(variants, true)
		}
		for _, cluster := range variants {
			offered := key{Mount: mount, Role: name, ClusterRoleBinding: cluster}
			if len(offered.String()) > maxKeyBytes {
				k.Log.Warnw(ctx, "a role has a name too long to be offered", "mount", mount)
				continue
			}
			out = append(out, credential.Candidate{Key: offered.String(), Metadata: credential.Metadata{
				Type: credential.TypeBearer, IdentityLabel: label(offered, r, both), Provenance: provenance, PrivilegeTier: nil,
				TargetClaims: slices.Clone(claims),
			}})
		}
	}
	return out, nil
}

// credentialLabelBytes is the SDK's limit on the label and the provenance of a candidate.
const credentialLabelBytes = 256

// label says what a candidate makes, in the words of a person who looks at the roles of Vault. A role that is offered both in one
// namespace and in the whole cluster says which of the two this candidate is.
func label(offered key, r *role, both bool) string {
	what := "service account token"
	switch {
	case r == nil:
	case r.serviceAccount != "":
		what = "token for the service account " + r.serviceAccount
	case r.roleName != "":
		what = "service account bound to the " + cmpOr(r.roleType, "Role") + " " + r.roleName
	case r.generated:
		what = "service account with the rules of the role"
	default:
		what = "service account"
	}
	switch {
	case offered.ClusterRoleBinding:
		what += ", bound in the whole cluster"
	case both:
		what += ", bound in one namespace"
	}
	return text(fmt.Sprintf("%s (%s): %s", offered.Role, offered.Mount, what), credentialLabelBytes)
}

func cmpOr(value, fallback string) string {
	if value != "" {
		return value
	}
	return fallback
}

// text keeps printable text of at most limit bytes: what comes from Vault is not trusted to be either.
func text(raw string, limit int) string {
	clean := strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, raw)
	for len(clean) > limit {
		_, size := utf8.DecodeLastRuneInString(clean)
		clean = clean[:len(clean)-size]
	}
	return clean
}

// options are what a request for credentials asks beyond the role.
type options struct {
	namespace          string
	clusterRoleBinding bool
	ttl                time.Duration
}

// optionsOf reads the options of a request: the key's, and the parameters, which override them. A parameter that is not a
// value of its kind is invalid.
func optionsOf(offered key, parameters map[string]string) (options, error) {
	o := options{clusterRoleBinding: offered.ClusterRoleBinding}
	if value, ok := parameters[ParamNamespace]; ok {
		if !config.ValidNamespace(value) {
			return options{}, credential.ErrInvalidParameters
		}
		o.namespace = value
	}
	if value, ok := parameters[ParamClusterRoleBinding]; ok {
		switch value {
		case "true":
			o.clusterRoleBinding = true
		case "false":
			o.clusterRoleBinding = false
		default:
			return options{}, credential.ErrInvalidParameters
		}
	}
	if value, ok := parameters[ParamTTL]; ok {
		ttl, err := duration(value)
		if err != nil {
			return options{}, credential.ErrInvalidParameters
		}
		o.ttl = ttl
	}
	return o, nil
}

// duration reads a time such as 30m or 2h, or a number of seconds, and refuses one that is not positive.
func duration(value string) (time.Duration, error) {
	if seconds, err := strconv.ParseInt(value, 10, 64); err == nil {
		if seconds <= 0 || seconds > int64(24*365*time.Hour/time.Second) {
			return 0, fmt.Errorf("duration out of range")
		}
		return time.Duration(seconds) * time.Second, nil
	}
	d, err := time.ParseDuration(value)
	if err != nil || d <= 0 || d > 24*365*time.Hour {
		return 0, fmt.Errorf("duration out of range")
	}
	return d, nil
}

func (k *kubernetes) issue(ctx context.Context, in credential.IssueRequest) (credential.IssueResult, error) {
	started := k.Now()
	offered, err := k.requested(in)
	if err != nil {
		return nil, err // Not a candidate that this issuer offers, or a role that is not one.
	}
	opts, err := optionsOf(offered, in.Parameters)
	if err != nil {
		return nil, err
	}
	s := k.Settings()
	if !slices.Contains(s.Mounts, offered.Mount) {
		// Not an error: a mount that was offered once may have been taken out of the settings since, and what is asked for is
		// still Vault's to say. It is noted because it is likely a mistake.
		k.Log.Debugw(ctx, "a candidate is of a mount that the settings no longer list", "mount", offered.Mount)
	}
	sess, err := k.connect(ctx, k.profile, in.Input)
	if err != nil {
		return nil, err
	}
	client, limit := sess.client, sess.limit(in.MaxTTL)

	r := k.readRole(ctx, client, offered)
	if opts.clusterRoleBinding && r != nil && !r.bindsInCluster() {
		k.Log.Warnw(ctx, "the role does not bind a ClusterRole, so a binding in the whole cluster is not possible", "mount", offered.Mount, "role", offered.Role)
		return nil, credential.ErrInvalidParameters
	}
	namespace := namespaceFor(opts, r, s)
	wanted := opts.ttl
	if wanted == 0 && r != nil {
		wanted = r.defaultTTL
	}
	ttl, fits := asked(wanted, limit)
	if !fits || (ttl > 0 && ttl < kubernetesMinTTL) {
		if sess.shortens(in.MaxTTL) {
			k.Log.Warnw(ctx, "the Vault login ends too soon for a Kubernetes token to be asked of it", "shortest", kubernetesMinTTL, "left", sess.life)
			return nil, sess.signIn()
		}
		k.Log.Warnw(ctx, "the lease cap of the host is shorter than a Kubernetes token can be asked to last", "shortest", kubernetesMinTTL, "cap", in.MaxTTL)
		return nil, credential.ErrInvalidParameters
	}
	audience, hasAudience := audienceOf(ctx, client, s, offered.Mount)
	if targets := origins(in.Target); hasAudience && len(targets) != 0 && !includes(targets, audience) {
		k.Log.Warnw(ctx, "the cluster that the credential is for is not the one that the tokens of this mount are for (see the kubernetes_audience setting)", "mount", offered.Mount)
		return nil, credential.ErrInvalidParameters
	}

	secret, err := client.Write(ctx, offered.Mount+"/creds/"+offered.Role, requestBody(namespace, opts.clusterRoleBinding, ttl))
	if err != nil {
		k.Log.Warnw(ctx, "Vault did not make a service account token", "mount", offered.Mount, "role", offered.Role, "error", err.Error())
		if badRequest(err) && k.roleGone(ctx, client, offered) {
			return nil, status.Error(codes.NotFound, "")
		}
		return nil, sess.fail(ctx, err)
	}
	token, _ := secret.Data["service_account_token"].(string)
	if token == "" || secret.LeaseID == "" || secret.Duration <= 0 {
		k.discard(ctx, client, secret.LeaseID)
		k.Log.Warnw(ctx, "the answer of Vault holds no usable token", "mount", offered.Mount, "role", offered.Role)
		return nil, status.Error(codes.DataLoss, "")
	}
	if limit > 0 && secret.Duration > limit-capSlack {
		k.discard(ctx, client, secret.LeaseID)
		k.Log.Warnw(ctx, "the lease that Vault made lasts longer than the host allows", "lease", secret.LeaseID, "lasts", secret.Duration, "cap", limit)
		return nil, status.Error(codes.DataLoss, "")
	}

	expires := expiry(started, secret.Duration)
	account, _ := secret.Data["service_account_name"].(string)
	accountNamespace, _ := secret.Data["service_account_namespace"].(string)
	// Revoking the lease in Vault ends the token only where Vault made the service account that the token is for: it deletes it. A
	// role for an existing service account leaves Vault nothing to delete, and the token is good until it expires. And when the role
	// could not be read, which of the two it is cannot be told, so nothing is claimed.
	ends := r != nil && r.serviceAccount == ""
	k.Log.Infow(ctx, "issued a Kubernetes service account token", "lease", secret.LeaseID, "mount", offered.Mount, "role", offered.Role,
		"serviceAccount", account, "namespace", accountNamespace, "clusterWide", opts.clusterRoleBinding, "expires", expires, "renewable", secret.Renewable,
		"revocationEndsToken", ends)
	return lease(token, secret, expires, audience, hasAudience, ends), nil
}

// lease is the credential that the host is given for a lease that Vault made. ends says whether revoking the lease in Vault ends the
// credential (see leaseState.Ends).
func lease(token string, secret *vault.Secret, expires time.Time, audience credential.Claim, hasAudience, ends bool) credential.IssuedLease {
	state := leaseState{Lease: secret.LeaseID, Ends: ends}
	if secret.Renewable {
		state.Token = token // Renewing extends the lease; the credential that it delivers is the same.
	}
	issued := credential.Issued(credential.Bearer([]byte(token)), credential.Until(expires))
	issued.Renewable = secret.Renewable
	issued.IssuerPrivateState = state.encode()
	if hasAudience {
		issued.Target = []credential.Claim{audience}
	}
	return issued
}

// requestBody is what Vault's Kubernetes engine takes of a request for credentials.
func requestBody(namespace string, clusterWide bool, ttl time.Duration) map[string]any {
	body := map[string]any{}
	if namespace != "" {
		body["kubernetes_namespace"] = namespace
	}
	if clusterWide {
		body["cluster_role_binding"] = true
	}
	if ttl > 0 {
		body["ttl"] = int64(ttl / time.Second)
	}
	return body
}

// namespaceFor is the namespace to ask for: the request's own, or else the one namespace that the role allows (Vault refuses
// any other), or else the one that the settings name for a role that allows several.
func namespaceFor(opts options, r *role, s config.Settings) string {
	switch {
	case opts.namespace != "":
		return opts.namespace
	case r.onlyNamespace() != "":
		return r.onlyNamespace()
	default:
		return s.KubernetesNamespace
	}
}

// readRole reads the role of a candidate, or returns nil when it cannot be read (the plugin goes on without what it says).
func (k *kubernetes) readRole(ctx context.Context, client *vault.Client, offered key) *role {
	secret, err := client.Read(ctx, offered.Mount+"/roles/"+offered.Role)
	if err != nil || secret == nil {
		return nil
	}
	return roleOf(offered.Role, secret.Data)
}

// roleGone says whether the role no longer exists. Vault answers a request for the credentials of a role that is not there as
// a bad request, which is told from one that is bad for another reason only by asking for the role.
func (k *kubernetes) roleGone(ctx context.Context, client *vault.Client, offered key) bool {
	_, err := client.Read(ctx, offered.Mount+"/roles/"+offered.Role)
	return notFound(err)
}

// badRequest says whether Vault refused the request as a bad one.
func badRequest(err error) bool {
	var refused *vault.Error
	return errors.As(err, &refused) && (refused.Status == http.StatusBadRequest || refused.Status == http.StatusUnprocessableEntity)
}

// discard revokes a lease that was made and will not be delivered, so that what Vault made for it does not stay until it
// expires. It is not stopped by the cancellation of the request, which is a likely reason for it.
func (k *kubernetes) discard(ctx context.Context, client *vault.Client, leaseID string) {
	if leaseID == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), discardTimeout)
	defer cancel()
	if err := client.Revoke(ctx, leaseID); err != nil {
		k.Log.Warnw(ctx, "a lease that was not delivered could not be revoked; it ends when it expires", "lease", leaseID, "error", err.Error())
	}
}

// renew extends a lease that Vault says can be renewed. The token of the service account is not changed: it is what the lease
// delivers, and it came back with the lease's state.
func (k *kubernetes) renew(ctx context.Context, op credential.LeaseOperation) (credential.IssueResult, error) {
	started := k.Now()
	state, err := decodeState(op.IssuerPrivateState)
	if err != nil || state.Token == "" {
		return nil, status.Error(codes.FailedPrecondition, "") // The lease was not renewable when it was made: the host makes a new one.
	}
	sess, err := k.connect(ctx, k.profile, op.Input)
	if err != nil {
		return nil, err
	}
	client, limit := sess.client, sess.limit(op.MaxTTL)
	increment, fits := within(limit)
	if !fits {
		if sess.shortens(op.MaxTTL) {
			return nil, sess.signIn()
		}
		return nil, credential.ErrInvalidParameters
	}
	s := k.Settings()
	secret, err := client.Renew(ctx, state.Lease, increment)
	if err != nil {
		k.Log.Warnw(ctx, "Vault did not renew a lease", "lease", state.Lease, "error", err.Error())
		if badRequest(err) || notFound(err) {
			return nil, status.Error(codes.FailedPrecondition, "") // It cannot be renewed (it is gone, or never could be): the host makes a new one.
		}
		return nil, sess.fail(ctx, err)
	}
	if secret.LeaseID != "" {
		state.Lease = secret.LeaseID
	}
	expires, renewable, err := renewedLife(ctx, k.Log, k.Now, started, state.Lease, secret, increment, limit)
	if err != nil {
		return nil, err
	}
	k.Log.Infow(ctx, "renewed a lease", "lease", state.Lease, "expires", expires, "renewable", renewable)
	var audience credential.Claim
	var hasAudience bool
	if offered, ok := mountOf(state.Lease); ok {
		audience, hasAudience = audienceOf(ctx, client, s, offered)
	}
	return lease(state.Token, &vault.Secret{LeaseID: state.Lease, Renewable: renewable}, expires, audience, hasAudience, state.Ends), nil
}

// mountOf is the mount that a lease of a Kubernetes engine was made at: its ID is the path of the request, and the ID of a
// role's lease ends with the role and a random part.
func mountOf(leaseID string) (string, bool) {
	at := strings.LastIndex(leaseID, credsSegment)
	if at <= 0 {
		return "", false
	}
	mount := leaseID[:at]
	return mount, vault.ValidMount(mount)
}

// revoke asks Vault to revoke the lease. Where Vault made the service account that the token is for, that deletes the account (and its
// bindings), so that the token is no longer accepted by the cluster: Vault answers when it has done it, and answers the same for a lease
// that is gone. Where it did not (a role for an existing service account), the token is good until it expires whatever Vault does with
// the lease: Vault is not asked, and the issuer says that it cannot tell, and not that the token was revoked.
func (k *kubernetes) revoke(ctx context.Context, op credential.LeaseOperation) (credential.Observation, error) {
	state, err := decodeState(op.IssuerPrivateState)
	if err != nil {
		return credential.Observation{}, status.Error(codes.FailedPrecondition, "")
	}
	if !state.Ends {
		k.Log.Infow(ctx, "a lease is not revoked: its token stays valid until it expires", "lease", state.Lease)
		return credential.Observation{Outcome: credential.ObservationUnknown, ObservedAt: k.Now()}, nil
	}
	client, err := k.Client(k.Settings())
	if err != nil {
		return credential.Observation{}, failure(ctx, nil, err)
	}
	if err = client.Revoke(ctx, state.Lease); err != nil {
		k.Log.Warnw(ctx, "Vault did not revoke a lease", "lease", state.Lease, "error", err.Error())
		return credential.Observation{}, failure(ctx, client, err)
	}
	k.Log.Infow(ctx, "revoked a lease", "lease", state.Lease)
	return credential.Observation{Outcome: credential.ObservationRevoked, ObservedAt: k.Now()}, nil
}
