package issuer

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/omniviewdev/plugin-sdk/pkg/credential"

	"github.com/omniviewdev/omniview-plugin-vault/pkg/config"
	"github.com/omniviewdev/omniview-plugin-vault/pkg/vault"
)

// AWSID is the ID of the issuer of AWS credentials.
const AWSID = "aws"

// The parameters of the AWS issuer, which are the values that Vault's AWS secrets engine takes of a request for credentials. They
// apply to the STS credentials of a role that assumes a role or federates a user: the access key of an IAM user has no life of its
// own to ask for, and no role to assume.
const (
	// ParamRoleARN is the role to assume, which a role of the engine that allows several needs to be told.
	ParamRoleARN = "role_arn"
	// ParamRoleSessionName names the session of an assumed role, as AWS shows it in the identity of the credentials.
	ParamRoleSessionName = "role_session_name"
)

const (
	// awsMinSTSTTL is the shortest life that STS gives credentials, and so the shortest that Vault can ask for.
	awsMinSTSTTL = 15 * time.Minute
	// The two paths of the engine that make credentials: an IAM user with an access key (a lease that Vault renews and revokes), and
	// STS credentials (Vault leases them too, but revoking the lease does not end them: AWS does).
	awsCreds = "creds"
	awsSTS   = "sts"

	maxARNBytes     = 512
	maxSessionBytes = 64
)

// aws issues the credentials of Vault's AWS secrets engine.
type aws struct {
	Deps
	profile Profile
}

// AWS is the issuer of AWS credentials (core.aws-credentials/v1) from the roles of Vault's AWS secrets engine: an IAM user and an
// access key for a role of that type (a lease, which can be renewed and revoked), and STS credentials for a role that assumes a role
// or federates a user (these end when AWS ends them, and nothing revokes them). It needs a host that negotiated the AWS credential type, so only the
// Standard and Extended profiles declare it (see All). The Standard profile's leases end of themselves, and a lease of an IAM user's
// key is not revoked in Vault when the host lets go of it.
func AWS(deps Deps, profile Profile) credential.Issuer {
	a := &aws{Deps: deps, profile: profile}
	issuer := credential.Issuer{
		ID: AWSID, Produces: credential.TypeAWSCredentials, Revocation: credential.Explicit,
		Title: "AWS credentials", Category: credential.CategoryCloud, Icon: "cloud",
		Description: "AWS access keys or temporary credentials, made by a role of a Vault AWS secrets engine.",
		Parameters:  []credential.Field{ttlParameter(), roleARNParameter(), roleSessionNameParameter()},
		Requires:    inputs(profile), Discover: a.discover, Issue: a.issue, Renew: a.renew, Revoke: a.revoke,
	}
	if profile == Standard {
		issuer.Parameters = []credential.Field{roleParameter("AWS"), roleARNParameter(), roleSessionNameParameter()}
		issuer.Revocation, issuer.Revoke = credential.TTLBound, nil
	}
	return issuer
}

func roleARNParameter() credential.Field {
	return credential.Field{
		Name: ParamRoleARN, Format: "aws-arn", Label: "Role ARN", Placeholder: "arn:aws:iam::123456789012:role/example",
		Help: "The AWS role to assume, for a Vault role that allows several.",
	}
}

func roleSessionNameParameter() credential.Field {
	return credential.Field{
		Name: ParamRoleSessionName, Format: "text", Label: "Session name", Placeholder: "omniview",
		Help: "Names the session of an assumed role in the identity that AWS shows. Letters, digits and _+=,.@- only.",
	}
}

// awsKey is a candidate key: the path that Vault serves the credentials of a role at, as the Kubernetes issuer's is.
type awsKey struct{ Mount, Kind, Role string }

func (k awsKey) String() string { return k.Mount + "/" + k.Kind + "/" + k.Role }

func parseAWSKey(text string) (awsKey, bool) {
	at, kind := -1, ""
	for _, candidate := range []string{awsCreds, awsSTS} {
		if i := strings.LastIndex(text, "/"+candidate+"/"); i > at {
			at, kind = i, candidate
		}
	}
	if at < 0 {
		return awsKey{}, false
	}
	k := awsKey{Mount: text[:at], Kind: kind, Role: text[at+len(kind)+2:]}
	if !vault.ValidMount(k.Mount) || !vault.ValidRole(k.Role) {
		return awsKey{}, false
	}
	return k, true
}

// awsRole is what the plugin knows of a role of the AWS engine.
type awsRole struct {
	// credentialType is iam_user, assumed_role or federation_token.
	credentialType string
	roleARNs       []string
	defaultTTL     time.Duration
}

func awsRoleOf(data map[string]any) *awsRole {
	r := &awsRole{}
	r.credentialType, _ = data["credential_type"].(string)
	if types, ok := data["credential_types"].([]any); ok && r.credentialType == "" && len(types) != 0 {
		r.credentialType, _ = types[0].(string)
	}
	if list, ok := data["role_arns"].([]any); ok {
		for _, item := range list {
			if arn, ok := item.(string); ok {
				r.roleARNs = append(r.roleARNs, arn)
			}
		}
	}
	r.defaultTTL = seconds(data["default_sts_ttl"])
	return r
}

// sts says whether the role makes STS credentials.
func (r *awsRole) sts() bool {
	return r != nil && (r.credentialType == "assumed_role" || r.credentialType == "federation_token")
}

func readAWSRoles(ctx context.Context, client *vault.Client, mount string, names []string) map[string]*awsRole {
	var (
		mu    sync.Mutex
		wg    sync.WaitGroup
		found = make(map[string]*awsRole, len(names))
		slots = make(chan struct{}, roleReaders)
	)
	for _, name := range names {
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			var r *awsRole
			if secret, err := client.Read(ctx, mount+"/roles/"+name); err == nil && secret != nil {
				r = awsRoleOf(secret.Data)
			}
			mu.Lock()
			found[name] = r
			mu.Unlock()
		}()
	}
	wg.Wait()
	return found
}

// discover lists the roles of the configured AWS mounts as candidates, as the Kubernetes issuer does; under the Standard profile it
// lists the mounts and does not ask Vault. None is configured by default.
func (a *aws) discover(ctx context.Context) ([]credential.Candidate, error) {
	s := a.Settings()
	if len(s.AWSMounts) == 0 {
		return nil, nil
	}
	if a.profile == Standard {
		return a.mounts(ctx, s), nil
	}
	client, err := a.Client(s)
	if err != nil {
		return nil, discovery(failure(ctx, nil, err))
	}
	var (
		candidates []credential.Candidate
		failed     error
		listed     int
	)
	for _, mount := range s.AWSMounts {
		found, err := a.candidates(ctx, client, mount)
		if err != nil {
			a.Log.Warnw(ctx, "the roles of a mount could not be listed", "mount", mount, "error", err.Error())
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
	slices.SortFunc(candidates, func(x, y credential.Candidate) int { return strings.Compare(x.Key, y.Key) })
	if len(candidates) > maxCandidates {
		a.Log.Warnw(ctx, "Vault has more roles than the host can be offered; the rest are left out", "offered", maxCandidates, "roles", len(candidates))
		candidates = candidates[:maxCandidates]
	}
	return candidates, nil
}

func (a *aws) candidates(ctx context.Context, client *vault.Client, mount string) ([]credential.Candidate, error) {
	if !vault.ValidMount(mount) {
		return nil, &vault.ConfigError{Reason: "a mount in the settings is not a path of a mount"}
	}
	names, err := client.List(ctx, mount+"/roles")
	if err != nil {
		return nil, err
	}
	slices.Sort(names)
	names = slices.Compact(names)
	details := readAWSRoles(ctx, client, mount, names)
	provenance := text(fmt.Sprintf("HashiCorp Vault at %s, AWS secrets engine %s/", client.Address(), mount), credentialLabelBytes)
	var out []credential.Candidate
	for _, name := range names {
		if !vault.ValidRole(name) {
			continue
		}
		r := details[name]
		offered := awsKey{Mount: mount, Kind: awsCreds, Role: name}
		if r.sts() {
			offered.Kind = awsSTS
		}
		if len(offered.String()) > maxKeyBytes {
			a.Log.Warnw(ctx, "a role has a name too long to be offered", "mount", mount)
			continue
		}
		out = append(out, credential.Candidate{Key: offered.String(), Metadata: credential.Metadata{
			Type: credential.TypeAWSCredentials, IdentityLabel: awsLabel(offered, r), Provenance: provenance, PrivilegeTier: nil, TargetClaims: nil,
		}})
	}
	return out, nil
}

func awsLabel(offered awsKey, r *awsRole) string {
	what := "access key of an IAM user"
	switch {
	case r == nil:
		what = "AWS credentials"
	case r.credentialType == "assumed_role" && len(r.roleARNs) == 1:
		what = "STS credentials for the role " + r.roleARNs[0]
	case r.credentialType == "assumed_role":
		what = "STS credentials for a role that is assumed"
	case r.credentialType == "federation_token":
		what = "STS credentials of a federated user"
	}
	return text(fmt.Sprintf("%s (%s): %s", offered.Role, offered.Mount, what), credentialLabelBytes)
}

// awsOptions are what a request for credentials asks beyond the role.
type awsOptions struct {
	ttl     time.Duration
	roleARN string
	session string
}

func awsOptionsOf(parameters map[string]string) (awsOptions, error) {
	var o awsOptions
	if value, ok := parameters[ParamTTL]; ok {
		ttl, err := duration(value)
		if err != nil {
			return awsOptions{}, credential.ErrInvalidParameters
		}
		o.ttl = ttl
	}
	if value, ok := parameters[ParamRoleARN]; ok {
		if !strings.HasPrefix(value, "arn:") || len(value) > maxARNBytes {
			return awsOptions{}, credential.ErrInvalidParameters
		}
		o.roleARN = value
	}
	if value, ok := parameters[ParamRoleSessionName]; ok {
		if len(value) < 2 || len(value) > maxSessionBytes || strings.Trim(value, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_+=,.@-") != "" {
			return awsOptions{}, credential.ErrInvalidParameters
		}
		o.session = value
	}
	return o, nil
}

func (a *aws) issue(ctx context.Context, in credential.IssueRequest) (credential.IssueResult, error) {
	started := a.Now()
	offered, err := a.requested(in)
	if err != nil {
		return nil, err // Not a candidate that this issuer offers, or a role that is not one.
	}
	opts, err := awsOptionsOf(in.Parameters)
	if err != nil {
		return nil, err
	}
	sess, err := a.connect(ctx, a.profile, in.Input)
	if err != nil {
		return nil, err
	}
	client, limit := sess.client, sess.limit(in.MaxTTL)

	var role *awsRole
	if secret, readErr := client.Read(ctx, offered.Mount+"/roles/"+offered.Role); readErr == nil && secret != nil {
		role = awsRoleOf(secret.Data)
	}
	if a.profile == Standard && role.sts() {
		offered.Kind = awsSTS // The role is the person's to name, so what it makes is only known now.
	}
	sts := offered.Kind == awsSTS || role.sts()
	body := map[string]any{}
	switch {
	case sts:
		wanted := opts.ttl
		if wanted == 0 && role != nil {
			wanted = role.defaultTTL
		}
		ttl, fits := asked(wanted, limit)
		if !fits || (ttl > 0 && ttl < awsMinSTSTTL) {
			if sess.shortens(in.MaxTTL) {
				a.Log.Warnw(ctx, "the Vault login ends too soon for STS credentials to be asked of it", "shortest", awsMinSTSTTL, "left", sess.life)
				return nil, sess.signIn()
			}
			a.Log.Warnw(ctx, "the lease cap of the host is shorter than STS credentials can be asked to last", "shortest", awsMinSTSTTL, "cap", in.MaxTTL)
			return nil, credential.ErrInvalidParameters
		}
		if ttl > 0 {
			body["ttl"] = int64(ttl / time.Second)
		}
		if opts.roleARN != "" {
			body["role_arn"] = opts.roleARN
		}
		if opts.session != "" {
			body["role_session_name"] = opts.session
		}
	case opts != (awsOptions{}):
		// The access key of an IAM user lasts as long as the engine's lease says, and assumes no role: nothing here applies to it.
		return nil, credential.ErrInvalidParameters
	}

	secret, err := client.Write(ctx, offered.String(), body)
	if err != nil {
		a.Log.Warnw(ctx, "Vault did not make AWS credentials", "mount", offered.Mount, "role", offered.Role, "error", err.Error())
		if badRequest(err) {
			if _, readErr := client.Read(ctx, offered.Mount+"/roles/"+offered.Role); notFound(readErr) {
				return nil, status.Error(codes.NotFound, "")
			}
		}
		return nil, sess.fail(ctx, err)
	}
	accessKey, _ := secret.Data["access_key"].(string)
	secretKey, _ := secret.Data["secret_key"].(string)
	session, _ := secret.Data["security_token"].(string)
	if accessKey == "" || secretKey == "" || secret.Duration <= 0 || (sts && session == "") {
		discardLease(ctx, a.Log, client, secret.LeaseID)
		a.Log.Warnw(ctx, "the answer of Vault holds no usable credentials", "mount", offered.Mount, "role", offered.Role)
		return nil, status.Error(codes.DataLoss, "")
	}
	if limit > 0 && secret.Duration > limit-capSlack {
		discardLease(ctx, a.Log, client, secret.LeaseID)
		a.Log.Warnw(ctx, "the credentials that Vault made last longer than the host allows: the lease of the engine (config/lease) has to be shorter",
			"mount", offered.Mount, "role", offered.Role, "lasts", secret.Duration, "cap", limit)
		if sess.shortens(in.MaxTTL) && !sts {
			return nil, sess.signIn() // The login ends before the key's lease would: Vault would revoke the key with the login.
		}
		if sts {
			return nil, status.Error(codes.DataLoss, "")
		}
		return nil, credential.ErrInvalidParameters
	}

	expires := expiry(started, secret.Duration)
	arn, _ := secret.Data["arn"].(string)
	a.Log.Infow(ctx, "issued AWS credentials", "lease", secret.LeaseID, "mount", offered.Mount, "role", offered.Role, "kind", offered.Kind,
		"arn", arn, "expires", expires, "renewable", secret.Renewable)
	return awsLease(accessKey, secretKey, session, secret, expires), nil
}

// mounts offers the AWS mounts of the settings as candidates, which is all that the Standard profile has to offer (see
// kubernetes.mounts): the role is a parameter of the request.
func (a *aws) mounts(ctx context.Context, s config.Settings) []credential.Candidate {
	var out []credential.Candidate
	for _, mount := range s.AWSMounts {
		if !vault.ValidMount(mount) {
			a.Log.Warnw(ctx, "a mount in the settings is not a path of a mount", "mount", mount)
			continue
		}
		out = append(out, credential.Candidate{Key: mount, Metadata: credential.Metadata{
			Type: credential.TypeAWSCredentials, IdentityLabel: text(fmt.Sprintf("AWS credentials (AWS secrets engine %s/)", mount), credentialLabelBytes),
			Provenance: text(fmt.Sprintf("HashiCorp Vault, AWS secrets engine %s/", mount), credentialLabelBytes), PrivilegeTier: nil, TargetClaims: nil,
		}})
	}
	slices.SortFunc(out, func(x, y credential.Candidate) int { return strings.Compare(x.Key, y.Key) })
	return slices.CompactFunc(out, func(x, y credential.Candidate) bool { return x.Key == y.Key })
}

// requested is the role that a request is for: under the Standard profile the candidate is the mount and the role is the
// parameter of that name, and under the Extended profile the candidate is the path of the role. A request for what this issuer
// did not offer is not found.
func (a *aws) requested(in credential.IssueRequest) (awsKey, error) {
	if a.profile != Standard {
		offered, ok := parseAWSKey(in.CandidateKey)
		if !ok {
			return awsKey{}, status.Error(codes.NotFound, "")
		}
		return offered, nil
	}
	if !vault.ValidMount(in.CandidateKey) {
		return awsKey{}, status.Error(codes.NotFound, "")
	}
	if role := in.Parameters[ParamRole]; vault.ValidRole(role) {
		return awsKey{Mount: in.CandidateKey, Kind: awsCreds, Role: role}, nil
	}
	return awsKey{}, credential.ErrInvalidParameters
}

// awsLease is the credential that the host is given for what Vault made. STS credentials (they hold a session token) have a lease in
// Vault too, but revoking it does not end them: AWS does. So the host is given nothing to revoke them by, and the lease ends with them.
func awsLease(accessKey, secretKey, session string, secret *vault.Secret, expires time.Time) credential.IssuedLease {
	var sessionToken []byte
	if session != "" {
		sessionToken = []byte(session)
	}
	issued := credential.Issued(credential.AWSCredentials([]byte(accessKey), []byte(secretKey), sessionToken), credential.Until(expires))
	issued.Renewable = secret.Renewable && secret.LeaseID != ""
	if secret.LeaseID != "" && session == "" {
		state := leaseState{Lease: secret.LeaseID, Ends: true} // Vault deletes the IAM user, and the key goes with it.
		if issued.Renewable {
			state.AccessKeyID, state.SecretAccessKey, state.SessionToken = accessKey, secretKey, session
		}
		issued.IssuerPrivateState = state.encode()
	}
	return issued
}

// renew extends the lease of an IAM user's access key. The key does not change.
func (a *aws) renew(ctx context.Context, op credential.LeaseOperation) (credential.IssueResult, error) {
	started := a.Now()
	state, err := decodeState(op.IssuerPrivateState)
	if err != nil || state.AccessKeyID == "" || state.SecretAccessKey == "" {
		return nil, status.Error(codes.FailedPrecondition, "") // The lease was not renewable when it was made: the host makes a new one.
	}
	sess, err := a.connect(ctx, a.profile, op.Input)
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
	secret, err := client.Renew(ctx, state.Lease, increment)
	if err != nil {
		a.Log.Warnw(ctx, "Vault did not renew a lease", "lease", state.Lease, "error", err.Error())
		if badRequest(err) || notFound(err) {
			return nil, status.Error(codes.FailedPrecondition, "") // It cannot be renewed (it is gone, or never could be): the host makes a new one.
		}
		return nil, sess.fail(ctx, err)
	}
	if secret.LeaseID != "" {
		state.Lease = secret.LeaseID
	}
	expires, renewable, err := renewedLife(ctx, a.Log, a.Now, started, state.Lease, secret, increment, limit)
	if err != nil {
		return nil, err
	}
	a.Log.Infow(ctx, "renewed a lease", "lease", state.Lease, "expires", expires, "renewable", renewable)
	return awsLease(state.AccessKeyID, state.SecretAccessKey, state.SessionToken, &vault.Secret{LeaseID: state.Lease, Renewable: renewable}, expires), nil
}

// revoke asks Vault to revoke the lease of an IAM user's access key, which deletes the user in AWS. STS credentials are given no state to
// revoke them by: revoking their lease in Vault would not end them, so all that can be said of them is that AWS does.
func (a *aws) revoke(ctx context.Context, op credential.LeaseOperation) (credential.Observation, error) {
	if len(op.IssuerPrivateState) == 0 {
		return credential.Observation{Outcome: credential.ObservationUnknown, ObservedAt: a.Now()}, nil
	}
	state, err := decodeState(op.IssuerPrivateState)
	if err != nil {
		return credential.Observation{}, status.Error(codes.FailedPrecondition, "")
	}
	if !state.Ends {
		return credential.Observation{Outcome: credential.ObservationUnknown, ObservedAt: a.Now()}, nil
	}
	client, err := a.Client(a.Settings())
	if err != nil {
		return credential.Observation{}, failure(ctx, nil, err)
	}
	if err = client.Revoke(ctx, state.Lease); err != nil {
		a.Log.Warnw(ctx, "Vault did not revoke a lease", "lease", state.Lease, "error", err.Error())
		return credential.Observation{}, failure(ctx, client, err)
	}
	a.Log.Infow(ctx, "revoked a lease", "lease", state.Lease)
	return credential.Observation{Outcome: credential.ObservationRevoked, ObservedAt: a.Now()}, nil
}

// discardLease revokes a lease that was made and will not be delivered, so that what Vault made for it does not stay until it expires.
// It is not stopped by the cancellation of the request, which is a likely reason for it.
func discardLease(ctx context.Context, log Logger, client *vault.Client, leaseID string) {
	if leaseID == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), discardTimeout)
	defer cancel()
	if err := client.Revoke(ctx, leaseID); err != nil {
		log.Warnw(ctx, "a lease that was not delivered could not be revoked; it ends when it expires", "lease", leaseID, "error", err.Error())
	}
}
