package issuer

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/omniviewdev/plugin-sdk/pkg/credential"

	"github.com/omniviewdev/omniview-plugin-vault/pkg/config"
	"github.com/omniviewdev/omniview-plugin-vault/pkg/vault"
)

// AWSID is the ID of the issuer of AWS credentials.
const AWSID = "aws"

// The parameters of the AWS issuer besides the role, which are the values that Vault's AWS secrets engine takes of a request for
// credentials. They apply to the STS credentials of a role that assumes a role or federates a user: the access key of an IAM user has
// no life of its own to ask for, and no role to assume.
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
}

// AWS is the issuer of AWS credentials (core.aws-credentials/v1) from the roles of Vault's AWS secrets engine: an IAM user and an
// access key for a role of that type (a lease, which can be renewed and revoked: revoking it deletes the user), and STS credentials
// for a role that assumes a role or federates a user (these end when AWS ends them, and nothing revokes them early). It needs a host
// that negotiated the AWS credential type, so only the Standard profile declares it (see All).
func AWS(deps Deps) credential.Issuer {
	a := &aws{Deps: deps}
	return credential.Issuer{
		ID: AWSID, Produces: credential.TypeAWSCredentials, Revocation: credential.Explicit,
		Title: "AWS credentials", Category: credential.CategoryCloud, Icon: "cloud",
		Description: "AWS access keys or temporary credentials, made by a role of a Vault AWS secrets engine.",
		Parameters:  []credential.Field{roleParameter("AWS"), roleARNParameter(), roleSessionNameParameter()},
		Requires:    inputs(Standard), Discover: a.discover, Issue: a.issue, Renew: a.renew, Revoke: deps.revoke,
	}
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

// awsKey is the path that Vault serves the credentials of a role at: an IAM user's access key at one path of the engine, and STS
// credentials at the other.
type awsKey struct{ Mount, Kind, Role string }

func (k awsKey) String() string { return k.Mount + "/" + k.Kind + "/" + k.Role }

// awsRole is what the plugin knows of a role of the AWS engine.
type awsRole struct {
	// credentialType is iam_user, assumed_role or federation_token.
	credentialType string
	defaultTTL     time.Duration
}

func awsRoleOf(data map[string]any) *awsRole {
	r := &awsRole{}
	r.credentialType, _ = data["credential_type"].(string)
	if types, ok := data["credential_types"].([]any); ok && r.credentialType == "" && len(types) != 0 {
		r.credentialType, _ = types[0].(string)
	}
	r.defaultTTL = seconds(data["default_sts_ttl"])
	return r
}

// sts says whether the role makes STS credentials.
func (r *awsRole) sts() bool {
	return r != nil && (r.credentialType == "assumed_role" || r.credentialType == "federation_token")
}

// discover offers the AWS mounts of the settings as candidates (see mounts). None is configured by default.
func (a *aws) discover(ctx context.Context) ([]credential.Candidate, error) {
	return a.mounts(ctx, a.Settings()), nil
}

// awsOptions are what a request for credentials asks beyond the role.
type awsOptions struct {
	roleARN string
	session string
}

func awsOptionsOf(parameters map[string]string) (awsOptions, error) {
	var o awsOptions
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
	sess, err := a.connect(ctx, Standard, in.Input)
	if err != nil {
		return nil, err
	}
	client, limit := sess.client, sess.limit(in.MaxTTL)

	var role *awsRole
	if secret, readErr := client.Read(ctx, offered.Mount+"/roles/"+offered.Role); readErr == nil && secret != nil {
		role = awsRoleOf(secret.Data)
	}
	sts := role.sts()
	if sts {
		offered.Kind = awsSTS // The role is the person's to name, so what it makes is only known now.
	}
	body := map[string]any{}
	switch {
	case sts:
		var wanted time.Duration
		if role != nil {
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
	state := stateOf(client, secret.LeaseID)
	if revocable(secret, session) && !state.handle().fits() {
		discardLease(ctx, a.Log, client, secret.LeaseID)
		a.Log.Warnw(ctx, "the mount, the role, the server and the namespace are too long to name the lease to the host in a revocation handle", "mount", offered.Mount, "role", offered.Role)
		return nil, credential.ErrInvalidParameters
	}
	a.Log.Infow(ctx, "issued AWS credentials", "lease", leaseRef(secret.LeaseID), "mount", offered.Mount, "role", offered.Role, "kind", offered.Kind,
		"arn", arn, "expires", expires, "renewable", secret.Renewable)
	return awsLease(accessKey, secretKey, session, secret, expires, state), nil
}

// mounts offers the AWS mounts of the settings as candidates, which is all that the Standard profile has to offer (see
// kubernetes.mounts): the role is a parameter of the request, so nothing is listed and Vault is not asked.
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

// requested is the role that a request is for: the candidate is the mount and the role is the parameter of that name. A request for
// what this issuer did not offer is not found.
func (a *aws) requested(in credential.IssueRequest) (awsKey, error) {
	if !vault.ValidMount(in.CandidateKey) {
		return awsKey{}, status.Error(codes.NotFound, "")
	}
	if role := in.Parameters[ParamRole]; vault.ValidRole(role) {
		return awsKey{Mount: in.CandidateKey, Kind: awsCreds, Role: role}, nil
	}
	return awsKey{}, credential.ErrInvalidParameters
}

// revocable says whether revoking the lease of what Vault made ends it. STS credentials (they hold a session token) have a lease in Vault
// too, but revoking it does not end them: AWS does. The key of an IAM user ends with its lease: Vault deletes the user. And what Vault made
// with no lease has none to be revoked by.
func revocable(secret *vault.Secret, session string) bool {
	return secret.LeaseID != "" && session == ""
}

// awsLease is the credential that the host is given for what Vault made, with the state to renew it by and how the lease is revoked: the
// revocation handle for the key of an IAM user, and for what is not revocable (see revocable) the statement that it is unrevocable, with no
// state: there is nothing to revoke it or to renew it by, and the lease ends with the credentials.
func awsLease(accessKey, secretKey, session string, secret *vault.Secret, expires time.Time, state leaseState) credential.IssuedLease {
	var sessionToken []byte
	if session != "" {
		sessionToken = []byte(session)
	}
	issued := credential.Issued(credential.AWSCredentials([]byte(accessKey), []byte(secretKey), sessionToken), credential.Until(expires))
	if !revocable(secret, session) {
		issued.Unrevocable = true
		return issued
	}
	state.AccessKeyID, state.SecretAccessKey = "", ""
	if secret.Renewable {
		state.AccessKeyID, state.SecretAccessKey = accessKey, secretKey // Renewing extends the lease; the key that it delivers is the same.
	}
	issued.Renewable = secret.Renewable
	issued.IssuerPrivateState = state.encode()
	issued.RevocationHandle = state.handle().encode() // The lease and its server: not the key that the state may hold.
	return issued
}

// renew extends the lease of an IAM user's access key. The key does not change.
func (a *aws) renew(ctx context.Context, op credential.LeaseOperation) (credential.IssueResult, error) {
	started := a.Now()
	state, err := decodeState(op.IssuerPrivateState)
	if err != nil || state.AccessKeyID == "" || state.SecretAccessKey == "" {
		return nil, status.Error(codes.FailedPrecondition, "") // The lease was not renewable when it was made: the host makes a new one.
	}
	sess, err := a.connect(ctx, Standard, op.Input)
	if err != nil {
		return nil, err
	}
	if !state.madeBy(sess.client) {
		// The login is for another Vault than the one that made the lease, which is not Vault's to renew there, and its ID is not sent
		// to a server that did not make it: the host makes a new one.
		a.Log.Warnw(ctx, "the login is for another Vault than the one that made the lease: the lease is not renewed", "lease", leaseRef(state.Lease))
		return nil, status.Error(codes.FailedPrecondition, "")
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
		a.Log.Warnw(ctx, "Vault did not renew a lease", "lease", leaseRef(state.Lease), "error", err.Error())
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
	a.Log.Infow(ctx, "renewed a lease", "lease", leaseRef(state.Lease), "expires", expires, "renewable", renewable)
	return awsLease(state.AccessKeyID, state.SecretAccessKey, "", &vault.Secret{LeaseID: state.Lease, Renewable: renewable}, expires, state), nil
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
		log.Warnw(ctx, "a lease that was not delivered could not be revoked; it ends when it expires", "lease", leaseRef(leaseID), "error", err.Error())
	}
}
