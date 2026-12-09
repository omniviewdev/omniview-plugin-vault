package vaulttest

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
)

// AWSRole is a role of the AWS secrets engine, with the fields of it that Vault answers.
type AWSRole struct {
	// CredentialType is iam_user, assumed_role or federation_token.
	CredentialType string
	RoleARNs       []string
	DefaultSTSTTL  time.Duration
	MaxSTSTTL      time.Duration
}

// AWSIssued is what the AWS engine made: the credentials, so that a test can compare them with what a consumer was given.
type AWSIssued struct {
	Kind         string
	Role         string
	AccessKey    string
	SecretKey    string
	SessionToken string
	ARN          string
	TTL          time.Duration
}

type awsEngine struct {
	roles    map[string]AWSRole
	leaseTTL time.Duration
	leaseMax time.Duration
}

// AWSLeaseMax limits how long the lease of an IAM user's access key can be extended, from the moment that it is made, as the real
// engine's config/lease lease_max does; zero takes the limit away.
func (s *Server) AWSLeaseMax(mount string, leaseMax time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.aws[mount].leaseMax = leaseMax
}

// MountAWS attaches an AWS secrets engine at the mount. The leases of the access keys of its IAM users last leaseTTL, which the real
// engine takes from its config/lease.
func (s *Server) MountAWS(mount string, leaseTTL time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.aws == nil {
		s.aws = map[string]*awsEngine{}
	}
	s.aws[mount] = &awsEngine{roles: map[string]AWSRole{}, leaseTTL: leaseTTL}
}

// SetAWSRole makes or replaces a role of the AWS engine at the mount.
func (s *Server) SetAWSRole(mount, name string, role AWSRole) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.aws[mount].roles[name] = role
}

// DeleteAWSRole removes a role of the AWS engine.
func (s *Server) DeleteAWSRole(mount, name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.aws[mount].roles, name)
}

// AWSIssued are the credentials that the AWS engines made, oldest first.
func (s *Server) AWSIssued() []AWSIssued {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.awsIssued)
}

// awsRoute answers a request to an AWS engine, and says whether the path was one of an engine's. It is called with the lock held.
func (s *Server) awsRoute(w http.ResponseWriter, r *http.Request, path string, body map[string]any) bool {
	for mount, e := range s.aws {
		rest, ok := strings.CutPrefix(path, mount+"/")
		if !ok {
			continue
		}
		switch {
		case rest == "roles" && r.Method == http.MethodGet && r.URL.Query().Get("list") == "true":
			names := make([]string, 0, len(e.roles))
			for name := range e.roles {
				names = append(names, name)
			}
			slices.Sort(names)
			if len(names) == 0 {
				respondErrors(w, http.StatusNotFound)
				return true
			}
			respond(w, http.StatusOK, map[string]any{"data": map[string]any{"keys": names}})
		case strings.HasPrefix(rest, "roles/") && r.Method == http.MethodGet:
			role, found := e.roles[strings.TrimPrefix(rest, "roles/")]
			if !found {
				respondErrors(w, http.StatusNotFound)
				return true
			}
			arns := role.RoleARNs
			if arns == nil {
				arns = []string{}
			}
			respond(w, http.StatusOK, map[string]any{"data": map[string]any{
				"credential_type": role.CredentialType, "role_arns": arns, "default_sts_ttl": int64(role.DefaultSTSTTL / time.Second),
				"max_sts_ttl": int64(role.MaxSTSTTL / time.Second), "policy_arns": []string{}, "iam_groups": []string{},
			}})
		case (strings.HasPrefix(rest, "creds/") || strings.HasPrefix(rest, "sts/")) && (r.Method == http.MethodPut || r.Method == http.MethodPost):
			kind, name, _ := strings.Cut(rest, "/")
			s.awsCredentials(w, mount, e, kind, name, body)
		default:
			respondErrors(w, http.StatusNotFound, fmt.Sprintf("unsupported path %q", path))
		}
		return true
	}
	return false
}

func (s *Server) awsCredentials(w http.ResponseWriter, mount string, e *awsEngine, kind, name string, body map[string]any) {
	role, ok := e.roles[name]
	if !ok {
		respondErrors(w, http.StatusBadRequest, fmt.Sprintf("Role '%s' not found", name))
		return
	}
	s.sequence++
	if role.CredentialType == "iam_user" && kind == "creds" {
		ttl := e.leaseTTL
		lease := &Lease{
			ID: fmt.Sprintf("%s/creds/%s/%s", mount, name, randomText(18)), Mount: mount, Role: name, Token: "AKIA" + randomText(16), Renewable: true,
		}
		if e.leaseMax > 0 {
			lease.Ends = s.now().Add(e.leaseMax)
			ttl = min(ttl, e.leaseMax)
		}
		lease.Expires = s.now().Add(ttl)
		s.leases[lease.ID] = lease
		s.order = append(s.order, lease.ID)
		secretKey := randomText(40)
		s.awsIssued = append(s.awsIssued, AWSIssued{Kind: kind, Role: name, AccessKey: lease.Token, SecretKey: secretKey, TTL: ttl})
		respond(w, http.StatusOK, map[string]any{
			"lease_id": lease.ID, "renewable": true, "lease_duration": int64(ttl / time.Second),
			"data": map[string]any{"access_key": lease.Token, "secret_key": secretKey, "security_token": nil},
		})
		return
	}
	if role.CredentialType == "iam_user" {
		respondErrors(w, http.StatusBadRequest, "role is of the type iam_user, which has no STS credentials")
		return
	}
	arn, _ := body["role_arn"].(string)
	if role.CredentialType == "assumed_role" {
		switch {
		case arn == "" && len(role.RoleARNs) != 1:
			respondErrors(w, http.StatusBadRequest, "role_arn is required: the role allows more than one")
			return
		case arn == "":
			arn = role.RoleARNs[0]
		case !slices.Contains(role.RoleARNs, arn):
			respondErrors(w, http.StatusBadRequest, "role_arn is not one of the role's role_arns")
			return
		}
	}
	ttl := seconds(body["ttl"])
	if ttl == 0 {
		ttl = role.DefaultSTSTTL
	}
	if ttl == 0 {
		ttl = time.Hour
	}
	if role.MaxSTSTTL > 0 && ttl > role.MaxSTSTTL {
		ttl = role.MaxSTSTTL
	}
	if ttl < 15*time.Minute {
		respondErrors(w, http.StatusInternalServerError, fmt.Sprintf("1 error occurred:\n\t* ValidationError: Value '%d' at 'durationSeconds' failed to satisfy constraint: Member must have value greater than or equal to 900\n\n", int64(ttl/time.Second)))
		return
	}
	if s.grantDuration > 0 {
		ttl = s.grantDuration
	}
	session, _ := body["role_session_name"].(string)
	if session == "" {
		session = "vault-session"
	}
	assumed := fmt.Sprintf("arn:aws:sts::123456789012:assumed-role/%s/%s", arn[strings.LastIndex(arn, "/")+1:], session)
	if role.CredentialType == "federation_token" {
		assumed = "arn:aws:sts::123456789012:federated-user/" + session
	}
	issued := AWSIssued{
		Kind: kind, Role: name, AccessKey: "ASIA" + randomText(16), SecretKey: randomText(40), SessionToken: "FwoG" + randomText(120), ARN: assumed, TTL: ttl,
	}
	s.awsIssued = append(s.awsIssued, issued)
	// The real engine leases STS credentials too: the lease ends with them, and revoking it does not end them.
	lease := &Lease{ID: fmt.Sprintf("%s/sts/%s/%s", mount, name, randomText(18)), Mount: mount, Role: name, Token: issued.AccessKey, Expires: s.now().Add(ttl)}
	s.leases[lease.ID] = lease
	s.order = append(s.order, lease.ID)
	respond(w, http.StatusOK, map[string]any{
		"lease_id": lease.ID, "renewable": false, "lease_duration": int64(ttl / time.Second),
		"data": map[string]any{"access_key": issued.AccessKey, "secret_key": issued.SecretKey, "security_token": issued.SessionToken, "ttl": int64(ttl / time.Second), "arn": assumed},
	})
}
