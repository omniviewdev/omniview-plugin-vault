// Package vault is the plugin's client of a Vault server: the handful of requests that its issuers make, and
// the errors that they can end in.
//
// It uses the official client (github.com/hashicorp/vault/api) for the transport, the namespace header and the
// token header, and takes the address, the authorities, the token, the namespace and the timeout from the plugin's own
// configuration, never from the environment of the process: a VAULT_SKIP_VERIFY that happens to be set does not make it
// skip the verification of the server's certificate. (The official client still reads VAULT_HEADERS when it is made, and the
// transport still honours HTTPS_PROXY; neither can switch the verification off.) Nothing here logs, and nothing formats, a
// token or the secret of a response.
package vault

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/hashicorp/go-cleanhttp"
	"github.com/hashicorp/vault/api"

	"github.com/omniviewdev/omniview-plugin-vault/pkg/internal/safefile"
)

const (
	// DefaultTimeout bounds each request to Vault when the configuration names no other bound.
	DefaultTimeout = 15 * time.Second
	// MaxTimeout is the longest bound that a configuration may name for one request.
	MaxTimeout = 2 * time.Minute

	// maxResponseBytes bounds what a response is read to: Vault's answers to these requests are a few kilobytes.
	maxResponseBytes = 1 << 20
	// maxMessageBytes bounds the text of Vault's own error that is kept.
	maxMessageBytes = 256
)

// Config is where Vault is and how to trust it. The token is not part of it: it is given when a client is made.
type Config struct {
	// Address is the URL of the server: https://host:port, or http://host:port when host is a loopback address.
	// A token is never sent in the clear to a server that is not on the loopback interface.
	Address string
	// CACert is the path of a PEM file with the certificate authorities that sign the server's certificate. When it
	// is empty the system's authorities are used. The verification of the certificate is never switched off.
	CACert string
	// Namespace is the Vault namespace (Vault Enterprise and HCP Vault), or empty.
	Namespace string
	// Timeout bounds each request. Zero is DefaultTimeout.
	Timeout time.Duration
}

// Client makes requests to one Vault server with one token. It is safe for concurrent use.
type Client struct {
	api       *api.Client
	timeout   time.Duration
	server    string
	namespace string
}

// New makes a client for the server, which will send the token with each request. An empty token sends none (and the
// server then answers that it is denied).
func New(cfg Config, token string) (*Client, error) {
	address, err := checkedAddress(cfg.Address)
	if err != nil {
		return nil, err
	}
	timeout := cfg.Timeout
	switch {
	case timeout == 0:
		timeout = DefaultTimeout
	case timeout < 0 || timeout > MaxTimeout:
		return nil, &ConfigError{Reason: fmt.Sprintf("the request timeout must be between 1 second and %v", MaxTimeout)}
	}
	// The official client reads the VAULT_* variables of the process when it makes its default configuration, and refuses to be
	// made when one of them is not valid (a certificate file that is not there, a retry count that is not a number), though
	// nothing of them is used here. That is a fault of the environment, and it is said so.
	if defaults := api.DefaultConfig(); defaults.Error != nil {
		return nil, &ConfigError{Reason: "the Vault client refuses the VAULT_* environment variables of this process: " + defaults.Error.Error()}
	}
	roots, err := loadAuthorities(cfg.CACert)
	if err != nil {
		return nil, err
	}
	transport := cleanhttp.DefaultPooledTransport()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}
	// A redirect is an answer that this client does not follow (neither does the Vault client, which would otherwise resend the
	// token to the address that the answer names): a standby server that points to the active one is a failure to reach Vault.
	httpClient := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	// MaxRetries is zero: the client does not repeat a request that failed with a 5xx. The requests that make a lease are
	// not safe to repeat, and the host that asked for them decides whether to ask again.
	client, err := api.NewClient(&api.Config{Address: address, HttpClient: httpClient, Timeout: timeout, MaxRetries: 0, DisableRedirects: true})
	if err != nil {
		return nil, &ConfigError{Reason: "the Vault client could not be made from the configuration"}
	}
	// The client reads VAULT_TOKEN and VAULT_NAMESPACE when it is made. Only what this plugin was configured with counts.
	if token != "" {
		client.SetToken(token)
	} else {
		client.ClearToken()
	}
	if cfg.Namespace != "" {
		client.SetNamespace(cfg.Namespace)
	} else {
		client.ClearNamespace()
	}
	server, err := CanonicalAddress(address)
	if err != nil {
		return nil, err
	}
	return &Client{api: client, timeout: timeout, server: server, namespace: strings.Trim(cfg.Namespace, "/")}, nil
}

// Address is the server the client is for, as it was configured.
func (c *Client) Address() string { return c.api.Address() }

// Server is the server the client is for, as CanonicalAddress writes it: what two clients of one server have in common, whichever way
// each was given the address.
func (c *Client) Server() string { return c.server }

// Namespace is the Vault namespace that the client works in, without the slashes around it, or empty for the root namespace. What a
// client makes is made in its namespace, so it is kept with the server (Server) as the place where a lease was made.
func (c *Client) Namespace() string { return c.namespace }

// CanonicalAddress is the address of a server in the one form that its spellings share: the scheme and the host in lower case, no
// port when it is the scheme's own (443 for https, 80 for http) and no slash at the end. It refuses what New refuses. A lease that a
// server made is that server's to end, so what is kept of it is where it was made, and a login is for that server only when its
// address comes to the same.
func CanonicalAddress(raw string) (string, error) {
	address, err := checkedAddress(raw)
	if err != nil {
		return "", err
	}
	u, err := url.Parse(address)
	if err != nil {
		return "", &ConfigError{Reason: "the Vault address must be a URL of the form https://host:port"} // It was parsed a moment ago.
	}
	host, port := strings.ToLower(u.Hostname()), u.Port()
	if (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
		port = ""
	}
	if port != "" {
		return u.Scheme + "://" + net.JoinHostPort(host, port), nil
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]" // An IPv6 address.
	}
	return u.Scheme + "://" + host, nil
}

func checkedAddress(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", &ConfigError{Reason: "the Vault address must be a URL of the form https://host:port"}
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !loopback(u.Hostname()) {
			return "", &ConfigError{Reason: "a Vault address that is not on the loopback interface must use https: the token is not sent in the clear"}
		}
	default:
		return "", &ConfigError{Reason: "the Vault address must start with https:// (or http:// for a loopback address)"}
	}
	return strings.TrimSuffix(u.String(), "/"), nil
}

func loopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}

// MaxAuthorityFileBytes bounds a file of certificate authorities: the bundle of a system's roots is a fifth of it.
const MaxAuthorityFileBytes = 1 << 20

// ReadAuthorities reads the PEM file that names the authorities to trust. It is read only if it is a regular file and no longer
// than MaxAuthorityFileBytes: the name comes from a setting, and what it leads to is not trusted.
func ReadAuthorities(path string) ([]byte, error) {
	content, _, err := safefile.Read(path, MaxAuthorityFileBytes)
	return content, err
}

// loadAuthorities reads the PEM file that names the authorities to trust, or returns nil to use the system's.
func loadAuthorities(path string) (*x509.CertPool, error) {
	if path == "" {
		return nil, nil
	}
	pem, err := ReadAuthorities(path)
	if err != nil {
		return nil, &ConfigError{Reason: "the certificate authority file of Vault cannot be read (it must be a regular file of at most 1 MiB)"}
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, &ConfigError{Reason: "the certificate authority file of Vault holds no certificate"}
	}
	return pool, nil
}

// Secret is the answer of Vault to a request that makes or finds a secret: the lease that it comes with, if any, and
// its data. The data of a secret is never shown by formatting it.
type Secret struct {
	// LeaseID is the lease of the secret, or empty when it has none.
	LeaseID string
	// Duration is how long the lease lasts, from when Vault made it.
	Duration time.Duration
	// Renewable says whether the lease can be renewed.
	Renewable bool
	// Warnings are what Vault said of the request, which is not a failure.
	Warnings []string
	// Data is what the secret holds. Numbers are json.Number.
	Data map[string]any
}

// Format shows the lease and not the data, whatever verb formats the secret.
func (s Secret) Format(f fmt.State, _ rune) {
	_, _ = fmt.Fprintf(f, "vault.Secret{lease: %q, duration: %v, renewable: %t, data: [REDACTED]}", s.LeaseID, s.Duration, s.Renewable)
}

type body struct {
	LeaseID       string          `json:"lease_id"`
	LeaseDuration json.Number     `json:"lease_duration"`
	Renewable     bool            `json:"renewable"`
	Data          json.RawMessage `json:"data"`
	Warnings      []string        `json:"warnings"`
}

// Read reads the path, which is the path of the API without its /v1/ prefix. A path that holds nothing is an *Error with
// status 404.
func (c *Client) Read(ctx context.Context, path string) (*Secret, error) {
	return c.do(ctx, http.MethodGet, path, nil, nil)
}

// Write writes the body to the path and returns what Vault answers.
func (c *Client) Write(ctx context.Context, path string, data map[string]any) (*Secret, error) {
	return c.do(ctx, http.MethodPut, path, nil, data)
}

// List lists the keys under the path. It is an empty list for a path that holds none, and an *Error with status 404 for a
// path that no mount serves.
func (c *Client) List(ctx context.Context, path string) ([]string, error) {
	secret, err := c.do(ctx, http.MethodGet, path, map[string]string{"list": "true"}, nil)
	var failure *Error
	if errors.As(err, &failure) && failure.Status == http.StatusNotFound && len(failure.Messages) == 0 {
		return nil, nil // Vault answers a list that has no keys with a 404 that says nothing.
	}
	if err != nil {
		return nil, err
	}
	keys, _ := secret.Data["keys"].([]any)
	names := make([]string, 0, len(keys))
	for _, key := range keys {
		if name, ok := key.(string); ok {
			names = append(names, name)
		}
	}
	return names, nil
}

// Renew asks for the lease to be extended by about increment. Vault grants no more than the lease's own limit. A lease that
// cannot be renewed is an *Error with status 400. The lease's ID is not in the text of the error (see withoutLease).
func (c *Client) Renew(ctx context.Context, leaseID string, increment time.Duration) (*Secret, error) {
	request := map[string]any{"lease_id": leaseID}
	if increment > 0 {
		request["increment"] = int64(increment / time.Second)
	}
	secret, err := c.do(ctx, http.MethodPut, "sys/leases/renew", nil, request)
	return secret, withoutLease(err, leaseID)
}

// Revoke revokes the lease and returns when Vault has finished: the secret engine has deleted what it made. Revoking a lease
// that is gone is not an error, as Vault answers it. A revocation that Vault could not carry out is a *RevokeError. The lease's ID
// is not in the text of an error (see withoutLease).
func (c *Client) Revoke(ctx context.Context, leaseID string) error {
	_, err := c.do(ctx, http.MethodPut, "sys/leases/revoke", nil, map[string]any{"lease_id": leaseID, "sync": true})
	err = withoutLease(err, leaseID)
	var refused *Error
	if errors.As(err, &refused) && refused.Status == http.StatusBadRequest {
		return &RevokeError{cause: refused}
	}
	return err
}

// TokenValid says whether Vault accepts the client's token, and is false only when Vault says that it does not know it: it never made
// it, or the token has expired or been revoked (see Error.UnknownToken). It asks for the token's own lookup, which Vault's default policy
// allows. A token made without the default policy (`vault token create -no-default-policy`) may not look itself up unless its own policy
// says so, and Vault refuses the lookup as it refuses any request that a policy does not allow, with a 403 that does not call the token
// invalid: that is a token that Vault knows, so it is told as one that is accepted, and the refusal of a request that it made is a
// grant for a person to give and not a sign-in.
func (c *Client) TokenValid(ctx context.Context) (bool, error) {
	_, err := c.do(ctx, http.MethodGet, "auth/token/lookup-self", nil, nil)
	var failure *Error
	switch {
	case err == nil:
		return true, nil
	case errors.As(err, &failure) && failure.UnknownToken():
		return false, nil
	case errors.As(err, &failure) && failure.Status == http.StatusForbidden:
		return true, nil
	default:
		return false, err
	}
}

// TokenLife is how long Vault says that the client's token has to live, and zero for a token that does not end (a root token). A token
// that Vault does not accept, or whose policies do not let it look itself up (see TokenValid), is an *Error with status 403. Vault revokes
// what a token made when the token ends, so a lease cannot be relied on for longer than this.
func (c *Client) TokenLife(ctx context.Context) (time.Duration, error) {
	secret, err := c.Read(ctx, "auth/token/lookup-self")
	if err != nil {
		return 0, err
	}
	ttl, ok := secret.Data["ttl"].(json.Number)
	if !ok {
		return 0, &AnswerError{Reason: "the lookup of the token says nothing of how long it lives"}
	}
	seconds, err := ttl.Int64()
	if err != nil || seconds < 0 {
		return 0, &AnswerError{Reason: "the time that the token lives is not a number of seconds"}
	}
	return time.Duration(seconds) * time.Second, nil
}

func (c *Client) do(ctx context.Context, method, path string, query map[string]string, data map[string]any) (*Secret, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	request := c.api.NewRequest(method, "/v1/"+path)
	for name, value := range query {
		request.Params.Set(name, value)
	}
	if data != nil {
		if err := request.SetJSONBody(data); err != nil {
			return nil, err
		}
	}
	response, err := c.api.RawRequestWithContext(ctx, request)
	if response != nil {
		defer response.Body.Close()
	}
	if err != nil {
		var refused *api.ResponseError
		if errors.As(err, &refused) {
			return nil, &Error{Status: refused.StatusCode, Messages: briefly(refused.Errors)}
		}
		return nil, &TransportError{err: err}
	}
	if response.StatusCode >= http.StatusMultipleChoices {
		return nil, &Error{Status: response.StatusCode} // A redirect: a standby server that points to the active one. It is not followed.
	}
	if response.StatusCode == http.StatusNoContent {
		return &Secret{}, nil
	}
	var answer body
	decoder := json.NewDecoder(io.LimitReader(response.Body, maxResponseBytes))
	decoder.UseNumber()
	if err = decoder.Decode(&answer); err != nil {
		if errors.Is(err, io.EOF) {
			return &Secret{}, nil
		}
		return nil, &AnswerError{Reason: "the answer of Vault is not JSON"}
	}
	secret := &Secret{LeaseID: answer.LeaseID, Renewable: answer.Renewable, Warnings: answer.Warnings}
	if answer.LeaseDuration != "" {
		seconds, convErr := answer.LeaseDuration.Int64()
		if convErr != nil || seconds < 0 {
			return nil, &AnswerError{Reason: "the lease duration in the answer of Vault is not a number of seconds"}
		}
		secret.Duration = time.Duration(seconds) * time.Second
	}
	if len(answer.Data) != 0 && string(answer.Data) != "null" {
		dataDecoder := json.NewDecoder(strings.NewReader(string(answer.Data)))
		dataDecoder.UseNumber()
		if err = dataDecoder.Decode(&secret.Data); err != nil {
			return nil, &AnswerError{Reason: "the data in the answer of Vault is not an object"}
		}
	}
	return secret, nil
}

// briefly keeps the first lines of Vault's error text, each cut short: the text is Vault's own and is for a person.
func briefly(messages []string) []string {
	kept := make([]string, 0, len(messages))
	for _, message := range messages {
		message = strings.TrimSpace(message)
		if message == "" {
			continue
		}
		if len(message) > maxMessageBytes {
			message = message[:maxMessageBytes]
		}
		kept = append(kept, message)
		if len(kept) == 3 {
			break
		}
	}
	return kept
}

// withoutLease takes the ID of the lease out of the text of Vault's failure. The ID is a secret of the lease, as its token is, and Vault
// names it in some of its failures (it cannot read the lease's entry from its storage: "failed to read lease entry <id>"), which the
// plugin logs.
func withoutLease(err error, leaseID string) error {
	var refused *Error
	if leaseID != "" && errors.As(err, &refused) {
		for i, message := range refused.Messages {
			refused.Messages[i] = strings.ReplaceAll(message, leaseID, "[lease]")
		}
	}
	return err
}

// Error is Vault's refusal or failure to do what was asked: the status of its answer and the errors that it gave.
type Error struct {
	// Status is the HTTP status code.
	Status int
	// Messages is Vault's own text, shortened. It is for a log or a person and not for a program to match, with one exception, which is
	// UnknownToken: the plugin reads whether Vault calls the token invalid, and nothing else of what Vault says.
	Messages []string
}

func (e *Error) Error() string {
	if len(e.Messages) == 0 {
		return fmt.Sprintf("vault: HTTP %d", e.Status)
	}
	return fmt.Sprintf("vault: HTTP %d: %s", e.Status, strings.Join(e.Messages, "; "))
}

// UnknownToken says whether the answer is Vault saying that it does not know the token: the token never was one of Vault's, or it has
// expired or been revoked. Vault answers 403 for that and for a policy that does not allow the request, and tells them apart only in its
// text: an unknown token is refused with "permission denied" and "invalid token", where a policy refuses with "permission denied" alone
// (Vault 1.21 answers so for a token that was never made, one that has expired and one that was revoked). A 403 that does not say so is
// a token that Vault knows, whatever else the answer says or lacks: that errs toward asking a person for access, which leaves the login
// as it is, and not toward telling a person to sign in again, which marks the login as one that has to be replaced.
func (e *Error) UnknownToken() bool {
	if e.Status != http.StatusForbidden {
		return false
	}
	for _, message := range e.Messages {
		if strings.Contains(message, "invalid token") {
			return true
		}
	}
	return false
}

// RevokeError is Vault saying that it could not revoke a lease. Vault's handler of a synchronous revocation answers every failure of it
// with the status of an invalid request (HTTP 400), whatever failed: that its secrets engine could not delete what it made (the cloud or
// the cluster cannot be reached or refuses, or what the engine made is no longer there, which the AWS engine does not take for done), or
// that its own storage failed. Its text says which. The request is never what Vault refuses, since the lease ID is one that Vault gave and
// Vault answers success for a lease that it does not know. So the status says nothing of whose fault the failure is, the lease is still
// Vault's to end (Vault keeps it), and revoking it again works once what failed has been put right.
type RevokeError struct{ cause *Error }

func (e *RevokeError) Error() string { return e.cause.Error() }

// Unwrap gives Vault's answer.
func (e *RevokeError) Unwrap() error { return e.cause }

// TransportError is a request that did not get an answer: the server cannot be reached or did not answer in time, or its
// certificate is not trusted.
type TransportError struct{ err error }

func (e *TransportError) Error() string { return "vault: " + e.err.Error() }

// Unwrap lets errors.Is find the cancellation or the deadline that ended the request.
func (e *TransportError) Unwrap() error { return e.err }

// Timeout says whether the request ended because it ran out of time.
func (e *TransportError) Timeout() bool {
	var network net.Error
	return errors.Is(e.err, context.DeadlineExceeded) || (errors.As(e.err, &network) && network.Timeout())
}

// AnswerError is an answer that was received and cannot be used: it is not what Vault says.
type AnswerError struct{ Reason string }

func (e *AnswerError) Error() string { return "vault: " + e.Reason }

// ConfigError is a configuration that cannot be used to reach Vault.
type ConfigError struct{ Reason string }

func (e *ConfigError) Error() string { return "vault: " + e.Reason }
