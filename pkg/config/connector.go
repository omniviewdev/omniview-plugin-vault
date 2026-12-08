package config

import (
	"crypto/sha256"
	"errors"
	"io/fs"
	"runtime"
	"strconv"
	"strings"
	"sync"

	"github.com/omniviewdev/omniview-plugin-vault/pkg/internal/safefile"
	"github.com/omniviewdev/omniview-plugin-vault/pkg/vault"
)

// ErrNoToken is the answer to a request for a client when the settings name no token that exists: no file, or an empty
// one, and no environment variable with a value. The plugin cannot sign in to Vault until a person gives it one.
var ErrNoToken = errors.New("config: there is no Vault token")

// maxTokenBytes bounds a token file: a Vault token is a few dozen bytes, and a file that is larger is not one.
const maxTokenBytes = 4 << 10

// Connector makes the client of the Vault server that the settings name. It reads the token and the certificate
// authorities each time it is asked and keeps the client while none of what went into it has changed, so that a token
// that is replaced (a file that something rewrites) or a file of authorities that is changed is used by the next request.
//
// The files that the settings name are read only when they are regular files, and no more than a limit of them is read: a
// name that leads to a pipe (which would make the read wait for good), or to a file that is endless or enormous, is refused.
type Connector struct {
	// Env reads an environment variable of the host's process.
	Env func(string) string
	// Warn says something that a person should know and that is not a failure. It is optional.
	Warn func(message string, keyValues ...any)

	mu     sync.Mutex
	client *vault.Client
	key    [sha256.Size]byte
	warned map[string]struct{}
}

// Client is the client for the settings as they are now.
func (c *Connector) Client(s Settings) (*vault.Client, error) {
	cfg := vault.Config{Address: s.Address, CACert: s.CACert, Namespace: s.VaultNamespace, Timeout: s.RequestTimeout}
	if cfg.Address == "" {
		if cfg.Address = strings.TrimSpace(c.Env("VAULT_ADDR")); cfg.Address == "" {
			cfg.Address = DefaultAddress
		}
	}
	if cfg.CACert == "" {
		cfg.CACert = strings.TrimSpace(c.Env("VAULT_CACERT"))
	}
	token, err := c.token(s)
	if err != nil {
		return nil, err
	}
	var authorities []byte
	if cfg.CACert != "" {
		// A file that cannot be read is an error of the client's making; its content goes into the key.
		authorities, _ = vault.ReadAuthorities(cfg.CACert)
	}
	key := fingerprint(cfg, token, authorities)

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.client != nil && c.key == key {
		return c.client, nil
	}
	client, err := vault.New(cfg, token)
	if err != nil {
		return nil, err
	}
	c.client, c.key = client, key
	return client, nil
}

// Login is the client for a login that the host gave the plugin: the address, the token and the namespace are the credential's, which is
// what a person stored and the host approved, and no setting changes the server that the token is sent to. What is the machine's and not
// the login's, the certificate authorities and the timeout, is still the settings'. The client is not kept: the token is the host's for
// one call, and a client that outlived it would hold it.
func (c *Connector) Login(s Settings, address, token, namespace string) (*vault.Client, error) {
	cfg := vault.Config{Address: address, CACert: s.CACert, Namespace: namespace, Timeout: s.RequestTimeout}
	if cfg.CACert == "" {
		cfg.CACert = strings.TrimSpace(c.Env("VAULT_CACERT"))
	}
	return vault.New(cfg, token)
}

// token is the token that the settings name: the content of the token file, or else the environment variable.
func (c *Connector) token(s Settings) (string, error) {
	if s.TokenFile != "" {
		content, perm, err := safefile.Read(s.TokenFile, maxTokenBytes)
		switch {
		case errors.Is(err, safefile.ErrTooLarge):
			return "", &vault.ConfigError{Reason: "the Vault token file is too large to hold a token"}
		case errors.Is(err, safefile.ErrNotRegular):
			return "", &vault.ConfigError{Reason: "the Vault token file is not a regular file"}
		case err != nil:
			return "", &vault.ConfigError{Reason: "the Vault token file cannot be read"}
		}
		c.warnIfOthersCanRead(s.TokenFile, perm)
		token := strings.TrimSpace(string(content))
		clear(content)
		if token == "" {
			return "", ErrNoToken
		}
		return token, nil
	}
	if s.TokenEnv == "" {
		return "", ErrNoToken
	}
	if token := strings.TrimSpace(c.Env(s.TokenEnv)); token != "" {
		return token, nil
	}
	return "", ErrNoToken
}

// warnIfOthersCanRead says, once for each file and mode, that the file that holds the token can be read by users other than its
// owner. The file is used all the same: it is the person's to protect, and the token is not shown.
func (c *Connector) warnIfOthersCanRead(path string, perm fs.FileMode) {
	// Windows reports a mode that says nothing of who can read a file.
	if c.Warn == nil || runtime.GOOS == "windows" || perm&0o077 == 0 {
		return
	}
	c.mu.Lock()
	label := path + " " + perm.String()
	_, told := c.warned[label]
	if !told {
		if c.warned == nil {
			c.warned = map[string]struct{}{}
		}
		c.warned[label] = struct{}{}
	}
	c.mu.Unlock()
	if !told {
		c.Warn("the Vault token file can be read by other users of this machine: make it readable by its owner only", "file", path, "mode", perm.String())
	}
}

// fingerprint identifies everything that a client is made from, without keeping the token or the authorities.
func fingerprint(cfg vault.Config, token string, authorities []byte) [sha256.Size]byte {
	hash := sha256.New()
	for _, part := range []string{cfg.Address, cfg.CACert, cfg.Namespace, strconv.FormatInt(int64(cfg.Timeout), 10), token, string(authorities)} {
		hash.Write([]byte(strconv.Itoa(len(part))))
		hash.Write([]byte{':'})
		hash.Write([]byte(part))
	}
	var key [sha256.Size]byte
	copy(key[:], hash.Sum(nil))
	return key
}
