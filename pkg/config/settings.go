// Package config holds what the plugin is configured with: the settings that name the Vault server and where to find a
// token for it, and the making of a client from them.
//
// The settings are a development form of the plugin's own login to Vault. They name an address, an optional certificate
// authority and where a token is read from (a file, or an environment variable of the host's process); they never hold
// the token. A later release has the host give the plugin a credential for Vault, and these settings go away.
package config

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/omniviewdev/plugin-sdk/pkg/credential"
	"github.com/omniviewdev/plugin-sdk/settings"

	"github.com/omniviewdev/omniview-plugin-vault/pkg/vault"
)

// The IDs of the settings.
const (
	SettingAddress             = "address"
	SettingCACert              = "ca_file"
	SettingTokenFile           = "token_file"
	SettingTokenEnv            = "token_env"
	SettingVaultNamespace      = "vault_namespace"
	SettingMounts              = "mounts"
	SettingAWSMounts           = "aws_mounts"
	SettingKubernetesAudience  = "kubernetes_audience"
	SettingKubernetesNamespace = "kubernetes_namespace"
	SettingRequestTimeout      = "request_timeout"
)

const (
	// DefaultAddress is where Vault is when neither a setting nor VAULT_ADDR says.
	DefaultAddress = "https://127.0.0.1:8200"
	// DefaultTokenEnv is the environment variable that a token is read from when no token file is named.
	DefaultTokenEnv = "VAULT_TOKEN"
	// DefaultMount is where Vault mounts the Kubernetes secrets engine unless it was told another path.
	DefaultMount = "kubernetes"
	// DefaultKubernetesNamespace is the namespace that a service account is made in when nothing else decides it.
	DefaultKubernetesNamespace = "default"
	minTimeout                 = 1
	maxTimeout                 = 120
)

// Settings is what the plugin's settings say at one moment.
type Settings struct {
	// Address is the Vault server, or empty for VAULT_ADDR and then DefaultAddress.
	Address string
	// CACert is the file of certificate authorities to trust, or empty for VAULT_CACERT and then the system's.
	CACert string
	// TokenFile is a file that holds the token, or empty to read it from the environment.
	TokenFile string
	// TokenEnv names the environment variable that holds the token when there is no token file.
	TokenEnv string
	// VaultNamespace is the Vault namespace (Vault Enterprise and HCP Vault), or empty.
	VaultNamespace string
	// Mounts are the paths where Kubernetes secrets engines are mounted: the roles of each are offered.
	Mounts []string
	// AWSMounts are the paths where AWS secrets engines are mounted: the roles of each are offered as AWS credentials. None by default.
	AWSMounts []string
	// KubernetesAudience is, for the mounts that have an entry, the origin at which the connections to the cluster of the mount's engine
	// reach it, which is attested to the host as the audience of the tokens instead of the address that the engine itself uses. A mount
	// with the zero claim has an entry that attests nothing.
	KubernetesAudience map[string]credential.Claim
	// KubernetesNamespace is the namespace of the Kubernetes cluster that service accounts are made in when a role allows
	// more than one and the request names none.
	KubernetesNamespace string
	// RequestTimeout bounds each request to Vault.
	RequestTimeout time.Duration
}

// Defaults are the values that the settings have until a person changes them.
func Defaults() Settings {
	return Settings{
		TokenEnv: DefaultTokenEnv, Mounts: []string{DefaultMount}, KubernetesNamespace: DefaultKubernetesNamespace,
		RequestTimeout: vault.DefaultTimeout,
	}
}

var (
	envName   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	dnsLabel  = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
	okResult  = settings.ValidationResult{Valid: true, Code: "valid", Message: "Value is valid."}
	badResult = func(code, message string) settings.ValidationResult {
		return settings.ValidationResult{Valid: false, Code: code, Message: message}
	}
)

// ValidNamespace says whether the text is a Kubernetes namespace name (a DNS label of at most 63 characters).
func ValidNamespace(name string) bool { return len(name) <= 63 && dnsLabel.MatchString(name) }

const (
	groupServer      = "server"
	groupEngines     = "engines"
	groupKubernetes  = "kubernetes"
	groupDevelopment = "development"
)

var (
	no         = false
	minSeconds = float64(minTimeout)
	maxSeconds = float64(maxTimeout)
)

// Pages are the plugin's settings page, for the SDK: one page whose settings are grouped by what they configure.
func Pages() []settings.Category {
	page := settings.NewCategory("plugin", "Vault", Declarations()...)
	page.Description = "Where Vault is, which secrets engines to use, and how the plugin signs in."
	page.Groups = []settings.Group{
		{ID: groupServer, Label: "Server", Description: "The Vault server the plugin talks to."},
		{ID: groupEngines, Label: "Secrets engines", Description: "Where Vault mounts the engines that the plugin makes credentials from."},
		{ID: groupKubernetes, Label: "Kubernetes", Description: "How tokens from the Kubernetes secrets engine are tied to clusters."},
		{ID: groupDevelopment, Label: "Development", Description: "Sign-in for development, until the host gives the plugin a credential for Vault."},
	}
	for i := range page.Groups {
		page.Groups[i].Order = int32(i + 1)
	}
	return []settings.Category{page}
}

// Declarations are the plugin's settings, for the SDK.
func Declarations() []settings.Setting {
	return []settings.Setting{
		{
			ID: SettingAddress, Label: "Address", Group: groupServer, Placeholder: DefaultAddress, Display: settings.DisplayMono, Keywords: []string{"url", "host"},
			Description: "The URL of the Vault server, such as https://vault.example.com:8200. When it is empty the plugin uses the VAULT_ADDR environment variable of Omniview, and then " + DefaultAddress + ". A server that is not on the loopback interface must use https.",
			Type:        settings.Text, Default: "",
			Validator: func(value any) settings.ValidationResult {
				text, _ := value.(string)
				text = strings.TrimSpace(text)
				if text == "" {
					return okResult
				}
				if err := vault.CheckAddress(text); err != nil {
					return badResult("invalid_address", err.Error())
				}
				return okResult
			},
		},
		{
			ID: SettingCACert, Label: "Certificate authority file", Group: groupServer, Keywords: []string{"tls", "ca", "pem"},
			Description: "A PEM file with the certificate authorities that sign the certificate of the Vault server. When it is empty the plugin uses the VAULT_CACERT environment variable of Omniview, and then the system's authorities. The certificate is always verified.",
			Type:        settings.Text, Default: "",
			FileSelection: &settings.SettingFileSelection{Enabled: true, AllowFolders: false, Multiple: false, Extensions: []string{"pem", "crt", "cer"}},
		},
		{
			ID: SettingTokenFile, Label: "Token file", Group: groupDevelopment, Advanced: true, Display: settings.DisplayMono,
			Description: "A file that holds the Vault token the plugin signs in with. This is a development setting: until the host can give the plugin a credential for Vault, the plugin needs a token of its own, and it never stores or shows it. The token needs the policy in the plugin's README.",
			Type:        settings.Text, Default: "", DevOnly: true,
			FileSelection: &settings.SettingFileSelection{Enabled: true, AllowFolders: false, Multiple: false},
		},
		{
			ID: SettingTokenEnv, Label: "Token environment variable", Group: groupDevelopment, Advanced: true, Display: settings.DisplayMono,
			EnabledWhen: &settings.Condition{Setting: SettingTokenFile, Truthy: &no}, DisabledReason: "A token file is set, so the environment variable is not read.",
			Description: "The environment variable of Omniview that holds the Vault token, read when no token file is set. This is a development setting; it is empty to read none.",
			Type:        settings.Text, Default: DefaultTokenEnv, DevOnly: true,
			Validator: func(value any) settings.ValidationResult {
				text, _ := value.(string)
				text = strings.TrimSpace(text)
				if text != "" && !envName.MatchString(text) {
					return badResult("invalid_name", "An environment variable name has letters, digits and underscores, and does not start with a digit.")
				}
				return okResult
			},
		},
		{
			ID: SettingVaultNamespace, Label: "Namespace", Group: groupServer, Placeholder: "admin", Keywords: []string{"enterprise", "hcp"},
			Description: "The Vault namespace to work in (Vault Enterprise and HCP Vault). Leave it empty for none.",
			Type:        settings.Text, Default: "",
		},
		{
			ID: SettingMounts, Label: "Kubernetes engine mounts", Group: groupEngines, Display: settings.DisplayList, Placeholder: DefaultMount,
			Description: "The paths where Vault's Kubernetes secrets engine is mounted. The plugin offers the roles of each to make service account tokens from.",
			Type:        settings.Text, Default: []string{DefaultMount},
			Validator: func(value any) settings.ValidationResult {
				for _, mount := range texts(value) {
					if mount = vault.CleanMount(mount); mount != "" && !vault.ValidMount(mount) {
						return badResult("invalid_mount", "A mount is a path of letters, digits, hyphens, underscores and dots, such as kubernetes or team/k8s.")
					}
				}
				return okResult
			},
		},
		{
			ID: SettingAWSMounts, Label: "AWS engine mounts", Group: groupEngines, Display: settings.DisplayList, Placeholder: "aws",
			Description: "The paths where Vault's AWS secrets engine is mounted, such as aws. The plugin offers the roles of each to make AWS credentials from (an IAM user's access key, or STS credentials). None by default. Only a host that takes the AWS credential type serves them.",
			Type:        settings.Text, Default: []string{},
			Validator: func(value any) settings.ValidationResult {
				for _, mount := range texts(value) {
					if mount = vault.CleanMount(mount); mount != "" && !vault.ValidMount(mount) {
						return badResult("invalid_mount", "A mount is a path of letters, digits, hyphens, underscores and dots, such as aws or team/aws.")
					}
				}
				return okResult
			},
		},
		{
			ID: SettingKubernetesAudience, Label: "Cluster addresses", Group: groupKubernetes, Display: settings.DisplayList, Placeholder: "kubernetes=https://api.example.com:6443", Advanced: true,
			Description: "For a Kubernetes secrets engine mount, the address at which your kubeconfig reaches the cluster that the engine is attached to, written mount=origin, such as kubernetes=https://api.example.com:6443 (scheme, host and port, no path). " +
				"The plugin tells Omniview that the tokens of the mount are for that address, and Omniview then refuses to serve them to a connection that points anywhere else. " +
				"A mount with no entry uses the address that its engine itself reaches the cluster at (kubernetes_host), if clients elsewhere would use that address too, and otherwise says nothing: Omniview then pins the first address that the Kubernetes plugin reports.",
			Type: settings.Text, Default: []string{},
			Validator: func(value any) settings.ValidationResult {
				seen := map[string]struct{}{}
				for _, entry := range texts(value) {
					if strings.TrimSpace(entry) == "" {
						continue
					}
					mount, _, err := ParseAudience(entry)
					if err != nil {
						return badResult("invalid_audience", err.Error())
					}
					if _, repeated := seen[mount]; repeated {
						return badResult("repeated_audience", "A mount has one address: "+mount+" is written twice.")
					}
					seen[mount] = struct{}{}
				}
				return okResult
			},
		},
		{
			ID: SettingKubernetesNamespace, Label: "Default namespace", Group: groupKubernetes, Display: settings.DisplayMono,
			Description: "The namespace of the cluster to make service accounts in, when a Vault role allows more than one namespace and the request does not name one.",
			Type:        settings.Text, Default: DefaultKubernetesNamespace,
			Validator: func(value any) settings.ValidationResult {
				text, _ := value.(string)
				text = strings.TrimSpace(text)
				if !ValidNamespace(text) {
					return badResult("invalid_namespace", "A Kubernetes namespace is a name of lowercase letters, digits and hyphens, of at most 63 characters.")
				}
				return okResult
			},
		},
		{
			ID: SettingRequestTimeout, Label: "Request timeout", Group: groupServer, Unit: "s", Min: &minSeconds, Max: &maxSeconds,
			Description: fmt.Sprintf("How long the plugin waits for each answer of Vault, from %d to %d seconds.", minTimeout, maxTimeout),
			Type:        settings.Integer, Default: int(vault.DefaultTimeout / time.Second),
			Validator: func(value any) settings.ValidationResult {
				seconds, ok := value.(int)
				if !ok || seconds < minTimeout || seconds > maxTimeout {
					return badResult("invalid_timeout", fmt.Sprintf("The timeout is between %d and %d seconds.", minTimeout, maxTimeout))
				}
				return okResult
			},
		},
	}
}

func texts(value any) []string {
	switch v := value.(type) {
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if text, ok := item.(string); ok {
				out = append(out, text)
			}
		}
		return out
	case string:
		return []string{v}
	default:
		return nil
	}
}

// FromProvider reads the current values of the settings from the SDK's provider each time that it is called, so that a
// change in the settings reaches the next request.
func FromProvider(provider settings.Provider) func() Settings {
	return func() Settings {
		s := Defaults()
		if v, err := provider.GetString(SettingAddress); err == nil {
			s.Address = strings.TrimSpace(v)
		}
		if v, err := provider.GetString(SettingCACert); err == nil {
			s.CACert = strings.TrimSpace(v)
		}
		if v, err := provider.GetString(SettingTokenFile); err == nil {
			s.TokenFile = strings.TrimSpace(v)
		}
		if v, err := provider.GetString(SettingTokenEnv); err == nil {
			s.TokenEnv = strings.TrimSpace(v)
		}
		if v, err := provider.GetString(SettingVaultNamespace); err == nil {
			s.VaultNamespace = strings.Trim(strings.TrimSpace(v), "/")
		}
		if v, err := provider.GetStringSlice(SettingMounts); err == nil {
			s.Mounts = cleanMounts(v)
		}
		if v, err := provider.GetStringSlice(SettingAWSMounts); err == nil {
			s.AWSMounts = cleanMounts(v)
		}
		if v, err := provider.GetStringSlice(SettingKubernetesAudience); err == nil {
			s.KubernetesAudience = audiences(v)
		}
		if v, err := provider.GetString(SettingKubernetesNamespace); err == nil && strings.TrimSpace(v) != "" {
			s.KubernetesNamespace = strings.TrimSpace(v)
		}
		if v, err := provider.GetInt(SettingRequestTimeout); err == nil && v >= minTimeout && v <= maxTimeout {
			s.RequestTimeout = time.Duration(v) * time.Second
		}
		return s
	}
}

// cleanMounts drops the empty entries and repeats of a list of mounts, and the slashes around each.
func cleanMounts(mounts []string) []string {
	clean := make([]string, 0, len(mounts))
	seen := make(map[string]struct{}, len(mounts))
	for _, mount := range mounts {
		mount = vault.CleanMount(mount)
		if _, repeated := seen[mount]; mount == "" || repeated {
			continue
		}
		seen[mount] = struct{}{}
		clean = append(clean, mount)
	}
	return clean
}
