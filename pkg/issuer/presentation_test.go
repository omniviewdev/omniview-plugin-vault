package issuer_test

import (
	"reflect"
	"slices"
	"testing"

	"github.com/omniviewdev/plugin-sdk/pkg/credential"
	"github.com/omniviewdev/plugin-sdk/pkg/credential/credentialtest"
	"github.com/omniviewdev/plugin-sdk/pkg/credential/protocol"

	"github.com/omniviewdev/omniview-plugin-vault/pkg/issuer"
)

var profiles = []issuer.Profile{issuer.Basic, issuer.Standard, issuer.Extended}

// mountDeclarations mounts what the plugin declares under the profile on a scripted host with the options. Mount runs the SDK's
// own validation of the declarations, presentation included, and fails the test on a refusal. Declaring needs no Vault: no callback runs.
func mountDeclarations(t *testing.T, profile issuer.Profile, options ...credentialtest.Option) credential.Inventory {
	t.Helper()
	opts := credential.PluginOpts{Types: issuer.Types(profile), Issuers: issuer.All(issuer.Deps{}, profile)}
	return credentialtest.Mount(t, "vault", opts, options...).Declarations()
}

// The parameters of the profiles which declare them, the ones that a person is asked for.
func parametersOf(profile issuer.Profile) map[string][]string {
	switch profile {
	case issuer.Standard:
		return map[string][]string{
			issuer.KubernetesID: {"role", "namespace", "cluster_role_binding"},
			issuer.AWSID:        {"role", "role_arn", "role_session_name"},
		}
	case issuer.Extended:
		return map[string][]string{
			issuer.KubernetesID: {"namespace", "cluster_role_binding", "ttl"},
			issuer.AWSID:        {"ttl", "role_arn", "role_session_name"},
		}
	default:
		return nil
	}
}

func TestEveryDeclarationReachesAHostThatOffersPresentationWithItsWords(t *testing.T) {
	for _, profile := range profiles {
		t.Run(string(profile), func(t *testing.T) {
			inventory := mountDeclarations(t, profile)

			if profile == issuer.Standard {
				if len(inventory.Types) != 1 || inventory.Types[0].ID != issuer.TokenType {
					t.Fatalf("the Standard profile declares the Vault login, got %+v", inventory.Types)
				}
				token := inventory.Types[0]
				if token.Title != "Vault token" || token.Description == "" || token.Category != credential.CategoryToken {
					t.Fatalf("the Vault login has no words: %q, %q, %q", token.Title, token.Description, token.Category)
				}
				labels := map[string]string{}
				for _, f := range token.Fields {
					labels[f.Name] = f.Label
					if f.Help == "" {
						t.Errorf("the field %s of the Vault login has no help", f.Name)
					}
				}
				if labels["address"] != "Address" || labels["token"] != "Token" || labels["namespace"] != "Namespace" {
					t.Fatalf("labels of the Vault login: %v", labels)
				}
				for _, f := range token.Fields {
					switch f.Name {
					case "address":
						if f.Format != credential.FormatURL || !f.Required || f.Secret {
							t.Errorf("address: %+v", f)
						}
					case "token":
						if !f.Required || !f.Secret {
							t.Errorf("token: %+v", f)
						}
					case "namespace":
						if f.Required || f.Secret {
							t.Errorf("namespace: %+v", f)
						}
					}
				}
			}

			wantIssuers := 1
			if profile != issuer.Basic {
				wantIssuers = 2
			}
			if len(inventory.Issuers) != wantIssuers {
				t.Fatalf("%d issuers", len(inventory.Issuers))
			}
			for _, d := range inventory.Issuers {
				if d.Title == "" || d.Description == "" || d.Category == "" || d.Icon == "" {
					t.Errorf("the issuer %s has no title, description, category or icon", d.ID)
				}
				names := []string{}
				for _, p := range d.Parameters {
					names = append(names, p.Name)
					if p.Label == "" || p.Help == "" {
						t.Errorf("the parameter %s of %s has no label or help", p.Name, d.ID)
					}
				}
				if want := parametersOf(profile)[d.ID]; !slices.Equal(names, want) {
					t.Errorf("parameters of %s: %v, want %v", d.ID, names, want)
				}
				for _, p := range d.Parameters {
					if p.Name == "cluster_role_binding" && len(p.Choices) != 2 {
						t.Errorf("cluster_role_binding offers %v, not true and false", p.Choices)
					}
				}
				for _, slot := range d.Requires {
					if slot.Title == "" || slot.Description == "" {
						t.Errorf("the input %s of %s has no title or description", slot.Name, d.ID)
					}
				}
			}
		})
	}
}

// A host that predates the feature is told what a plugin built before it declared: the same names, formats and requirements, and no words.
func TestAHostThatPredatesPresentationStillLoadsThePlugin(t *testing.T) {
	for _, profile := range profiles {
		t.Run(string(profile), func(t *testing.T) {
			with := mountDeclarations(t, profile)
			without := mountDeclarations(t, profile, credentialtest.WithoutFeatures(protocol.FeaturePresentation))

			if len(without.Types) != len(with.Types) || len(without.Issuers) != len(with.Issuers) {
				t.Fatal("the host was not told every type and issuer")
			}
			bare := func(f credential.Field) credential.Field {
				return credential.Field{Name: f.Name, Required: f.Required, Secret: f.Secret, Multiline: f.Multiline, Format: f.Format}
			}
			for i, d := range without.Types {
				if d.Title != "" || d.Description != "" || d.Category != "" || d.Icon != "" || len(d.Groups) != 0 {
					t.Errorf("the type %s was sent words", d.ID)
				}
				for j, f := range d.Fields {
					if !reflect.DeepEqual(f, bare(with.Types[i].Fields[j])) {
						t.Errorf("the field %s of %s differs from the bare declaration: %+v", f.Name, d.ID, f)
					}
				}
			}
			for i, d := range without.Issuers {
				if d.Title != "" || d.Description != "" || d.Category != "" || d.Icon != "" {
					t.Errorf("the issuer %s was sent words", d.ID)
				}
				if d.Revocation != with.Issuers[i].Revocation || d.Produces != with.Issuers[i].Produces {
					t.Errorf("the issuer %s changed with the words", d.ID)
				}
				for j, p := range d.Parameters {
					if got := with.Issuers[i].Parameters[j]; p.Name != got.Name || p.Required != got.Required || p.Format != got.Format {
						t.Errorf("the parameter %s of %s changed", p.Name, d.ID)
					}
					if p.Label != "" || p.Help != "" || p.Placeholder != "" || len(p.Choices) != 0 {
						t.Errorf("the parameter %s of %s was sent words", p.Name, d.ID)
					}
				}
				for _, slot := range d.Requires {
					if slot.Title != "" || slot.Description != "" {
						t.Errorf("the input %s of %s was sent words", slot.Name, d.ID)
					}
				}
			}
		})
	}
}
