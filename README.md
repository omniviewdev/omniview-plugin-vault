# Omniview Vault plugin

A HashiCorp Vault plugin for Omniview. It lets the connections of other plugins authenticate with short-lived credentials that Vault makes for them, so that nobody has to keep a long-lived token or key on disk.

It is an **issuer**: Vault's secrets engines make the credentials, the plugin hands them to Omniview, and Omniview serves them to the plugins whose connections are bound to one. Today it issues **Kubernetes service account tokens** (`core.bearer/v1`) from Vault's [Kubernetes secrets engine](https://developer.hashicorp.com/vault/docs/secrets/kubernetes), which the Kubernetes plugin takes for its connections, and, with the `standard` or the `extended` profile, **AWS credentials** (`core.aws-credentials/v1`) from Vault's [AWS secrets engine](https://developer.hashicorp.com/vault/docs/secrets/aws) (see [AWS credentials](#aws-credentials)).

> **Status: development.** The plugin signs in to Vault with a token that you give it in its settings (a file or an environment variable). That is a stand-in: when Omniview can give a plugin a credential for another plugin, Vault's login becomes one, and those settings go away. See [What is not there yet](#what-is-not-there-yet).

## How it works

```
Vault ──(Kubernetes secrets engine)──▶ this plugin ──▶ Omniview ──▶ Kubernetes plugin ──▶ your cluster
 roles                               issuer: lists roles,          lease cache:        connection bound to
                                     issues, revokes               renews, re-issues   the credential
```

1. The plugin lists the **roles** of the engine as candidates (`LIST <mount>/roles`).
2. You pick one, and Omniview keeps a *recipe* for it: the role, and the longest lease that it may have.
3. When a connection bound to the recipe starts, Omniview asks the plugin for a lease. The plugin asks Vault for credentials (`<mount>/creds/<role>`), and gives back the token with its expiry (from Vault's lease), whether it can be renewed, and the cluster that it is good for.
4. Omniview serves the token to the connection and asks for a new one before it expires. Vault deletes the service account when the lease ends, or when it is revoked.

## What you need

- Vault with the Kubernetes secrets engine mounted and attached to a cluster, and at least one role. (Tested with Vault 1.21.)
- A Vault token for the plugin whose policy is the one below.
- A development instance of Omniview whose host serves issued credentials (see the [development CLI documentation](https://github.com/omniviewdev/omniview/blob/main/docs/development-cli.md), "Trying issued credentials"), and the Kubernetes plugin with its credential switch on (`OMNIVIEW_KUBERNETES_CREDENTIALS=1`, started with the host).

### A policy for the plugin's token

The plugin reads the roles and the engine's configuration, asks for credentials, renews and revokes its own leases and, in the `standard` profile, looks up its own token to keep a lease within the token's life. It needs nothing else:

```hcl
path "kubernetes/roles"       { capabilities = ["list"] }
path "kubernetes/roles/*"     { capabilities = ["read"] }
path "kubernetes/config"      { capabilities = ["read"] }
path "kubernetes/creds/*"     { capabilities = ["create", "update"] }
path "sys/leases/lookup"      { capabilities = ["update"] }
path "sys/leases/renew"       { capabilities = ["update"] }
path "sys/leases/revoke"      { capabilities = ["update"] }
path "auth/token/lookup-self" { capabilities = ["read"] }
```

Change `kubernetes` to the mount of your engine. (The same policy is in [`hack/kind/vault-policy.hcl`](hack/kind/vault-policy.hcl).)

The last line is in Vault's default policy, so a token that has the default policy does not need it. A token made without it (`vault token create -no-default-policy`) does, in the `standard` profile: the plugin asks the token how long it has to live before it asks for a lease, because Vault revokes what a token made when the token ends and a lease must not outlast it. Without the line the plugin cannot ask, and asks for no lease: it tells Omniview that **access is required**, which is not a sign-in (the stored login is left as it is, and Omniview asks again after a wait). Add the line to the policy that the token has, which takes effect for the token at once, and the next attempt works; no other token is needed. The `basic` and `extended` profiles do not need the line.

For AWS roles, the same policy needs the AWS engine's paths: `list` on `aws/roles`, `read` on `aws/roles/*`, and `create` and `update` on `aws/creds/*` and `aws/sts/*`.

Vault revokes the leases that a token made when the token is revoked or expires, so give the plugin's token a lifetime that you are willing to have the credentials live no longer than (or a periodic token that something renews).

## Settings

The plugin's settings are in Omniview, under the plugin. The token settings are development settings.

| Setting | Default | Meaning |
| --- | --- | --- |
| `address` | `VAULT_ADDR` of Omniview's environment, then `https://127.0.0.1:8200` | The Vault server. Only a loopback address may use plain `http`: the token is never sent in the clear to another. |
| `ca_file` | `VAULT_CACERT`, then the system's authorities | A PEM file with the authorities that sign Vault's certificate (a regular file of at most 1 MiB). The certificate is always verified: nothing switches that off, including `VAULT_SKIP_VERIFY`. |
| `token_file` | none | A file that holds the Vault token: a regular file of at most 4 KiB (a link to one is followed; a pipe, a device or a directory is refused, and so is a file that is larger). The plugin says in its log, once, when other users of the machine can read it. (Development only.) |
| `token_env` | `VAULT_TOKEN` | The environment variable of Omniview that holds the token, read when there is no token file. (Development only.) |
| `vault_namespace` | none | A Vault namespace (Vault Enterprise, HCP Vault). |
| `mounts` | `kubernetes` | The mounts of Kubernetes secrets engines whose roles are offered. |
| `kubernetes_audience` | none | For a Kubernetes mount, the address at which your kubeconfig reaches its cluster, written `mount=origin`, such as `kubernetes=https://api.prod.example.com:6443`. See [Which cluster a token is for](#which-cluster-a-token-is-for-the-audience). |
| `aws_mounts` | none | The mounts of AWS secrets engines whose roles are offered (the `standard` and `extended` profiles only; see [AWS credentials](#aws-credentials)). |
| `kubernetes_namespace` | `default` | The namespace to make service accounts in when a role allows several and the request does not name one. |
| `request_timeout` | 15 | Seconds to wait for each answer of Vault, from 1 to 120. |

The token is read each time Vault is asked something, so a token file that is rewritten (by a Vault agent, for one) is used at once. The plugin never stores, shows or logs the token, and its log says what happened to a lease (its ID, the role and the expiry) and nothing of what the lease holds. What it hands Omniview to keep with a lease, sealed with it, so that the lease can be renewed or revoked later, is Omniview's to keep: the lease's ID, and, for a lease that can be renewed, the credential itself (today, only the access keys of an AWS IAM user).

## What the plugin offers

A candidate is a role of an engine, and its key is the path that Vault serves its credentials at:

```
kubernetes/creds/view
kubernetes/creds/view?cluster_role_binding=true
```

The second is the same role bound in **the whole cluster** instead of one namespace, which Vault allows for a role that binds a `ClusterRole`. The plugin offers it as a candidate of its own, because Omniview recipes name a candidate and a cap and nothing else.

How a request for a token is made:

- **Namespace.** The one that the role allows when it allows exactly one; otherwise the `kubernetes_namespace` setting.
- **Lifetime.** The role's default TTL, within the longest lease that the recipe allows (the plugin asks for a little less than the cap, in whole seconds, because Omniview refuses a lease that outlasts its cap). Kubernetes does not make a token that lives less than **10 minutes**, so a cap below that is refused before Vault is asked, with an error that Omniview marks as final. Omniview's default cap is an hour.
- **Expiry and renewal.** The expiry is the lease's, and the lease says whether it can be renewed. The Kubernetes engine's leases cannot be renewed, so Omniview asks for a new token before the old one ends. (A renewable lease is renewed in place: the plugin supports it for engines whose leases are.)
- **Audience.** The plugin says which cluster the token is good for, as an origin, so that Omniview can refuse to serve it to a connection that points at another: the address that you give for the mount (`kubernetes_audience`) or, failing that, the one that the engine reaches the cluster at, when other clients would reach it there too, and otherwise nothing. [Which cluster a token is for](#which-cluster-a-token-is-for-the-audience) has the rules.
- **Revocation** (the extended profile, below). For a role that makes a service account, the plugin revokes the lease through `sys/leases/revoke` and waits for Vault to finish: the service account is gone and the cluster rejects the token when the call returns, and the plugin says that it was revoked. For a role that uses an *existing* service account (`service_account_name`), Vault has nothing to delete, and the token lives until it expires whatever is done to its lease: the plugin does not ask Vault, and says that it cannot tell, and not that it revoked the token. It says the same when the role could not be read, since nothing is then known of what a revocation would do.

When Vault refuses, the plugin tells Omniview which kind of failure it is, and never what Vault said. (It reads one thing of Vault's text: whether Vault calls the token invalid, which is the only way to tell a token that Vault does not know from a policy that refuses, as Vault answers 403 to both.)

| What happened | Omniview is told | Omniview does |
| --- | --- | --- |
| No token, or Vault says that it does not know the token (it has expired, was revoked or never was made) | a sign-in is required | stops asking until you fix it and reset the recipe |
| The token's policy does not allow the request (in the `standard` profile, that includes the lookup of the token itself: see [the policy](#a-policy-for-the-plugins-token)) | access is required | asks again after a wait |
| The role, the mount or the lease is gone | not found | asks again after a wait |
| Vault refuses the request as invalid (a namespace the role does not allow, a cap that is too short) | invalid parameters | stops asking |
| Vault is down, sealed, slow or not trusted; the cluster cannot be reached by Vault | unavailable | asks again after a wait |
| The settings cannot be used | failed precondition | asks again after a wait: it works when the settings are fixed |

## Which cluster a token is for (the audience)

The plugin tells Omniview which cluster each token is good for, as an origin (scheme, host and port such as `https://api.prod.example.com:6443`). Omniview then refuses to serve the token to a connection whose server is not that origin. The plugin takes the origin from, in order:

1. **The `kubernetes_audience` setting** for the mount, `mount=origin`: what you say your kubeconfig reaches the cluster at. Write the scheme, host and port and no path (a slash at the end is allowed). One address for each mount.
2. **The address that the engine itself reaches the cluster at** (`kubernetes_host` of its configuration), when it is one that other clients would use to reach the cluster too: an `http` or `https` address with no path, query or user information, whose host is a routable IP address or a name that has a dot and does not end in `.svc`, `.local`, `.localhost`, `.internal`, `.lan` or `.home.arpa`.
3. **Nothing**, when the engine's address is not one of those: a name that exists only inside the cluster (`https://kubernetes.default.svc`), a private, shared (`100.64.0.0/10`), link-local or loopback address, a name with no dot, an address with a path (a proxy that serves many clusters under one origin: the origin names all of them, and not this one), or no address at all (Vault runs inside the cluster and uses its own). Omniview then has no audience to check, and **pins the first address that the Kubernetes plugin reports** for the connection, refusing a different one after that, instead.

A wrong audience is worse than none. Omniview refuses every use of a token for a server outside its audience, so Vault's in-cluster address attested for a consumer whose kubeconfig has the public one would refuse every use of every token, where no audience only leaves the first-use pin in its place. That is why a private address is not attested even where it is also the address your kubeconfig has: say it with `kubernetes_audience` and it is. Set the setting too when your kubeconfig reaches the cluster at another name than Vault does (a load balancer, a VPN address).

## AWS credentials

With the `standard` or the `extended` profile the plugin also offers Vault's AWS secrets engines as `core.aws-credentials/v1`, for the mounts in the `aws_mounts` setting (none by default). The host has to take the AWS credential type, which is why the `basic` profile does not declare it. In the `extended` profile each role is a candidate; in the `standard` profile each mount is, and the role is the `role` parameter (see [Profiles](#profiles-what-the-plugin-declares-to-the-host)), so that Vault is not asked what roles it has.

| Role type | Offered at | What Vault makes | Lifetime and revocation |
| --- | --- | --- | --- |
| `iam_user` | `<mount>/creds/<role>` | An IAM user and its access key | The engine's lease (`<mount>/config/lease`), which Vault renews and revokes; revoking deletes the user. The lease has to be no longer than the cap the host asks for (an hour by default): if it is, the plugin revokes it and refuses. |
| `assumed_role`, `federation_token` | `<mount>/sts/<role>` | STS credentials: access key, secret and session token | The `ttl` parameter, else the role's `default_sts_ttl`, within the cap; AWS gives no less than 15 minutes. Vault leases them, but revoking the lease does not end them (AWS does, when they expire), so the plugin does not claim to have revoked them. |

Parameters, all optional and for STS credentials only: `ttl`, `role_arn` (required when the role allows several roles to be assumed) and `role_session_name`. The credentials name no cluster, so they carry no target.

**At the end of a lease's renewable life.** Vault renews a lease only up to its maximum (`lease_max` of the AWS engine's `config/lease`; a Kubernetes role's `token_max_ttl`). A renewal that reaches it is granted what is left, which is less than was asked: the plugin hands that to Omniview as it is, with the expiry that Vault granted, as a lease that cannot be renewed again, so that Omniview asks for a new key while the old one is still good. A renewal that leaves less than a second, or that Vault refuses (`past the max TTL, cannot renew`, `lease not found`), is failed as *failed precondition*, which Omniview does not take for good: it issues a new key without anyone being asked. Neither is answered as an invalid answer (*data loss*), which parks the recipe at *Needs attention*.

## Profiles: what the plugin declares to the host

What a plugin declares is fixed when Omniview binds it, before its settings are read, and the plugin is not told what the host offers until after that, so the plugin chooses once, when it starts, from its environment (set it on the command that starts the host, as for the Kubernetes plugin's credential switch):

| `OMNIVIEW_VAULT_ISSUER_PROFILE` | Declares | For |
| --- | --- | --- |
| `basic` (the default) | an issuer whose leases end of themselves (TTL-bound), with no typed parameters; the namespace and the cluster-wide binding are in the candidate | the host that is in development builds today, which serves nothing else |
| `standard` | typed parameters, the AWS issuer, and leases that end of themselves (TTL-bound); a candidate is a mount, and the role is a parameter | a host that negotiates the SDK's parameters and takes the AWS credential type |
| `extended` | typed parameters (`namespace`, `cluster_role_binding`, `ttl`), explicit revocation through Vault, and the AWS issuer | a host that negotiates the SDK's parameters, serves revocation and takes the AWS credential type |

A host that has not negotiated the parameters and the AWS credential type refuses a plugin that declares them, so `standard` and `extended` do not load there (Omniview fails the plugin's load). The plugin cannot detect that, so `basic` stays the default until a release of Omniview that offers them is the floor, and the default then moves to `standard`. `basic` and `extended` list the same roles and make the same tokens.

### The `standard` profile

The Kubernetes and the AWS issuers of this profile take these parameters, which Omniview asks the person for when they make a credential:

| Issuer | Parameter | |
| --- | --- | --- |
| `kubernetes` | `role` | required: the role of the engine |
| | `namespace` | the namespace to make the service account in (else the one the role allows, else the `kubernetes_namespace` setting) |
| | `cluster_role_binding` | `true` to bind the service account in the whole cluster (a role that binds a ClusterRole) |
| `aws` | `role` | required: the role of the engine |
| | `role_arn` | the role to assume, for an STS role that allows several |
| | `role_session_name` | the name of the session of an assumed role |

The candidates are the mounts of the `mounts` and the `aws_mounts` settings: Vault is not asked for them, and no token is needed to see them. The role is a value that you give, as in Vault's own commands, so it is not listed; there is no `ttl` parameter, because the cap that Omniview sets on a lease is the limit, and the role's own default is what is asked for within it. The leases end of themselves: Omniview does not ask Vault to revoke one when it lets go of it, so the service account or the IAM user that Vault made lives until its lease ends (Vault's engine lease for an IAM user's key, the role's TTL for the rest).

**The login to Vault.** The profile also declares a credential type that this plugin owns, `vault.token/v1`: an `address` (the Vault server, which has to be one that a token may be sent to: `https`, or `http` on the loopback interface), a `token` (secret) and an optional `namespace`. Both issuers declare it as their one input, `vault`. Omniview reads the credential that the recipe names and gives the issuer a reference that works for one call, and works for no other plugin. The issuer reads the login through it, so the token itself reaches this plugin for the length of the call, and signs in with that token, at that address and in that namespace; it never signs in with the token or the address of the settings (`token_file`, `token_env` and `address` are for the `basic` and `extended` profiles). The plugin keeps neither the login nor a client made with it after the call, and never logs it (during the call the token is a string in the memory of the Vault client, which cannot be wiped before the memory is collected). The certificate authorities and the request timeout still come from the settings, because they are the machine's and not the login's.

Vault revokes what a token made when the token ends, so the issuers ask for no lease that lasts longer than the token has left (the token's own lookup, `auth/token/lookup-self`; a token that does not end, as a root token does not, sets no limit), and a token with less left than the shortest lease that the engine can make (10 minutes for Kubernetes, 15 for AWS STS credentials) is a sign-in that a person has to make again. The token has to be allowed that lookup, which Vault's default policy allows: [a token made without the default policy needs it in its own policy](#a-policy-for-the-plugins-token). A failure of Vault is told to Omniview as one of that input, and which kind it is decides what a person does. A token that Vault says it does not know (it has expired, was revoked or never was made) is a **sign-in**: the credential that holds the login needs attention and has to be replaced. A token that Vault knows and whose policies refuse the request, the lookup of the token itself included, is **access** for a person to grant: the credential that holds the login is left as it is, and the recipes that use it ask again after a wait. A login that is not one (an address that a token may not be sent to) is refused as invalid material. The profile needs a host that gives an issuer its inputs: a host that does not lists these issuers as not served.

## What is not there yet

- **A login to Vault in the `basic` and `extended` profiles.** They sign in with the token of the settings, as they did, and declare no input: a host that does not give inputs refuses a plugin that declares one. Only the `standard` profile reads the login that a person stored.
- **AWS credentials on today's host.** The host that is in development does not take the AWS credential type yet, so only the `standard` and `extended` profiles declare them. They are tested against a real Vault and an emulator of AWS (LocalStack), not against AWS itself or against a host that serves them. Nothing consumes them yet either: no plugin has a slot for the type.
- **Observing a revocation.** The plugin revokes and Vault answers when it is done; it does not declare that it can observe the state of a lease afterwards.

## Developing

[`docs/development.md`](docs/development.md) has the local environment (a Vault development server and a kind cluster, started by `hack/env.sh`), the tests, and how to run the plugin in a development instance of Omniview.

```sh
make check          # vet and the unit tests
make env-up         # Vault (dev server, TLS, loopback) and a kind cluster, configured
make integration    # the tests against that real Vault and cluster
make env-down       # stops what env-up started, and nothing else
```

## License

Apache-2.0. See [LICENSE](LICENSE).
