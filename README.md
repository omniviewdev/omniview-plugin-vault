# Omniview Vault plugin

A HashiCorp Vault plugin for Omniview. It lets the connections of other plugins authenticate with short-lived credentials that Vault makes for them, so that nobody has to keep a long-lived token or key on disk.

It is an **issuer**: Vault's secrets engines make the credentials, the plugin hands them to Omniview, and Omniview serves them to the plugins whose connections are bound to one. When Omniview stops using a credential, the plugin ends it in Vault: it **revokes** the lease, which deletes the service account or the IAM user that Vault made. Today it issues **Kubernetes service account tokens** (`core.bearer/v1`) from Vault's [Kubernetes secrets engine](https://developer.hashicorp.com/vault/docs/secrets/kubernetes), which the Kubernetes plugin takes for its connections, and **AWS credentials** (`core.aws-credentials/v1`) from Vault's [AWS secrets engine](https://developer.hashicorp.com/vault/docs/secrets/aws) (see [AWS credentials](#aws-credentials)).

> **Status: development.** The plugin signs in to Vault with a **Vault login** that you store in Omniview (a credential of the type `vault.token/v1`: the server, a token and, if there is one, a namespace) and name as the input of the credential that you make. The settings that name a token (`token_file`, `token_env`) are for the `basic` profile, which is for a host that cannot give a plugin a credential for another plugin. See [What is not there yet](#what-is-not-there-yet).

> **It needs the Omniview release that revokes.** The default profile declares explicit revocation and takes the Vault login as the input of a revocation, so it needs an Omniview that serves the issuers whose leases are revoked when Omniview stops using them (the host's revocation release), and that offers the inputs of a revocation, the SDK's parameters, the AWS credential type and the revocation handle, by which it names a lease to revoke (see [Revocation](#revocation)). A host from before it lists these issuers as not served, or does not load the plugin: start Omniview with `OMNIVIEW_VAULT_ISSUER_PROFILE=basic` there (see [Profiles](#profiles-what-the-plugin-declares-to-the-host)).

## How it works

```
Vault ──(Kubernetes secrets engine)──▶ this plugin ──▶ Omniview ──▶ Kubernetes plugin ──▶ your cluster
 roles                               issuer: issues,               lease cache:        connection bound to
                                     renews, revokes               renews, re-issues   the credential
```

1. You make a credential in Omniview from a mount of the engine (the `standard` profile): the **role** to ask for, the namespace and the binding are its parameters, and the Vault login is its input. Omniview keeps it as a *recipe*, with the longest lease that it may have.
2. When a connection bound to the recipe starts, Omniview asks the plugin for a lease. The plugin signs in to Vault with the login and asks it for credentials (`<mount>/creds/<role>`), and gives back the token with its expiry (from Vault's lease), whether it can be renewed, the cluster that it is good for, and what it needs to renew and to revoke the lease later (see [Revocation](#revocation)).
3. Omniview serves the token to the connection and asks for a new one before it expires.
4. When Omniview stops using a lease (the last connection that read it is cleared, a newer lease took over, the credential is deleted, Omniview quits) it asks the plugin to **revoke** it. The plugin ends the lease in Vault, which deletes the service account (or the IAM user) at once, instead of leaving it until the lease runs out. A lease that runs out of itself is ended by Vault.

## What you need

- Vault with the Kubernetes secrets engine mounted and attached to a cluster, and at least one role. (Tested with Vault 1.21.)
- A Vault token for the login, whose policy is the one below, in a `vault.token/v1` credential in Omniview.
- A development instance of Omniview whose host serves issued credentials and the issuers that revoke (see the [development CLI documentation](https://github.com/omniviewdev/omniview/blob/main/docs/development-cli.md), "Trying issued credentials"), and the Kubernetes plugin with its credential switch on (`OMNIVIEW_KUBERNETES_CREDENTIALS=1`, started with the host).

### A policy for the login's token

The plugin reads the roles and the engine's configuration, asks for credentials, renews and revokes its own leases and looks up its own token to keep a lease within the token's life. It needs nothing else:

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

`sys/leases/revoke` is what a revocation needs. A login whose policy lacks it cannot revoke: Omniview is told that **access is required** (it asks again after a wait, and a person grants the path).

The last line is in Vault's default policy, so a token that has the default policy does not need it. A token made without it (`vault token create -no-default-policy`) does: the plugin asks the token how long it has to live before it asks for a lease, because Vault revokes what a token made when the token ends and a lease must not outlast it. Without the line the plugin cannot ask, and asks for no lease: it tells Omniview that **access is required**, which is not a sign-in (the stored login is left as it is, and Omniview asks again after a wait). Add the line to the policy that the token has, which takes effect for the token at once, and the next attempt works; no other token is needed. A revocation does not ask how long the token has to live, so it needs no such line, and a login with seconds left revokes as well as one with hours. The `basic` profile does not need the line.

For AWS roles, the same policy needs the AWS engine's paths: `read` on `aws/roles/*`, and `create` and `update` on `aws/creds/*` and `aws/sts/*`.

Vault revokes the leases that a token made when the token is revoked or expires, so give the login's token a lifetime that you are willing to have the credentials live no longer than (or a periodic token that something renews).

## Settings

The plugin's settings are in Omniview, under the plugin. The token settings are development settings, and with the address and the namespace they are for the `basic` profile only: the `standard` profile signs in with the address, the token and the namespace of the Vault login.

| Setting | Default | Meaning |
| --- | --- | --- |
| `address` | `VAULT_ADDR` of Omniview's environment, then `https://127.0.0.1:8200` | The Vault server of the `basic` profile. Only a loopback address may use plain `http`: the token is never sent in the clear to another. |
| `ca_file` | `VAULT_CACERT`, then the system's authorities | A PEM file with the authorities that sign Vault's certificate (a regular file of at most 1 MiB). The certificate is always verified: nothing switches that off, including `VAULT_SKIP_VERIFY`. |
| `token_file` | none | A file that holds the Vault token of the `basic` profile: a regular file of at most 4 KiB (a link to one is followed; a pipe, a device or a directory is refused, and so is a file that is larger). The plugin says in its log, once, when other users of the machine can read it. (Development only.) |
| `token_env` | `VAULT_TOKEN` | The environment variable of Omniview that holds the token of the `basic` profile, read when there is no token file. (Development only.) |
| `vault_namespace` | none | A Vault namespace (Vault Enterprise, HCP Vault) for the `basic` profile. |
| `mounts` | `kubernetes` | The mounts of Kubernetes secrets engines that are offered (under `basic`, the roles of each are). |
| `kubernetes_audience` | none | For a Kubernetes mount, the address at which your kubeconfig reaches its cluster, written `mount=origin`, such as `kubernetes=https://api.prod.example.com:6443`. See [Which cluster a token is for](#which-cluster-a-token-is-for-the-audience). |
| `aws_mounts` | none | The mounts of AWS secrets engines that are offered (the `standard` profile only; see [AWS credentials](#aws-credentials)). |
| `kubernetes_namespace` | `default` | The namespace to make service accounts in when a role allows several and the request does not name one. |
| `request_timeout` | 15 | Seconds to wait for each answer of Vault, from 1 to 120. |

The login is read for each call to Vault, and the token of the `basic` profile each time Vault is asked something, so a token file that is rewritten (by a Vault agent, for one) is used at once. The plugin never stores, shows or logs a token, and its log says what happened to a lease (a short digest of its ID, the role and the expiry) and nothing of what the lease holds: a lease ID is a secret of the lease, as its token is, and is never logged. What it gives Omniview with a lease is Omniview's to keep, and is of two kinds (see [Revocation](#revocation)): a revocation handle, which Omniview keeps for good and which holds the lease's ID and the Vault server and the namespace that made it, and the state that renews the lease, which Omniview keeps in memory only and which holds the same and, for a lease that can be renewed, the credential itself (today, only the access keys of an AWS IAM user).

## What the plugin offers

Under the `standard` profile a candidate is a **mount** of a secrets engine (the `mounts` and `aws_mounts` settings), and the role and the rest are the issuer's parameters, which Omniview asks the person for (see [The `standard` profile](#the-standard-profile)). Under the `basic` profile a candidate is a role of an engine, and its key is the path that Vault serves its credentials at:

```
kubernetes/creds/view
kubernetes/creds/view?cluster_role_binding=true
```

The second is the same role bound in **the whole cluster** instead of one namespace, which Vault allows for a role that binds a `ClusterRole`. The `basic` profile offers it as a candidate of its own, because it has no parameters: a recipe names a candidate and a cap and nothing else.

How a request for a token is made:

- **Namespace.** The `namespace` parameter (under `basic`, none); otherwise the one that the role allows when it allows exactly one; otherwise the `kubernetes_namespace` setting.
- **Lifetime.** The role's default TTL, within the longest lease that the recipe allows (the plugin asks for a little less than the cap, in whole seconds, because Omniview refuses a lease that outlasts its cap) and within what the login's token has left. Kubernetes does not make a token that lives less than **10 minutes**, so a cap below that is refused before Vault is asked, with an error that Omniview marks as final. Omniview's default cap is an hour.
- **Expiry and renewal.** The expiry is the lease's, and the lease says whether it can be renewed. The Kubernetes engine's leases cannot be renewed, so Omniview asks for a new token before the old one ends. (A renewable lease is renewed in place: the plugin supports it for engines whose leases are, and renews it only through a login for the server that made it.)
- **Audience.** The plugin says which cluster the token is good for, as an origin, so that Omniview can refuse to serve it to a connection that points at another: the address that you give for the mount (`kubernetes_audience`) or, failing that, the one that the engine reaches the cluster at, when other clients would reach it there too, and otherwise nothing. [Which cluster a token is for](#which-cluster-a-token-is-for-the-audience) has the rules.
- **Revocation.** See [below](#revocation).

When Vault refuses, the plugin tells Omniview which kind of failure it is, and never what Vault said. (It reads one thing of Vault's text: whether Vault calls the token invalid, which is the only way to tell a token that Vault does not know from a policy that refuses, as Vault answers 403 to both.)

| What happened | Omniview is told | Omniview does |
| --- | --- | --- |
| No token, or Vault says that it does not know the token (it has expired, was revoked or never was made) | a sign-in is required | stops asking until you fix it and reset the recipe (for a revocation: asks again when the login is replaced) |
| The token's policy does not allow the request (that includes the lookup of the token itself: see [the policy](#a-policy-for-the-logins-token)) | access is required | asks again after a wait |
| The role or the mount is gone | not found | asks again after a wait |
| Vault refuses the request as invalid (a namespace the role does not allow, a cap that is too short) | invalid parameters | stops asking |
| Vault is down, sealed, slow or not trusted; the cluster cannot be reached by Vault | unavailable | asks again after a wait |
| Vault could not end a lease that Omniview asked it to revoke (its engine could not reach AWS or the cluster, or could not delete what it made) | unavailable | asks again after a wait, for as long as the lease may be alive: Vault keeps the lease, and the revocation is made when what failed is back (see [Revocation](#revocation)) |
| The settings cannot be used | failed precondition | asks again after a wait: it works when the settings are fixed |

## Revocation

The `standard` profile declares **explicit** revocation: when Omniview stops using a lease it hands the plugin the **revocation handle** that came with the lease and the Vault login of the credential, and the plugin ends the lease in Vault (`sys/leases/revoke`, which waits for the secrets engine to finish). Omniview repeats a revocation that it did not get an answer to, so the plugin's is safe to repeat.

With every lease that it issues and every renewal, the plugin tells Omniview how the lease is revoked (`credential.revocation-handle.v1` of the plugin SDK): either a **revocation handle**, or that the lease is **unrevocable**. The handle is the ID of the lease and the Vault server and namespace that made it, and nothing that could serve the credential again: never the token or the key, and never the login. Omniview keeps it in its durable record, so that it can revoke after it restarted. What renews the lease is another value, the **state**, which holds the same and, for a lease that can be renewed, the credential itself (today, only the access keys of an AWS IAM user): Omniview keeps it in memory only, and sends it to a renewal and to nothing else. A lease that the plugin states unrevocable has no handle, and Omniview settles it as unknown without asking the plugin. An Omniview that was built before the handle takes neither the handle nor the statement: the plugin delivers the lease without them, and Omniview sends a revocation the state, from which the plugin reads the same lease and server.

| What Vault made | What revoking its lease does | What Omniview is told |
| --- | --- | --- |
| A service account for a role that makes one (a Kubernetes role without `service_account_name`) | Vault deletes the account and its bindings before it answers; the cluster rejects the token a few seconds later | **revoked** |
| The access key of an AWS IAM user (`iam_user` roles) | Vault deletes the IAM user and its key | **revoked** |
| The token of a service account that already existed (a role with `service_account_name`) | nothing: Vault has nothing to delete, and the token is good until it expires | the lease is stated **unrevocable** at issue, so there is no handle to revoke it by: the revocation is **unknown**, and Omniview does not ask |
| A token of a role that the login could not read when the lease was made | which of the two it is cannot be told, so nothing is claimed | the same: stated unrevocable, and **unknown** |
| STS credentials (`assumed_role`, `federation_token` roles) | nothing: Vault's revocation does not end them, AWS does when they expire | the same: stated unrevocable, and **unknown** |

- **Where it is signed in.** The revocation signs in with the Vault login that the credential names, at that login's address and in its namespace (the `vault` input, which Omniview gives the plugin for the one call). It never uses the token or the address of the settings. It asks Vault nothing but the revocation, and not how long the token has left.
- **Only at the server that made the lease.** What the handle holds, as the state does, is the ID of the lease and where it was made (the canonical address of the server and the namespace). Vault answers success to the revocation of a lease that it does not know, as it does for one that is gone, so a login for another server or another namespace would be told that the lease was revoked when it was not. A revocation through such a login is refused: Omniview is told that a sign-in is required, naming the input, and Vault is never told the lease's ID. Replace the login with one for the server that made the lease. (A renewal through such a login is refused too, as a failed precondition: Omniview then issues a new lease.) Two spellings of one address are the same server (`HTTPS://Vault.Example.com:443/` and `https://vault.example.com`); two names of one machine are not.
- **A lease that is gone is revoked.** A lease that expired, or that someone else revoked, is answered by Vault with success, and the plugin says that it was revoked: the credential is gone either way.
- **The same classes as an issue.** A token that Vault does not know is a **sign-in** (naming the input), a policy that does not allow `sys/leases/revoke` is **access** (naming the input), a Vault that cannot be reached, or is sealed or slow, is **unavailable**, and an answer that is not Vault's is refused. Omniview decides from the class what it does next.
- **A revocation that Vault cannot carry out is asked again.** When Vault's secrets engine cannot do its part (the cluster or the AWS API cannot be reached, or refuses to delete what Vault made) or Vault's own storage fails, Vault answers the revocation with HTTP 400, the status of a request that is invalid, whatever failed, and keeps the lease. The plugin does not take that for a request to refuse, which Omniview holds against the issuer three times and then gives up on the lease: it tells Omniview that the issuer is **unavailable**, and Omniview asks again after a wait, for as long as the lease may be alive. The revocation is made when what failed is back.
- **What it logs.** A lease is named in the log by a short digest of its ID, never by the ID: Vault's own text of a failure, which the log keeps, names the lease in some (it cannot read the lease from its storage), and the plugin takes the ID out of it.
- **A handle that does not fit.** The SDK takes a handle of at most 512 bytes. It holds the lease's ID (a mount and a role, which a person names), the server and the namespace of the login, so very long names together can be longer. A lease that could not be named to Omniview in a handle is revoked at once and refused as invalid parameters, which a person changes, so that no lease is left that nothing will end.

Vault revokes what a login's token made when that token ends. A lease that Omniview did not get to revoke (Omniview was down, Vault was down) is ended by Vault when its lease or its token ends, whichever is first.

## Which cluster a token is for (the audience)

The plugin tells Omniview which cluster each token is good for, as an origin (scheme, host and port such as `https://api.prod.example.com:6443`). Omniview then refuses to serve the token to a connection whose server is not that origin. The plugin takes the origin from, in order:

1. **The `kubernetes_audience` setting** for the mount, `mount=origin`: what you say your kubeconfig reaches the cluster at. Write the scheme, host and port and no path (a slash at the end is allowed). One address for each mount.
2. **The address that the engine itself reaches the cluster at** (`kubernetes_host` of its configuration), when it is one that other clients would use to reach the cluster too: an `http` or `https` address with no path, query or user information, whose host is a routable IP address or a name that has a dot and does not end in `.svc`, `.local`, `.localhost`, `.internal`, `.lan` or `.home.arpa`.
3. **Nothing**, when the engine's address is not one of those: a name that exists only inside the cluster (`https://kubernetes.default.svc`), a private, shared (`100.64.0.0/10`), link-local or loopback address, a name with no dot, an address with a path (a proxy that serves many clusters under one origin: the origin names all of them, and not this one), or no address at all (Vault runs inside the cluster and uses its own). Omniview then has no audience to check, and **pins the first address that the Kubernetes plugin reports** for the connection, refusing a different one after that, instead.

A wrong audience is worse than none. Omniview refuses every use of a token for a server outside its audience, so Vault's in-cluster address attested for a consumer whose kubeconfig has the public one would refuse every use of every token, where no audience only leaves the first-use pin in its place. That is why a private address is not attested even where it is also the address your kubeconfig has: say it with `kubernetes_audience` and it is. Set the setting too when your kubeconfig reaches the cluster at another name than Vault does (a load balancer, a VPN address).

## AWS credentials

With the `standard` profile the plugin also offers Vault's AWS secrets engines as `core.aws-credentials/v1`, for the mounts in the `aws_mounts` setting (none by default). The host has to take the AWS credential type, which is why the `basic` profile does not declare it. Each mount is a candidate, and the role is the `role` parameter (see [Profiles](#profiles-what-the-plugin-declares-to-the-host)), so that Vault is not asked what roles it has.

| Role type | Offered at | What Vault makes | Lifetime and revocation |
| --- | --- | --- | --- |
| `iam_user` | `<mount>/creds/<role>` | An IAM user and its access key | The engine's lease (`<mount>/config/lease`), which Vault renews and revokes; revoking deletes the user, and the plugin says that it revoked it. The lease has to be no longer than the cap the host asks for (an hour by default): if it is, the plugin revokes it and refuses. |
| `assumed_role`, `federation_token` | `<mount>/sts/<role>` | STS credentials: access key, secret and session token | The role's `default_sts_ttl`, within the cap; AWS gives no less than 15 minutes. Vault leases them, but revoking the lease does not end them (AWS does, when they expire), so the plugin gives Omniview no state to revoke them by, and the revocation is shown as unknown. |

Parameters: `role` (required), and, for STS credentials only, `role_arn` (required when the role allows several roles to be assumed) and `role_session_name`. The credentials name no cluster, so they carry no target.

**At the end of a lease's renewable life.** Vault renews a lease only up to its maximum (`lease_max` of the AWS engine's `config/lease`; a Kubernetes role's `token_max_ttl`). A renewal that reaches it is granted what is left, which is less than was asked: the plugin hands that to Omniview as it is, with the expiry that Vault granted, as a lease that cannot be renewed again, so that Omniview asks for a new key while the old one is still good. A renewal that leaves less than a second, or that Vault refuses (`past the max TTL, cannot renew`, `lease not found`), is failed as *failed precondition*, which Omniview does not take for good: it issues a new key without anyone being asked. Neither is answered as an invalid answer (*data loss*), which parks the recipe at *Needs attention*.

## Profiles: what the plugin declares to the host

What a plugin declares is fixed when Omniview binds it, before its settings are read, and the plugin is not told what the host offers until after that, so the plugin chooses once, when it starts, from its environment (set it on the command that starts the host, as for the Kubernetes plugin's credential switch):

| `OMNIVIEW_VAULT_ISSUER_PROFILE` | Declares | For |
| --- | --- | --- |
| `standard` (the default) | typed parameters, the Vault login as an input, explicit revocation through Vault (each lease named by a revocation handle, or stated unrevocable), and the AWS issuer; a candidate is a mount, and the role is a parameter | an Omniview that negotiates the SDK's parameters, the inputs of a revocation, the revocation handle and the AWS credential type, and serves issuers that revoke (the revocation release) |
| `basic` | an issuer whose leases end of themselves (TTL-bound), with no typed parameters, no input and no AWS issuer; it signs in with the token of the settings, and the namespace and the cluster-wide binding are in the candidate | an Omniview from before that release, which serves nothing else |

The profile that was `extended` is gone: its parameters (all but `ttl`, which the cap of the credential and the role's default replace) and its revocation are the `standard` profile's, which revokes with the login and not with the token of the settings.

A host that has not negotiated the parameters, the inputs of a revocation and the AWS credential type refuses a plugin that declares them, so `standard` does not load there (Omniview fails the plugin's load), and a host that does not serve issuers that revoke lists them as not served. One that did not negotiate the revocation handle gets the plugin's leases without it, and sends a revocation the state of the lease, which the plugin reads as before, but a host that must not keep that state does not serve the issuers there. The plugin cannot detect any of it, so the default is the profile of the Omniview that this plugin is released for: set `basic` for a host before it. Any other value stops the plugin at start and names the two.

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

The candidates are the mounts of the `mounts` and the `aws_mounts` settings: Vault is not asked for them, and no token is needed to see them. The role is a value that you give, as in Vault's own commands, so it is not listed; there is no `ttl` parameter, because the cap that Omniview sets on a lease is the limit, and the role's own default is what is asked for within it. The leases are revoked when Omniview stops using them, and end of themselves otherwise (Vault's engine lease for an IAM user's key, the role's TTL for the rest): see [Revocation](#revocation).

**The login to Vault.** The profile also declares a credential type that this plugin owns, `vault.token/v1`: an `address` (the Vault server, which has to be one that a token may be sent to: `https`, or `http` on the loopback interface), a `token` (secret) and an optional `namespace`. Both issuers declare it as their one input, `vault`. Omniview reads the credential that the recipe names and gives the issuer a reference that works for one call, and works for no other plugin: for the issue and the renewal of a lease, and for its revocation. The issuer reads the login through it, so the token itself reaches this plugin for the length of the call, and signs in with that token, at that address and in that namespace; it never signs in with the token or the address of the settings (`token_file`, `token_env` and `address` are for the `basic` profile). The plugin keeps neither the login nor a client made with it after the call, and never logs it (during the call the token is a string in the memory of the Vault client, which cannot be wiped before the memory is collected). The certificate authorities and the request timeout still come from the settings, because they are the machine's and not the login's.

Vault revokes what a token made when the token ends, so the issuers ask for no lease that lasts longer than the token has left (the token's own lookup, `auth/token/lookup-self`; a token that does not end, as a root token does not, sets no limit), and a token with less left than the shortest lease that the engine can make (10 minutes for Kubernetes, 15 for AWS STS credentials) is a sign-in that a person has to make again. The token has to be allowed that lookup, which Vault's default policy allows: [a token made without the default policy needs it in its own policy](#a-policy-for-the-logins-token). A failure of Vault is told to Omniview as one of that input, and which kind it is decides what a person does. A token that Vault says it does not know (it has expired, was revoked or never was made) is a **sign-in**: the credential that holds the login needs attention and has to be replaced. A token that Vault knows and whose policies refuse the request, the lookup of the token itself included, is **access** for a person to grant: the credential that holds the login is left as it is, and the recipes that use it ask again after a wait. A login that is not one (an address that a token may not be sent to) is refused as invalid material. The profile needs a host that gives an issuer its inputs: a host that does not lists these issuers as not served.

## What is not there yet

- **A login to Vault in the `basic` profile.** It signs in with the token of the settings, as it did, and declares no input: a host that does not give inputs refuses a plugin that declares one. Only the `standard` profile reads the login that a person stored.
- **AWS credentials against AWS.** They are tested against a real Vault and an emulator of AWS (LocalStack), not against AWS itself.
- **Observing a revocation.** The plugin revokes and Vault answers when it is done; it does not declare that it can observe the state of a lease afterwards, so the revocation is *explicit* and not *verified*: Omniview shows that the plugin confirmed it, which it cannot check.
- **Ending a lease that Vault cannot end.** The token of a service account that already existed, and STS credentials, are good until they expire whatever is done to their leases, so Omniview is told only that the revocation is unknown.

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
