# Developing the plugin

## Layout

```
pkg/main.go              the plugin: settings, the issuers, serve
pkg/config/              the settings, and the client of the Vault server that they name (token from a file or the environment)
pkg/vault/               the requests to Vault (official client), its errors; vaulttest/ is a Vault in miniature for tests
pkg/issuer/              the issuers: candidates, issue, renew, revoke; how a failure reaches the host
pkg/internal/safefile/    reads the files that settings name (token, authorities): regular files only, bounded, never waiting for a writer
hack/env.sh              the local environment: a Vault development server, a kind cluster and LocalStack (an AWS emulator)
hack/kind/               what the Kubernetes engine needs of the cluster, and the policy of the plugin's token
hack/envtest/             tests of hack/env.sh against stand-ins for kind, docker and the rest (they run with go test)
plugin.yaml              the manifest (the credential capability)
```

The plugin is built like the other plugins: `go build -o bin/plugin ./pkg`. Every Go command here runs with `GOWORK=off` (the Makefile sets it).

## Tests

```sh
make check          # go vet, and go test ./... -count=1
```

The unit tests run the issuers behind the SDK's own transports (`credentialtest`, the test host of the plugin SDK) in front of `pkg/vault/vaulttest`, a small Vault server over TLS. It answers the way a real server does (its answers were recorded from Vault 1.21, including the errors), and it is a test double: it makes up tokens that no cluster accepts. The host that is scripted offers only what a development instance of Omniview offers today, for the basic profile, and everything, for the standard and the extended ones. `hack/envtest` runs `hack/env.sh` itself (`down` and `up`) with stand-ins for the tools that it drives, to test what it does to directories, clusters, containers and processes without making any.

### Against a real Vault and a real cluster

```sh
make env-up         # hack/env.sh up
make integration    # go test -tags integration ./pkg/issuer -run Integration
make env-down       # hack/env.sh down
```

`hack/env.sh up` takes about a minute (more the first time, when it pulls the image of LocalStack) and starts:

- `vault server -dev` on `127.0.0.1:18210` with TLS (a certificate authority in `.local/env/vault-tls`), in memory, with a root token that is made at start;
- a kind cluster named `omniview-vault`, with a service account for Vault and the rights that the Kubernetes secrets engine needs (`hack/kind/vault-rbac.yaml`);
- the Kubernetes secrets engine at `kubernetes/`, attached to that cluster (host, CA and the service account's token), with three roles: `view` (any namespace), `edit` (only `default`) and `existing` (tokens for the service account `ci`, which the script makes in `default`: Vault makes and deletes nothing for it);
- the policy `omniview-issuer` ([`hack/kind/vault-policy.hcl`](../hack/kind/vault-policy.hcl)) and a token with it, which is what the plugin signs in with, and a token with no useful policy, for the tests of a refusal.
- LocalStack (`localstack/localstack:3.8.1`, IAM and STS only) in a container named `omniview-vault-localstack` on `127.0.0.1:14566`, and Vault's AWS secrets engine at `aws/`, whose root credentials and `iam_endpoint` and `sts_endpoint` are that emulator's, with an engine lease of 30 minutes and two roles: `iam-demo` (an IAM user) and `assume-demo` (assumes a role that the script makes in the emulator). `OMNIVIEW_VAULT_LOCALSTACK=0` leaves it out, and the AWS tests are skipped.

Everything it records is under `.local/env` (git-ignored): the process ID of the Vault server, the name of the cluster, the ID of the LocalStack container, the private kubeconfig, the tokens (mode 0600). `hack/env.sh down` stops that process, deletes that cluster and removes that container, and nothing else: it refuses to touch a process that is not the Vault development server of this directory, and `up` refuses to adopt a cluster or a container of the same name that it did not start (`OMNIVIEW_VAULT_KIND_CLUSTER`, `OMNIVIEW_VAULT_PORT`, `OMNIVIEW_VAULT_KIND_IMAGE`, `OMNIVIEW_VAULT_MOUNT`, `OMNIVIEW_VAULT_LOCALSTACK_NAME`, `OMNIVIEW_VAULT_LOCALSTACK_PORT` and `OMNIVIEW_VAULT_LOCALSTACK_IMAGE` change the defaults). Nothing touches your kubeconfig or `~/.vault-token`.

Two rules make `down` safe to run. It deletes only a directory that it made: `up` writes a marker file (`.omniview-vault-env`) into the directory, and `up` and `down` refuse a directory that has files in it and no marker, so that `OMNIVIEW_VAULT_ENV_DIR` can never point them at somebody's files. And it deletes the record only when everything that was recorded is confirmed gone: a cluster that cannot be deleted, or whose deletion cannot be confirmed, leaves the directory in place, and `down` says so and fails, so that it can be run again (without the record, nothing would find the cluster). The cluster is deleted without first asking whether it is there, because `kind delete cluster` is happy to delete a cluster that is not, and a listing that fails or is cut short (`kind get clusters | grep -q` under `pipefail` fails when `grep` leaves the pipe early) must not decide that there is nothing to delete.

`hack/env.sh env` prints the exports that the integration tests read; `eval "$(hack/env.sh env)"` is what puts you at a shell that can use it:

```sh
eval "$(hack/env.sh env)"
export VAULT_ADDR="$OMNIVIEW_VAULT_ADDR" VAULT_CACERT="$OMNIVIEW_VAULT_CACERT" VAULT_TOKEN="$(cat "$OMNIVIEW_VAULT_ROOT_TOKEN_FILE")"
vault list kubernetes/roles
vault write kubernetes/creds/view kubernetes_namespace=default
```

The integration tests issue tokens through the plugin and use them against the cluster (`kubectl auth whoami`'s own request, and what the role may read), check the expiry against the token's own `exp`, look at what Vault says of the lease (it cannot be renewed), revoke and wait for the cluster to reject the token, and check what each refusal of Vault reaches Omniview as. For the role `existing` they check that the plugin does not say that it revoked the token (the extended profile answers that it cannot tell), and that the cluster goes on accepting the token for much longer than it takes to stop accepting that of a deleted service account, even after Vault itself has revoked the lease. The kind cluster is at a loopback address, which the plugin does not attest as the audience unless `kubernetes_audience` says it, and the tests check both. They are behind the `integration` build tag and the `OMNIVIEW_VAULT_INTEGRATION` variable, so `go test ./...` never runs them.

`integration_standard_test.go` runs the `standard` profile the same way: the role is the parameter of the request, the cluster accepts the token that Vault made for it (in one namespace and cluster-wide), the AWS credentials are the ones that the emulator knows for an IAM user's role and for an STS role, and the refusals reach Omniview as their classes.

The AWS integration tests (`integration_aws_test.go`) issue through the plugin from the real engine, whose calls to IAM and STS go to LocalStack: STS credentials are checked with `sts:GetCallerIdentity` (the emulator knows them as the session of the role that Vault assumed, with the session name that was asked), an IAM user's key is checked the same way, renewed and revoked (the IAM user is gone from the emulator afterwards), an engine lease that is longer than the cap is revoked and refused, and each refusal of Vault reaches Omniview as its class. What LocalStack enforces and what it does not: it keeps the users, keys and sessions that it is asked to make and names the identity of a key that it made; it does not check the signature of a request, and it does not refuse a key that it does not know (after a revocation it answers a default identity). So the tests show that the credentials are the ones Vault's role makes and that a revocation deletes the user, and cannot show that AWS refuses a request signed with a revoked key.

Things that the real servers taught, which the tests and the code rely on:

- Kubernetes does not make a token that lives less than 10 minutes, and Vault answers such a request with an HTTP 500, as it does for a namespace that does not exist. The plugin checks the first before asking.
- `sys/leases/revoke` returns before it has done anything unless it is asked for `sync`. The plugin asks, so that when a revocation returns the service account is gone. The cluster still takes a few seconds to stop accepting the token.
- STS credentials come with a lease in Vault, but revoking it does nothing to them (the engine's revoke skips STS), so the plugin reports that it cannot tell and not that it revoked them. Only an IAM user's key is revoked, by deleting the user.
- An IAM user's lease is the engine's `config/lease`; a request cannot shorten it. STS does not give credentials that live under 15 minutes.

## In a development instance of Omniview

The plugin is linked into a development workspace with the Kubernetes plugin (`feature/ui-next`, whose `docs/credentials.md` describes its credential slot and the switch that turns it on) and run against the local environment. `$DEV` is an `omniview-dev` built from a host checkout (`task --silent dev:cli:build`), `$COLLECTION` an empty directory, `$W` the workspace, `$V` the directory `.local/env`. The host serves issuers that declare TTL-bound revocation and no typed parameters, so the plugin runs in its default (basic) profile.

1. Register the sources and create the workspace, with this checkout as a repository of its own, and start it with the Kubernetes plugin's switch on the command (a plugin inherits the environment of the command that starts the host). The workspace reported `vault: requires v0.33.0, resolved v0.33.0 (verified)`:

   ```sh
   "$DEV" workspace init --root "$COLLECTION" --source omniview="$HOST" --source-ref omniview=main \
     --source kubernetes="$KUBERNETES" --source-ref kubernetes=origin/feature/ui-next --source vault="$PWD" --source-ref vault=main
   "$DEV" workspace create tryit --root "$COLLECTION" --plugin kubernetes --plugin vault --mode browser --live-frontend=false --watch=false
   OMNIVIEW_KUBERNETES_CREDENTIALS=1 "$DEV" workspace up tryit --root "$COLLECTION" --mode browser --live-frontend=false --watch=false
   ```

2. The host serves the issuer (`credentials issuers`: `vault  kubernetes  core.bearer/v1  yes`). Point the plugin at the local Vault (and say at which address your kubeconfig reaches the kind cluster, which is a loopback address that the plugin would not attest on its own: it is the address in `$V/kubeconfig`, which `eval "$(hack/env.sh env)"` puts in `$OMNIVIEW_VAULT_KUBERNETES_HOST`), and the Kubernetes plugin at the kind cluster's kubeconfig (a change to its `kubeconfigs` setting needs the plugin restarted):

   ```sh
   "$DEV" settings set --workspace "$W" --scope plugin --plugin vault --id address --value '"https://127.0.0.1:18210"' --wait
   "$DEV" settings set --workspace "$W" --scope plugin --plugin vault --id ca_file --value "\"$V/vault-tls/vault-ca.pem\"" --wait
   "$DEV" settings set --workspace "$W" --scope plugin --plugin vault --id token_file --value "\"$V/issuer-token\"" --wait
   "$DEV" settings set --workspace "$W" --scope plugin --plugin vault --id kubernetes_audience --value "[\"kubernetes=$OMNIVIEW_VAULT_KUBERNETES_HOST\"]" --wait
   "$DEV" settings set --workspace "$W" --scope plugin --plugin kubernetes --id kubeconfigs --value "[\"$V/kubeconfig\"]" --wait
   "$DEV" plugin dev restart kubernetes --workspace "$W" --wait
   "$DEV" credentials candidates --workspace "$W" --issuer-plugin vault --issuer kubernetes
   ```

   The candidates are the roles of the engine, with the address that you gave for the kind cluster as their target claim. (Without that setting they name no target: the engine's address is a loopback one, and Omniview pins the first address that the Kubernetes plugin reports instead.)

3. Make a credential from a role (cluster-wide, so that the Kubernetes plugin can list namespaces), bind it to the kind connection, and start the connection (the connection's ID is read with the runtime call `ListConnections`, and it is started with `StartConnection`, as the Kubernetes plugin's `docs/credentials.md` shows):

   ```sh
   printf '%s' '{"candidate":"kubernetes/creds/view?cluster_role_binding=true","maxLeaseSeconds":"3600"}' |
     "$DEV" credentials create-issued --workspace "$W" --plugin kubernetes --issuer-plugin vault --issuer kubernetes --label "vault: view, cluster-wide" --parameters-file -
   "$DEV" credentials bind --workspace "$W" --plugin kubernetes --connection "$CONNECTION" --slot access --credential "$CREDENTIAL" --apply now
   ```

   `StartConnection` answered `CONNECTED`; `credentials list` showed the recipe `active` with an expiry an hour away, and Vault held one lease under `kubernetes/creds/view/`.

4. Revoke that lease in Vault (`vault write sys/leases/revoke lease_id=... sync=true`, as an administrator) and wait a few seconds. The next `CheckConnection` answered `UNAUTHORIZED`: the plugin presents the token that Vault made, and not the client certificate of the kubeconfig, which would have gone on working. The host then asked for a new lease: `credentials list` showed a new expiry, Vault a new lease, and `CheckConnection` answered `CONNECTED` again.

`integration_standard_test.go` runs the `standard` profile against the real stack through the SDK's test host, with the Vault login as the input: the token of the login is the one Vault sees; a token whose policy refuses, and a token made without the default policy (`vault token create -no-default-policy`) whose policy does not allow `auth/token/lookup-self`, are access for a person to grant; a token that Vault does not know (never made, revoked or expired) is a sign-in, and both name the input `vault`; and a login of half an hour is the limit of a lease that the role would make for an hour.

The `standard` profile was also run in a development instance, with a host that gives issuers their inputs (omniviewdev/omniview#988 to #990), this plugin and the Kubernetes plugin (`feature/ui-next` at `45ce868`), started with `OMNIVIEW_KUBERNETES_CREDENTIALS=1 OMNIVIEW_VAULT_ISSUER_PROFILE=standard`. A `vault.token/v1` credential was stored with `credentials create` (the address and the token on standard input), and a recipe was made with `credentials create-issued --issuer-plugin vault --issuer kubernetes ... --input vault=CREDENTIAL_ID` (the role and the namespace as its issuer parameters) and bound to the kind connection. `StartConnection` answered `CONNECTED`, Vault held the lease and the cluster the service account that it made. Deleting the stored token credential left the recipe `needs-attention (input-gone: vault)` and the connection `UNAUTHORIZED`; a new credential, a new recipe over it and a new binding connected it again. A token that Vault does not know made the recipe `issuing (input-sign-in: vault)` and the credential that held it `needs-attention`, and replacing its material made the recipe `active` within a second. The AWS issuer is listed as served and offers its mount, but no recipe of it could be made, because no plugin in that workspace has a slot for `core.aws-credentials/v1`.

Not run in a host: the `extended` profile, a token made without the default policy (the integration tests run that against Vault), and a renewal (the Kubernetes engine's leases cannot be renewed, and nothing consumes the AWS credentials). The lease-maximum tests (`integration_lease_max_test.go`) set the AWS engine's `config/lease` to a lease of 10 seconds and a `lease_max` of 25 (and put it back), renew through the plugin as the host does until Vault caps the lease, and check that the plugin delivers the capped lease as one that cannot be renewed, that a new key can be had, and that the old key's IAM user goes with its lease; they take about 25 seconds each. The host's rules for what is final are written in the tests as `parked`.

## Packaging

```sh
make package        # dist/vault-<os>_<arch>.tar.gz for the platforms of the marketplace
```

Each archive holds `plugin.yaml`, `README.md` and `bin/plugin`.
