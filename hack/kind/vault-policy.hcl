# What the plugin's Vault token may do: list and read the roles of the Kubernetes secrets engine, read the
# engine's configuration (the cluster it is attached to), ask for credentials, renew, look up and revoke
# the leases that it was given, and look up its own token. Nothing else in Vault.
path "kubernetes/roles" {
  capabilities = ["list"]
}

path "kubernetes/roles/*" {
  capabilities = ["read"]
}

path "kubernetes/config" {
  capabilities = ["read"]
}

path "kubernetes/creds/*" {
  capabilities = ["create", "update"]
}

path "sys/leases/lookup" {
  capabilities = ["update"]
}

path "sys/leases/renew" {
  capabilities = ["update"]
}

path "sys/leases/revoke" {
  capabilities = ["update"]
}

# The standard profile asks the token how long it has to live, to keep a lease within it. Vault's default policy allows that; a token
# made without the default policy (-no-default-policy) needs it here.
path "auth/token/lookup-self" {
  capabilities = ["read"]
}

# The AWS secrets engine (the same token makes AWS credentials too): the roles, and credentials by either path.
path "aws/roles" {
  capabilities = ["list"]
}

path "aws/roles/*" {
  capabilities = ["read"]
}

path "aws/creds/*" {
  capabilities = ["create", "update"]
}

path "aws/sts/*" {
  capabilities = ["create", "update"]
}
