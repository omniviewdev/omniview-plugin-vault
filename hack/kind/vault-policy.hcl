# What the plugin's Vault token may do: list and read the roles of the Kubernetes secrets engine, read the
# engine's configuration (the cluster it is attached to), ask for credentials, and renew, look up and revoke
# the leases that it was given. Nothing else in Vault.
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
