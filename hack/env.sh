#!/usr/bin/env bash
#
# The local environment for developing and testing the plugin against a real Vault: a Vault development
# server on the loopback interface (with TLS), a kind cluster that Vault's Kubernetes secrets engine
# manages, and LocalStack (an emulator of AWS's IAM and STS) that Vault's AWS secrets engine is attached to.
#
#   hack/env.sh up       start Vault, the cluster and LocalStack, configure the engines, create the roles and tokens
#   hack/env.sh down     stop what `up` started, and nothing else
#   hack/env.sh status   say what is running
#   hack/env.sh env      print the exports that the integration tests read (eval "$(hack/env.sh env)")
#
# Everything lives under .local/env (OMNIVIEW_VAULT_ENV_DIR): the process ID of the Vault server, the name
# of the cluster, the ID of the LocalStack container, the private kubeconfig, the Vault certificate authority
# and the tokens. `down` stops the process, deletes the cluster and removes the container that were recorded
# there, and never one that it did not start: a cluster or a container of the same name that is not recorded
# is refused by `up`.
#
# Two rules keep `down` from doing harm:
#
#   - It only ever deletes a directory that this script made. `up` writes a marker file into the directory
#     (.omniview-vault-env), and `up` and `down` refuse a directory that has files in it and no marker, so
#     that OMNIVIEW_VAULT_ENV_DIR cannot point them at something that is somebody's.
#   - It deletes the record only when everything recorded is confirmed gone. A cluster that cannot be
#     deleted, or whose deletion cannot be confirmed, leaves the record in place, and `down` says so and
#     fails, so that it can be run again; without the record nothing would find the cluster.
#
# The Vault server is for development only: its storage is in memory and its tokens are written to files
# that only you can read. Nothing here touches your kubeconfig, your Vault token helper or ~/.vault-token.
#
# Requirements: vault, kind, kubectl, docker and jq (and curl, for LocalStack).

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STATE_DIR="${OMNIVIEW_VAULT_ENV_DIR:-$ROOT/.local/env}"
case "$STATE_DIR" in
  /*) ;;
  *) STATE_DIR="$PWD/$STATE_DIR" ;;
esac
STATE_DIR="${STATE_DIR%/}"
STATE_FILE="$STATE_DIR/state.env"
MARKER_NAME=".omniview-vault-env"
MARKER="$STATE_DIR/$MARKER_NAME"
MARKER_TEXT="omniview-vault local environment: the files in this directory belong to hack/env.sh"
PORT="${OMNIVIEW_VAULT_PORT:-18210}"
CLUSTER="${OMNIVIEW_VAULT_KIND_CLUSTER:-omniview-vault}"
KIND_IMAGE="${OMNIVIEW_VAULT_KIND_IMAGE:-kindest/node:v1.34.0}"
MOUNT="${OMNIVIEW_VAULT_MOUNT:-kubernetes}"

export KIND_EXPERIMENTAL_PROVIDER=docker

say() { printf '%s\n' "$*" >&2; }
die() { say "error: $*"; exit 1; }

need() {
  local tool
  for tool in "$@"; do
    command -v "$tool" >/dev/null 2>&1 || die "$tool is required and is not on PATH"
  done
}

# has_marker says whether the state directory is one that this script made.
has_marker() {
  [ -f "$MARKER" ] && [ ! -L "$MARKER" ] && [ "$(head -n 1 "$MARKER" 2>/dev/null)" = "$MARKER_TEXT" ]
}

# guard_state_dir refuses a state directory that cannot be one of this script's: no name, the home directory, the repository, or a
# symbolic link (which `rm -rf` would remove without removing what it leads to).
guard_state_dir() {
  case "$STATE_DIR" in
    "" | "${HOME:-}" | "$ROOT") die "OMNIVIEW_VAULT_ENV_DIR names '$STATE_DIR', which is not a place for this script's files" ;;
  esac
  if [ -L "$STATE_DIR" ]; then
    die "$STATE_DIR is a symbolic link; name the directory itself"
  fi
}

# claim_state_dir makes the state directory, or takes over one that this script made before. A directory that exists, has files in it
# and has no marker is somebody else's: it is not written to, not changed and not deleted.
claim_state_dir() {
  guard_state_dir
  if [ -e "$STATE_DIR" ]; then
    [ -d "$STATE_DIR" ] || die "$STATE_DIR exists and is not a directory"
    if ! has_marker && [ -n "$(ls -A "$STATE_DIR")" ]; then
      die "$STATE_DIR exists, is not empty and was not made by this script (it has no $MARKER_NAME), so it is left alone; set OMNIVIEW_VAULT_ENV_DIR to a directory that does not exist"
    fi
  else
    mkdir -p "$STATE_DIR"
  fi
  chmod 700 "$STATE_DIR"
  if ! has_marker; then
    printf '%s\n' "$MARKER_TEXT" >"$MARKER"
  fi
}

# State is a file of NAME=value lines that this script wrote itself, so it is read as shell: and it is read only from a directory that
# this script made.
state_load() {
  if has_marker && [ -f "$STATE_FILE" ]; then
    # shellcheck disable=SC1090
    . "$STATE_FILE"
  fi
}

state_set() {
  local name="$1" value="$2" tmp
  has_marker || die "refusing to write into $STATE_DIR: it was not made by this script"
  tmp="$STATE_FILE.tmp"
  if [ -f "$STATE_FILE" ]; then
    grep -v "^$name=" "$STATE_FILE" >"$tmp" || true
  else
    : >"$tmp"
  fi
  printf '%s=%q\n' "$name" "$value" >>"$tmp"
  mv "$tmp" "$STATE_FILE"
}

# A process is the Vault server that this script started only if its command line says so, and says that its certificates are in this
# environment's directory: a process ID that was reused by another program, or another environment's Vault, is never signalled.
is_our_vault() {
  local pid="$1" command
  [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null || return 1
  command="$(ps -ww -p "$pid" -o command= 2>/dev/null || true)"
  case "$command" in
    *vault*server*"-dev-tls-cert-dir=$STATE_DIR/vault-tls"*) return 0 ;;
  esac
  return 1
}

# kind_has NAME says whether kind has a cluster of that name: 0 it does, 1 it does not, 2 kind could not say. The listing is read in
# full before it is searched. `kind get clusters | grep -q` ends the pipe as soon as grep has its match, and the writer that is left
# with a closed pipe is killed, which under pipefail turns a cluster that is there into one that is not.
kind_has() {
  local listing
  listing="$(kind get clusters 2>/dev/null)" || return 2
  if grep -Fxq -- "$1" <<<"$listing"; then
    return 0
  fi
  return 1
}

# docker_exists REF says whether docker has a container of that name or ID: 0 it does, 1 it does not, 2 docker could not say (it is not
# running, or it did not answer).
docker_exists() {
  local answer
  if answer="$(docker inspect --type container -f '{{.Id}}' "$1" 2>&1)"; then
    return 0
  fi
  case "$answer" in
    *[Nn]o\ such*) return 1 ;;
  esac
  return 2
}

# vault runs the Vault client against the development server.
vault_cli() {
  VAULT_ADDR="$VAULT_ADDR_VALUE" VAULT_CACERT="$STATE_DIR/vault-tls/vault-ca.pem" VAULT_TOKEN="$(cat "$STATE_DIR/root-token")" vault "$@"
}

kubectl_cli() {
  kubectl --kubeconfig "$STATE_DIR/kubeconfig" "$@"
}

random_hex() {
  od -An -N16 -tx1 /dev/urandom | tr -d ' \n'
}

start_vault() {
  state_load
  if is_our_vault "${VAULT_PID:-}"; then
    say "vault: already running (pid $VAULT_PID)"
    return
  fi
  if (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; then
    die "something already listens on 127.0.0.1:$PORT; set OMNIVIEW_VAULT_PORT to another port"
  fi
  rm -rf "$STATE_DIR/vault-tls"
  mkdir -p "$STATE_DIR/vault-tls"
  chmod 700 "$STATE_DIR" "$STATE_DIR/vault-tls"
  umask 077
  random_hex >"$STATE_DIR/root-token"
  say "vault: starting a development server on 127.0.0.1:$PORT"
  # The root token goes in the environment of the server, not on its command line, where any user could read it.
  VAULT_DEV_ROOT_TOKEN_ID="$(cat "$STATE_DIR/root-token")" nohup vault server -dev -dev-tls -dev-tls-cert-dir="$STATE_DIR/vault-tls" \
    -dev-listen-address="127.0.0.1:$PORT" -dev-no-store-token >"$STATE_DIR/vault.log" 2>&1 &
  local pid=$!
  state_set VAULT_PID "$pid"
  state_set VAULT_ADDR_VALUE "https://127.0.0.1:$PORT"
  VAULT_PID="$pid"
  VAULT_ADDR_VALUE="https://127.0.0.1:$PORT"
  local waited=0
  until [ -s "$STATE_DIR/vault-tls/vault-ca.pem" ] && vault_cli status >/dev/null 2>&1; do
    is_our_vault "$pid" || { tail -n 20 "$STATE_DIR/vault.log" >&2; die "vault exited while starting"; }
    waited=$((waited + 1))
    [ "$waited" -le 60 ] || die "vault did not become ready in 30 seconds (see $STATE_DIR/vault.log)"
    sleep 0.5
  done
  say "vault: ready (pid $pid)"
}

start_cluster() {
  state_load
  local found=0
  # The name is recorded before the cluster exists, so that `down` finds what a failed `up` left.
  if [ "${KIND_CLUSTER:-}" != "$CLUSTER" ]; then
    kind_has "$CLUSTER" || found=$?
    case "$found" in
      0) die "a kind cluster named $CLUSTER exists and was not started by this script; set OMNIVIEW_VAULT_KIND_CLUSTER to another name" ;;
      1) ;;
      *) die "kind could not list its clusters, so it is not known whether one named $CLUSTER exists" ;;
    esac
    state_set KIND_CLUSTER "$CLUSTER"
  fi
  found=0
  kind_has "$CLUSTER" || found=$?
  case "$found" in
    0)
      say "kind: cluster $CLUSTER exists"
      kind export kubeconfig --name "$CLUSTER" --kubeconfig "$STATE_DIR/kubeconfig" >/dev/null
      ;;
    1)
      say "kind: creating cluster $CLUSTER ($KIND_IMAGE)"
      kind create cluster --name "$CLUSTER" --image "$KIND_IMAGE" --kubeconfig "$STATE_DIR/kubeconfig" --wait 180s >/dev/null
      ;;
    *) die "kind could not list its clusters" ;;
  esac
  chmod 600 "$STATE_DIR/kubeconfig"
}

# configure attaches Vault's Kubernetes secrets engine to the cluster and makes what the plugin needs of
# Vault: the roles, a policy and a token with that policy. It can run again on a running environment.
configure() {
  state_load
  local host jwt waited=0
  kubectl_cli apply -f "$ROOT/hack/kind/vault-rbac.yaml" >/dev/null
  until jwt="$(kubectl_cli -n omniview-vault get secret vault-secrets-token -o json | jq -er '.data.token // empty | @base64d')"; do
    waited=$((waited + 1))
    [ "$waited" -le 60 ] || die "the service account token of Vault was not made in 30 seconds"
    sleep 0.5
  done
  host="$(kubectl_cli config view --raw --minify -o json | jq -er '.clusters[0].cluster.server')"
  kubectl_cli config view --raw --minify -o json | jq -er '.clusters[0].cluster["certificate-authority-data"] | @base64d' >"$STATE_DIR/kubernetes-ca.pem"

  if ! vault_cli secrets list -format=json | jq -e --arg m "$MOUNT/" 'has($m)' >/dev/null; then
    vault_cli secrets enable -path="$MOUNT" kubernetes >/dev/null
  fi
  printf '%s' "$jwt" | vault_cli write "$MOUNT/config" kubernetes_host="$host" \
    kubernetes_ca_cert=@"$STATE_DIR/kubernetes-ca.pem" service_account_jwt=- disable_local_ca_jwt=true >/dev/null

  # `view` makes a service account that can read most of what is in the namespace it is made in (or in the
  # whole cluster, when the request asks for a cluster role binding).
  vault_cli write "$MOUNT/roles/view" allowed_kubernetes_namespaces='*' kubernetes_role_name=view \
    kubernetes_role_type=ClusterRole token_default_ttl=1h token_max_ttl=8h >/dev/null
  # `edit` is the same for a role that may change things; it is only allowed in the default namespace.
  vault_cli write "$MOUNT/roles/edit" allowed_kubernetes_namespaces=default kubernetes_role_name=edit \
    kubernetes_role_type=ClusterRole token_default_ttl=30m token_max_ttl=2h >/dev/null
  # `existing` makes tokens for a service account that is already there (`ci`) and creates nothing. Vault has nothing to delete when
  # such a lease is revoked, so the token stays valid until it expires: the case that the plugin must not report as revoked.
  kubectl_cli get serviceaccount ci --namespace default >/dev/null 2>&1 || kubectl_cli create serviceaccount ci --namespace default >/dev/null
  vault_cli write "$MOUNT/roles/existing" service_account_name=ci allowed_kubernetes_namespaces=default token_default_ttl=1h >/dev/null

  vault_cli policy write omniview-issuer "$ROOT/hack/kind/vault-policy.hcl" >/dev/null
  vault_cli token create -policy=omniview-issuer -orphan -ttl=72h -display-name=omniview-vault-plugin -format=json |
    jq -er '.auth.client_token' >"$STATE_DIR/issuer-token"
  # A token that has no policy of use, for the tests of what happens when Vault refuses.
  vault_cli token create -policy=default -orphan -ttl=72h -display-name=omniview-vault-denied -format=json |
    jq -er '.auth.client_token' >"$STATE_DIR/denied-token"
  chmod 600 "$STATE_DIR"/*-token
  state_set KUBERNETES_HOST "$host"
}

# The AWS emulator that Vault's AWS secrets engine is attached to: LocalStack, with IAM and STS only, on the loopback interface.
# OMNIVIEW_VAULT_LOCALSTACK=0 leaves it out (the Kubernetes parts do not need it).
LOCALSTACK="${OMNIVIEW_VAULT_LOCALSTACK:-1}"
LOCALSTACK_IMAGE="${OMNIVIEW_VAULT_LOCALSTACK_IMAGE:-localstack/localstack:3.8.1}"
LOCALSTACK_NAME="${OMNIVIEW_VAULT_LOCALSTACK_NAME:-omniview-vault-localstack}"
LOCALSTACK_PORT="${OMNIVIEW_VAULT_LOCALSTACK_PORT:-14566}"
AWS_MOUNT="${OMNIVIEW_VAULT_AWS_MOUNT:-aws}"
AWS_ROLE_ARN="arn:aws:iam::000000000000:role/omniview-vault-demo"

# start_localstack starts the emulator. The ID of its container is recorded, and `down` removes that container and no other.
start_localstack() {
  if [ "$LOCALSTACK" != "1" ]; then
    say "localstack: left out (OMNIVIEW_VAULT_LOCALSTACK=$LOCALSTACK)"
    return 0
  fi
  state_load
  if [ -z "${LOCALSTACK_ID:-}" ]; then
    local found=0
    docker_exists "$LOCALSTACK_NAME" || found=$?
    case "$found" in
      0) die "a container named $LOCALSTACK_NAME exists and this script did not start it; set OMNIVIEW_VAULT_LOCALSTACK_NAME to another name" ;;
      1) ;;
      *) die "docker could not say whether a container named $LOCALSTACK_NAME exists" ;;
    esac
    if (exec 3<>"/dev/tcp/127.0.0.1/$LOCALSTACK_PORT") 2>/dev/null; then
      die "something listens on 127.0.0.1:$LOCALSTACK_PORT already; set OMNIVIEW_VAULT_LOCALSTACK_PORT to another port"
    fi
    say "localstack: starting $LOCALSTACK_IMAGE on 127.0.0.1:$LOCALSTACK_PORT"
    LOCALSTACK_ID="$(docker run -d --name "$LOCALSTACK_NAME" -p "127.0.0.1:$LOCALSTACK_PORT:4566" -e SERVICES=iam,sts -e DEBUG=0 "$LOCALSTACK_IMAGE")"
    state_set LOCALSTACK_ID "$LOCALSTACK_ID"
  fi
  local waited=0
  until curl -fsS "http://127.0.0.1:$LOCALSTACK_PORT/_localstack/health" >/dev/null 2>&1; do
    waited=$((waited + 1))
    if [ "$waited" -gt 120 ]; then
      docker logs --tail 20 "$LOCALSTACK_ID" >&2 || true
      die "localstack was not ready after 2 minutes"
    fi
    sleep 1
  done
  say "localstack: ready"
}

# configure_aws attaches the AWS secrets engine to the emulator, with the roles of the tests: one that makes an IAM user and an
# access key, one that assumes a role. The emulator takes any root credentials, and the engine is given its endpoint for IAM and STS.
configure_aws() {
  if [ "$LOCALSTACK" != "1" ]; then
    return 0
  fi
  state_load
  local endpoint="http://127.0.0.1:$LOCALSTACK_PORT"
  docker exec "$LOCALSTACK_ID" awslocal iam create-role --role-name omniview-vault-demo \
    --assume-role-policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}]}' >/dev/null
  if ! vault_cli secrets list -format=json | jq -e --arg m "$AWS_MOUNT/" 'has($m)' >/dev/null; then
    vault_cli secrets enable -path="$AWS_MOUNT" aws >/dev/null
  fi
  vault_cli write "$AWS_MOUNT/config/root" access_key=test secret_key=test region=us-east-1 \
    iam_endpoint="$endpoint" sts_endpoint="$endpoint" max_retries=1 >/dev/null
  vault_cli write "$AWS_MOUNT/config/lease" lease=30m lease_max=1h >/dev/null
  vault_cli write "$AWS_MOUNT/roles/iam-demo" credential_type=iam_user \
    policy_document='{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:ListAllMyBuckets","Resource":"*"}]}' >/dev/null
  vault_cli write "$AWS_MOUNT/roles/assume-demo" credential_type=assumed_role role_arns="$AWS_ROLE_ARN" \
    default_sts_ttl=1h max_sts_ttl=2h >/dev/null
  state_set AWS_ENDPOINT "$endpoint"
}

cmd_up() {
  need vault kind kubectl docker jq
  claim_state_dir
  start_vault
  start_cluster
  start_localstack
  configure
  configure_aws
  say ""
  say "ready. Use it with:"
  say "  eval \"\$($0 env)\""
  say "  go test -tags integration ./pkg/... -run Integration -count=1"
  say "and stop it with: $0 down"
}

# stop_vault stops the Vault development server that `up` recorded, and is done when no such process is left. A process ID that is not
# that server any more (it is gone, or the number was reused) is not signalled, and is not a server of this environment that is left.
stop_vault() {
  local pid="$VAULT_PID" waited=0
  if ! kill -0 "$pid" 2>/dev/null; then
    say "vault: pid $pid is gone"
    return 0
  fi
  if ! is_our_vault "$pid"; then
    say "vault: pid $pid is not the Vault development server of this environment (its ID was reused); not signalled"
    return 0
  fi
  say "vault: stopping pid $pid"
  kill "$pid" 2>/dev/null || true
  while kill -0 "$pid" 2>/dev/null; do
    waited=$((waited + 1))
    if [ "$waited" -gt 40 ]; then
      kill -9 "$pid" 2>/dev/null || true
      break
    fi
    sleep 0.25
  done
  waited=0
  while kill -0 "$pid" 2>/dev/null; do
    waited=$((waited + 1))
    if [ "$waited" -gt 20 ]; then
      say "vault: pid $pid did not stop"
      return 1
    fi
    sleep 0.25
  done
  return 0
}

# delete_cluster deletes the kind cluster that `up` recorded, and is done when kind confirms that it is gone. `kind delete cluster`
# succeeds for a cluster that is not there, so it is not asked first whether the cluster is: a listing that failed or was cut short
# must never be what decides that there is nothing to delete.
delete_cluster() {
  local found=0
  if ! command -v kind >/dev/null 2>&1; then
    say "kind: it is not on PATH, so cluster $KIND_CLUSTER cannot be deleted"
    return 1
  fi
  say "kind: deleting cluster $KIND_CLUSTER"
  if ! kind delete cluster --name "$KIND_CLUSTER" --kubeconfig "$STATE_DIR/kubeconfig" >/dev/null; then
    say "kind: cluster $KIND_CLUSTER could not be deleted"
    return 1
  fi
  kind_has "$KIND_CLUSTER" || found=$?
  case "$found" in
    1) return 0 ;;
    0) say "kind: cluster $KIND_CLUSTER is still there after it was deleted"; return 1 ;;
    *) say "kind: could not confirm that cluster $KIND_CLUSTER is gone"; return 1 ;;
  esac
}

# remove_localstack removes the LocalStack container that `up` recorded, by its ID, and is done when docker confirms that it is gone.
# A container of that ID that is not named as this script named it is not one that was started here, and is left.
remove_localstack() {
  local ref="$LOCALSTACK_ID" found=0 name
  if ! command -v docker >/dev/null 2>&1; then
    say "localstack: docker is not on PATH, so container $LOCALSTACK_NAME cannot be removed"
    return 1
  fi
  docker_exists "$ref" || found=$?
  case "$found" in
    1) say "localstack: container $LOCALSTACK_NAME is already gone"; return 0 ;;
    0) ;;
    *) say "localstack: docker could not say whether container $LOCALSTACK_NAME exists"; return 1 ;;
  esac
  if ! name="$(docker inspect --type container -f '{{.Name}}' "$ref" 2>/dev/null)"; then
    say "localstack: docker could not say what container $ref is"
    return 1
  fi
  if [ "$name" != "/$LOCALSTACK_NAME" ]; then
    say "localstack: container $ref is not named $LOCALSTACK_NAME; not removed"
    return 0
  fi
  say "localstack: removing container $LOCALSTACK_NAME"
  if ! docker rm -f "$ref" >/dev/null; then
    say "localstack: container $LOCALSTACK_NAME could not be removed"
    return 1
  fi
  found=0
  docker_exists "$ref" || found=$?
  if [ "$found" -ne 1 ]; then
    say "localstack: could not confirm that container $LOCALSTACK_NAME is gone"
    return 1
  fi
  return 0
}

cmd_down() {
  guard_state_dir
  if [ ! -e "$STATE_DIR" ]; then
    say "nothing was running ($STATE_DIR does not exist)"
    return 0
  fi
  has_marker || die "$STATE_DIR was not made by this script (it has no $MARKER_NAME), so it is left alone"
  state_load
  local kept=0 recorded=0
  if [ -n "${VAULT_PID:-}" ]; then
    recorded=1
    stop_vault || kept=1
  fi
  if [ -n "${KIND_CLUSTER:-}" ]; then
    recorded=1
    delete_cluster || kept=1
  fi
  if [ -n "${LOCALSTACK_ID:-}" ]; then
    recorded=1
    remove_localstack || kept=1
  fi
  if [ "$kept" -ne 0 ]; then
    say "something that was recorded was not stopped: its record stays in $STATE_DIR; fix what is said above and run \`$0 down\` again"
    return 1
  fi
  # The marker was checked above, and nothing else is deleted: the directory is one that this script made.
  rm -rf -- "$STATE_DIR"
  if [ "$recorded" -eq 1 ]; then say "stopped"; else say "nothing was running"; fi
}

cmd_status() {
  state_load
  local found=0
  if is_our_vault "${VAULT_PID:-}"; then
    say "vault: running, pid $VAULT_PID, ${VAULT_ADDR_VALUE:-}"
  else
    say "vault: not running"
  fi
  if [ -n "${KIND_CLUSTER:-}" ]; then
    kind_has "$KIND_CLUSTER" || found=$?
    case "$found" in
      0) say "kind: cluster $KIND_CLUSTER exists" ;;
      1) say "kind: no cluster of this environment" ;;
      *) say "kind: could not tell whether cluster $KIND_CLUSTER exists" ;;
    esac
  else
    say "kind: no cluster of this environment"
  fi
  if [ -n "${LOCALSTACK_ID:-}" ] && [ "$(docker inspect --type container -f '{{.State.Running}}' "$LOCALSTACK_ID" 2>/dev/null || true)" = "true" ]; then
    say "localstack: running, container $LOCALSTACK_NAME, ${AWS_ENDPOINT:-}"
  else
    say "localstack: not running"
  fi
}

# env prints what the integration tests and a person at a shell need to reach the environment.
cmd_env() {
  state_load
  [ -n "${VAULT_ADDR_VALUE:-}" ] || die "the environment is not up (run: $0 up)"
  printf 'export OMNIVIEW_VAULT_INTEGRATION=1\n'
  printf 'export OMNIVIEW_VAULT_ADDR=%q\n' "$VAULT_ADDR_VALUE"
  printf 'export OMNIVIEW_VAULT_CACERT=%q\n' "$STATE_DIR/vault-tls/vault-ca.pem"
  printf 'export OMNIVIEW_VAULT_TOKEN_FILE=%q\n' "$STATE_DIR/issuer-token"
  printf 'export OMNIVIEW_VAULT_DENIED_TOKEN_FILE=%q\n' "$STATE_DIR/denied-token"
  printf 'export OMNIVIEW_VAULT_ROOT_TOKEN_FILE=%q\n' "$STATE_DIR/root-token"
  printf 'export OMNIVIEW_VAULT_MOUNT=%q\n' "$MOUNT"
  printf 'export OMNIVIEW_VAULT_KUBECONFIG=%q\n' "$STATE_DIR/kubeconfig"
  printf 'export OMNIVIEW_VAULT_KUBERNETES_HOST=%q\n' "${KUBERNETES_HOST:-}"
  printf 'export OMNIVIEW_VAULT_KUBERNETES_CA=%q\n' "$STATE_DIR/kubernetes-ca.pem"
  if [ -n "${AWS_ENDPOINT:-}" ]; then
    printf 'export OMNIVIEW_VAULT_AWS_ENDPOINT=%q\n' "$AWS_ENDPOINT"
    printf 'export OMNIVIEW_VAULT_AWS_MOUNT=%q\n' "$AWS_MOUNT"
    printf 'export OMNIVIEW_VAULT_AWS_ROLE_ARN=%q\n' "$AWS_ROLE_ARN"
  fi
}

case "${1:-}" in
  up) cmd_up ;;
  down) cmd_down ;;
  status) cmd_status ;;
  env) cmd_env ;;
  *)
    say "usage: $0 up|down|status|env"
    exit 2
    ;;
esac
