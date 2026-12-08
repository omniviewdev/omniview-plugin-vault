// Package envtest tests hack/env.sh, the script that starts and stops the local environment of the integration tests, with stand-ins
// for the tools that it drives (kind, docker, vault, kubectl and jq). What is tested is what `down` and `up` do to the files, the
// clusters, the containers and the processes that they are pointed at, which is where a mistake costs something.
package envtest
