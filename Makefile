.PHONY: build test vet check package install env-up env-down env-status integration

# Every Go subprocess uses this module, never an enclosing go.work or GOFLAGS.
override export GOWORK := off
override export GOFLAGS :=
export OMNIVIEW_DEV_CLI

VERSION ?= $(shell sed -n 's/^version:[[:space:]]*//p' plugin.yaml | head -n 1)

build:
	rm -rf bin && mkdir bin && go build -o bin/plugin ./pkg

test:
	go test ./... -count=1

vet:
	go vet ./...
	go vet -tags integration ./...

check: vet test

# One archive per platform, as the marketplace takes them.
package:
	scripts/release.sh $(VERSION)

# The live development host owns source validation, the build and the transactional installation.
install:
	hack/install.sh

# ── Local environment: a Vault development server and a kind cluster ──────────

env-up:
	hack/env.sh up

env-down:
	hack/env.sh down

env-status:
	hack/env.sh status

# Runs the integration tests against the local environment (make env-up first).
integration:
	@set -eu; eval "$$(hack/env.sh env)"; go test -tags integration ./pkg/issuer -run Integration -count=1 -v
