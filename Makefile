.PHONY: check test smoke local reader check-local msn
.DEFAULT_GOAL := check

MUA ?= mua
MUS ?= $(shell command -v mus || echo msu)
MSN := .mship/msn/mship-auth

check:
	$(MUA) vet --all
	go vet ./...
	$(MUS) vet design/auth.msn $(MSN).msn

msn:
	$(MUS) static $(MSN).msn -o $(MSN).svg --theme blueprint --board clean --no-packets --density spacious --crossings gap

.PHONY: run
run:
	@case "$${MSA_ENV:-local}" in \
	  local|stage|prod) $(MAKE) "$${MSA_ENV:-local}" ;; \
	  *) echo "MSA_ENV must be local, stage or prod" >&2; exit 2 ;; \
	esac

test:
	go test ./...

smoke:
	./smoke-tests/run.sh

# Local and test deployments must never share the same signing key.
.mship/secrets/mock-signing.pem .mship/secrets/stage-signing.pem:
	@set -eu; umask 077; mkdir -p .mship/secrets; \
	tmp=$$(mktemp .mship/secrets/.signing.XXXXXX); \
	trap 'rm -f "$$tmp"' EXIT; \
	openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$$tmp"; \
	ln "$$tmp" "$@"

local check-local: .mship/secrets/mock-signing.pem
	MSA_ROOT=. MSA_ENV=local AUTH_MODE=primary AUTH_DEV_MODE=true go run ./cmd/mship-auth $(if $(filter check-local,$@),-check)

reader:
	MSA_ROOT=. MSA_ENV=local AUTH_MODE=reader AUTH_DEV_MODE=true AUTH_ADDR=127.0.0.1:8081 go run ./cmd/mship-auth

.PHONY: story
story:
	go test -count=1 -v ./internal/in/httpapi -run '^TestIAMStory$$'

# Staging needs a real HTTPS origin and dedicated provider credentials.
.PHONY: init-stage check-stage stage
init-stage: .mship/secrets/stage-signing.pem
	@umask 077; test -e .mship/secrets/stage.env || cp io/stage.env.example .mship/secrets/stage.env

check-stage stage: init-stage
	MSA_ROOT=. MSA_ENV=stage AUTH_MODE=primary AUTH_DEV_MODE=false go run ./cmd/mship-auth $(if $(filter check-stage,$@),-check)

.PHONY: setup-stage-mail stage-local check-stage-local stage-outbox check-stage-outbox prod check-prod
setup-stage-mail: init-stage
	@python3 io/stage-mail.py

# Use the existing Google web client's loopback redirect. No development UI or mock.
STAGE_LOOPBACK = MSA_ROOT=. MSA_ENV=stage AUTH_MODE=primary AUTH_DEV_MODE=false AUTH_STAGE_LOOPBACK=true AUTH_ADDR=127.0.0.1:8080 AUTH_PUBLIC_URL=http://127.0.0.1:8080
# Resolve delivery from the same MSA settings as the service, including process overrides.
stage-local check-stage-local: init-stage
	$(STAGE_LOOPBACK) AUTH_STAGE_MAILER=auto go run ./cmd/mship-auth $(if $(filter check-stage-local,$@),-check)

stage-outbox check-stage-outbox: init-stage
	$(STAGE_LOOPBACK) AUTH_STAGE_MAILER=outbox go run ./cmd/mship-auth $(if $(filter check-stage-outbox,$@),-check)

# Explicit mail test targets use isolated accounts. stage-local keeps the stage DB.
.PHONY: stage-smtp check-stage-smtp stage-cloudflare check-stage-cloudflare
stage-smtp check-stage-smtp stage-cloudflare check-stage-cloudflare: init-stage
	$(STAGE_LOOPBACK) AUTH_STAGE_MAILER=$(lastword $(subst -, ,$@)) AUTH_DB_PATH=auth-stage-mail.db AUTH_PROFILE_DB_PATH=auth-profiles-stage-mail.db AUTH_TOKEN_AUDIENCE=mship-auth-stage-mail go run ./cmd/mship-auth $(if $(filter check-stage-%,$@),-check)

prod check-prod:
	MSA_ROOT=. MSA_ENV=prod AUTH_MODE=primary AUTH_DEV_MODE=false go run ./cmd/mship-auth $(if $(filter check-prod,$@),-check)
