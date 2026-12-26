VERSION := $(shell cat version/VERSION)
DEV_DIR := $(CURDIR)/dist/dev
PLUGIN_DIR := $(DEV_DIR)/plugins
TFPLUGINDOCS ?= go run github.com/hashicorp/terraform-plugin-docs/cmd/tfplugindocs@v0.25.0

build:
	go build -o "$(PLUGIN_DIR)/terraform-provider-shell" .

# Both CLIs resolve the short source address against their own registry.
dev: build
	@printf 'provider_installation {\n  dev_overrides { "aszeszo/shell" = "%s" }\n  direct {}\n}\n' "$(PLUGIN_DIR)" > "$(DEV_DIR)/dev.tfrc"
	@echo 'For Terraform or OpenTofu, run in your shell:'
	@echo 'export TF_CLI_CONFIG_FILE="$(DEV_DIR)/dev.tfrc"'
	@echo 'Run terraform plan or tofu plan directly. Skip init for shell-only projects.'
	@echo 'When done: unset TF_CLI_CONFIG_FILE'

fmt:
	gofmt -s -w main.go shell
	terraform fmt -recursive examples
	terraform fmt -recursive tests

lint:
	golangci-lint run
	terraform fmt -check -recursive examples
	terraform fmt -check -recursive tests

test:
	go test -cover -count=1 -timeout=3m ./...

testacc:
	TF_ACC=1 TF_ACC_TERRAFORM_PATH="$$(command -v terraform)" go test -cover -count=1 -timeout=15m ./shell

testacc-tofu:
	TF_ACC=1 TF_ACC_PROVIDER_HOST=registry.opentofu.org TF_ACC_PROVIDER_NAMESPACE=hashicorp TF_ACC_TERRAFORM_PATH="$$(command -v tofu)" go test -cover -count=1 -timeout=15m ./shell

smoke:
	sh tests/lifecycle.sh terraform
	sh tests/lifecycle.sh tofu

docs:
	$(TFPLUGINDOCS) generate --provider-name shell --rendered-provider-name Shell

.PHONY: build dev fmt lint test testacc testacc-tofu smoke docs

.PHONY: source
source:
	@mkdir -p dist
	COPYFILE_DISABLE=1 tar -czf "dist/terraform-provider-shell-$(VERSION)-source.tar.gz" \
		.github/workflows/*.yml .gitignore .golangci.yml .goreleaser.yml \
		CHANGELOG.md CONTRIBUTING.md GNUmakefile LICENSE README.md SECURITY.md \
		go.mod go.sum main.go shell/*.go terraform-registry-manifest.json version/VERSION \
		docs/index.md docs/resources/*.md docs/data-sources/*.md templates/*.tmpl \
		examples/*/main.tf examples/transports/*/main.tf examples/provider/provider.tf \
		examples/resources/*/resource.tf examples/resources/*/import.sh \
		examples/data-sources/*/data-source.tf tests/*.sh tests/local/main.tf
