# Contributing

## Local build

From the repository root, use Go 1.27+, Make and either Terraform 1.11.4+ or OpenTofu 1.11.0+.

```sh
make dev
export TF_CLI_CONFIG_FILE="$PWD/dist/dev/dev.tfrc"
terraform -chdir=examples/provider plan
# Or use OpenTofu
tofu -chdir=examples/provider plan
unset TF_CLI_CONFIG_FILE
```

`make dev` installs the binary in `dist/dev/plugins/` and writes one override file for both CLIs. Run it again after changing Go code. The override applies to every configuration using `source = "aszeszo/shell"` in this shell, regardless of version constraints. Use a disposable shell if you already have a custom CLI configuration. No global files are changed.

Skip `init` for shell-only examples. The override takes effect during plan and apply. Registry installation during init can still fail for an unpublished provider. For a single invocation, prefix your command with `TF_CLI_CONFIG_FILE="$PWD/dist/dev/dev.tfrc"` instead of exporting it. Use `make build` for just the binary.

Tests require a Unix-like environment, jq and both CLIs. CI pins versions in [test.yml](.github/workflows/test.yml).

## Checks

```sh
make fmt lint
go mod tidy -diff
go vet ./...
go test -race -count=1 ./...
make test testacc testacc-tofu smoke
make docs
```

The acceptance harness uses temporary configurations. The smoke tests build the provider and check both CLIs with explicit source addresses, isolated CLI configuration and dummy secrets. They create, refresh, repair and destroy local files. The network protocol fixtures use loopback listeners. Leave `SHELL_TEST_*` variables unset for ordinary tests.

Use `sh tests/docker.sh` on a dedicated local Docker daemon to verify selection and exec with two disposable Alpine containers. CI also creates a disposable Kind cluster for pod exec. To exercise only a prepared test pod, set `SHELL_TEST_KUBECONFIG` and `SHELL_TEST_POD` and run `go test -count=1 -run '^TestLiveTransports$' ./shell`. Never point integration tests at production.

Update schema descriptions, examples and templates together. Commit generated `docs/` and a changelog entry for changes to user-visible behavior. Before 1.0, minor versions can contain breaking changes. Patch versions should preserve configuration and state compatibility.

## Building binaries on GitHub

[Build binaries](.github/workflows/build.yml) runs on pushes to `main`. For a branch build, open **Actions → Build binaries → Run workflow**, select the branch and download the artifact from the completed run. The workflow must exist on the default branch for manual runs.

Each artifact contains unsigned provider ZIPs for Linux, macOS, Windows and FreeBSD on amd64 and arm64, a protocol manifest and SHA256SUMS. The job checks all eight ZIPs and their hashes before uploading. Artifacts expire after 14 days. The build uses `version/VERSION` and a snapshot suffix, works before the first tag, and needs no signing secrets. Local execution with GoReleaser 2.20.7 uses the same steps.

```sh
export GORELEASER_CURRENT_TAG="v$(cat version/VERSION)"
goreleaser release --snapshot --clean --skip=publish,sign
sh tests/check-packages.sh
unset GORELEASER_CURRENT_TAG
```

## Release checklist

1. Start a public repository from a reviewed, history-free source snapshot. Run `make source` and inspect the archive under `dist/`. The archive uses a list of source paths. Review file contents for credentials and license notices before publishing. Never push private development history containing state.
2. Use `github.com/aszeszo/terraform-provider-shell` and protect release tags. Enable private security reporting. Set repository secrets `GPG_PRIVATE_KEY` and `PASSPHRASE` for a dedicated registry signing key. Keep private keys off developer branches.
3. Set `version/VERSION`, update examples and the changelog, regenerate docs and run all checks. Rehearse packaging with `goreleaser check` and `goreleaser release --snapshot --clean --skip=publish,sign` in a clean checkout.
4. A matching `vX.Y.Z` tag runs [the release workflow](.github/workflows/release.yml) after verification. Inspect the eight ZIPs, versioned protocol manifest, SHA256SUMS and detached signature. Verify the signature and checksums from a fresh download. Never replace published artifacts.
5. Register the public key and provider separately with the [Terraform Registry](https://developer.hashicorp.com/terraform/registry/providers/publishing) and [OpenTofu Registry](https://github.com/opentofu/registry#adding-providers-modules-or-gpg-keys-to-the-opentofu-registry). Test fresh installations on both CLIs without overrides, run a local lifecycle and inspect the rendered documentation.
