# Shell provider for Terraform and OpenTofu

Manage files, directories, symlinks and script-defined resources on the CLI host, over SSH, in a Docker container or in a Kubernetes pod. The provider sends scripts to a POSIX shell over stdin. It needs no resident agent.

**Trust the configuration, state and target before running a plan.** Reads and data sources execute commands during planning. Destroy can run scripts saved in state. See [security and secret handling](SECURITY.md).

## Getting started

Use Terraform 1.11.4+ or OpenTofu 1.11.0+. Both use provider protocol 6. The intended registry address is `aszeszo/shell`. Until 0.1.0 is published, use a [local development build](CONTRIBUTING.md#local-build).

```hcl
terraform {
  required_providers {
    shell = {
      source  = "aszeszo/shell"
      version = "~> 0.1.0"
    }
  }
}

provider "shell" {
  timeout = "2m"
}

resource "shell_file" "message" {
  filename = "./message.txt"
  content  = "Hello from shell!\n"
}
```

Try this in an empty directory. Once a release is available, run `terraform init`, `terraform plan` and `terraform apply`, then `terraform destroy` to remove the file. Substitute `tofu` for `terraform` to use OpenTofu.

| Manage | Inspect | Example |
| --- | --- | --- |
| [shell_script](docs/resources/script.md) | [Script output](docs/data-sources/script.md) | [Repair drift](examples/transports/local/main.tf) |
| [shell_file](docs/resources/file.md) | [File contents](docs/data-sources/file.md) | [File](examples/shell_file/main.tf) |
| [shell_sensitive_file](docs/resources/sensitive_file.md) | [Sensitive file contents](docs/data-sources/sensitive_file.md) | [Write-only token](examples/shell_sensitive_file/main.tf) |
| [shell_directory](docs/resources/directory.md) | [Directory entries](docs/data-sources/directory.md) | [Directory](examples/shell_directory/main.tf) |
| [shell_symlink](docs/resources/symlink.md) | [Link target](docs/data-sources/symlink.md) | [Symlink](examples/shell_symlink/main.tf) |

## Choosing an execution target

Without a transport the provider runs locally. A resource or data source transport replaces the whole provider transport. Give each target its own provider alias. Use [provider configuration](docs/index.md) for credentials and shared client settings.

```hcl
provider "shell" {
  alias = "web"
  transport {
    type = "kubernetes"
    kubernetes {
      config_context = "staging"
      namespace      = "web"
      pod_label      = "app=web"
      selection      = "newest"
      container      = "app"
    }
  }
}

data "shell_script" "web" {
  provider = shell.web
  script   = "echo '{\"reachable\":true}'"
}

provider "shell" {
  alias = "worker"
  transport {
    type = "docker"
    docker {
      label     = { app = "worker" }
      selection = "first"
    }
  }
}
```

### Matching multiple replicas

Use `selection` with Docker `image` and/or `label`, or Kubernetes `pod_label`. Omit it for an explicit Docker `container` or Kubernetes `pod`.

| Value | Selection among running matches |
| --- | --- |
| `unique` (default) | Require exactly one match |
| `first` / `last` | Lowest / highest name in case-sensitive lexicographic order |
| `oldest` / `newest` | Earliest / latest creation timestamp, then ascending name and ID |

Zero matches always fail. Name order is lexical, so `web-10` precedes `web-2`. Docker uses the primary name without the leading slash and falls back to ID for unnamed containers. Creation time stays fixed across restarts. Running status alone does not guarantee readiness or health.

A data source selects again on each read. A managed resource records the resolved target in private state. If selection later points to a different container ID or pod UID, the operation fails before execution. Use an explicit name or ID for long-lived management. During a rollout, restore the original target to clean it up. If it is gone, verify this independently before removing the obsolete binding from state and creating or importing its replacement. Kubernetes exec addresses pods by name, so avoid concurrent replacements during an operation.

### Client configuration

- [Kubernetes](examples/transports/kubernetes/main.tf) uses client-go. Choose a pod by name or label selector. Specify `container` for a multi-container pod. This selects a named regular container **inside** the chosen pod. Terminating pods are excluded. Explicit `config_path` or `config_paths` takes priority over `KUBE_CONFIG_PATH`, `KUBE_CONFIG_PATHS` and client-go defaults such as `KUBECONFIG`. Use trusted kubeconfigs only. The namespace defaults to the context namespace. Allow get on pods for name lookup or list for filtering, and get/create on pods/exec for WebSocket and SPDY streaming.
- [Docker](examples/transports/docker/main.tf) uses the Moby client. Set `host` or `DOCKER_HOST` for a custom daemon. API version negotiation is automatic unless `DOCKER_API_VERSION` is set. Use a protected socket or verified TLS. Set `cert_path` or `DOCKER_CERT_PATH` to the directory containing `ca.pem`, `cert.pem` and `key.pem`. Either enables verification, as does `tls_verify = true` or a nonempty `DOCKER_TLS_VERIFY`. The fallback certificate directory is `~/.docker`. For a non-default Docker CLI context, supply the endpoint explicitly. Docker SSH URLs are unsupported.
- [SSH](examples/transports/ssh/main.tf) checks host keys strictly by default. Use `~/.ssh/known_hosts` or inline `known_hosts` and an SSH agent. Trust on first use (`tofu`) writes new host keys to the local trust store and requires independent verification on first contact.
- [Privilege escalation](examples/privilege_escalation/main.tf) requires passwordless authorization. Choose one of sudo, doas or su. Environment preservation for sudo is opt-in.

## Script contract

`shell_script` needs `commands.create` and `commands.delete`. Keep create idempotent because it also handles updates when `update` is omitted. Changing `triggers` schedules replacement, including delete. Read commands must be safe to repeat.

- The action is available as `$1` and `$SHELL_ACTION`. Script variables become `SHELL_VAR_name`. Ordinary environment keys keep their names. Use shell identifiers and avoid reserved names. `PREVIOUS_OUTPUT_JSON` carries the prior ordinary output map when available.
- Print a final JSON object on stdout. Put diagnostic lines before it or on stderr. Output values become strings. Numbers retain their JSON spelling, null becomes an empty string, and nested objects and arrays become JSON strings. A top-level `_sensitive` object goes to `sensitive_output`.
- Omit `read` to keep prior state on refresh. A successful read with empty stdout or `{}` reports absence. A nonempty sensitive-only result counts as present. Exit nonzero on failures. Failed reads and malformed nonempty responses stop refresh. A script data source must return values.
- Return `{"update_required":true}` to plan an in-place repair. A refresh-only plan runs no repair. The provider rereads after a repair and when create or update returns no values and a read command exists.
- `working_directory` is on the target. Without a transport the script interpreter takes priority over the provider interpreter. Use a shell that accepts stdin, such as `["/bin/bash", "-s"]`. With a transport use its `shell` setting.
- Output is capped at 16 MiB per stream. Provider `timeout` defaults to 10 minutes for create/update and 5 minutes for read/delete, per execution. Cancellation can leave child or remote processes running. Check their effects before retrying.

## Files and state

The built-in scripts need a POSIX shell, common Unix file utilities, GNU or BSD `stat`, `base64`, `mktemp`, `readlink` and a SHA256 tool. Use trusted directories and UTF-8 paths. Parent symlinks and concurrent filesystem changes can redirect operations. Keep separate writers away from managed paths.

Choose one of `content`, `content_base64`, `source` (a file on the CLI host) or `content_wo`. File transfers are limited to 8 MiB. Existing regular files can be overwritten and existing directories adopted. Destroy removes the managed path. A directory must be empty unless `force_destroy = true`, which recursively removes its contents. Symlinks may replace regular files with `replace_existing = true`. Built-in scripts refuse to replace a directory with a link. Custom command overrides take responsibility for these checks and must return the expected read fields.

**Sensitive values persist in plans and state.** To avoid storing a secret file payload or digest, pass an ephemeral input to `shell_sensitive_file.content_wo` with a positive `content_wo_version`. Increment the version to rotate it. Refresh checks existence and metadata only for write-only content. Other updates can rewrite the supplied value. The ordinary `shell_file` also accepts write-only input with an explicit owner-only mode such as `0600`. Reading the file with a data source persists its contents.

Import files, directories and symlinks using the exact target path and a provider configured for that target, for example `terraform import shell_file.message ./message.txt`. Review the plan before applying. Import cannot recover the desired content, custom commands or resource-level credentials. Script import is unsupported.

## Upgrading from private builds

Back up state securely, review [breaking changes](CHANGELOG.md), and check the original target and working directory before the first refresh. Older state lacks a target fingerprint. The first execution establishes it. Keep the existing provider address if it is already `aszeszo/shell`. For a different address, review the CLI's `state replace-provider` operation first. Remove obsolete local overrides when switching to a published version. Inspect a fresh plan for replacements, changed permissions, path-based IDs and script behavior. Preserve access to the original target until cleanup is complete.

## Development

Download unsigned cross-platform builds from **Actions → Build binaries** on GitHub. See [building binaries](CONTRIBUTING.md#building-binaries-on-github), [contributing and releasing](CONTRIBUTING.md) and the [MPL-2.0 license](LICENSE).
