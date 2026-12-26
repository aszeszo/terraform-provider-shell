# Security

## Reporting a vulnerability

Use [GitHub private vulnerability reporting](https://github.com/aszeszo/terraform-provider-shell/security/advisories/new) when available. If unavailable, open a public issue requesting a private contact channel without disclosing details. Include versions and a minimal reproduction with dummy values in the private report. Never send live credentials, state, saved plans or full debug logs.

## Trust boundaries

- This provider runs arbitrary commands with the privileges of the selected account. Review configuration, modules, prior state, kubeconfigs, SSH trust and target endpoints before planning. Use least privilege. Treat Docker daemon access and Kubernetes exec access as privileged.
- Avoid untrusted directories, concurrent writers and shared path ownership. Shell path checks cannot remove filesystem races. Use dedicated locations and keep recursive deletion disabled unless the provider owns the entire tree.
- The provider omits command streams from its own debug messages and execution errors. The CLI, SDKs, auth plugins, target audit logs and custom scripts may still disclose sensitive data. Protect diagnostics, backups and state history.
- Sensitive markings control display. Ordinary arguments, command bodies, resource credentials and data source results can persist. Use ephemeral inputs with write-only file arguments for secret payloads. Supply runtime credentials at provider scope or through trusted external agents. Do not interpolate secrets into command strings.
- If sensitive material entered a commit, plan, log or state version, restrict access and rotate affected credentials. Removing the latest copy leaves historical versions intact.
