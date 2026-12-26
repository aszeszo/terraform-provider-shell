// Copyright (c) 2024 aszeszo
// SPDX-License-Identifier: MPL-2.0

package shell

import (
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

func transportSchemaAttributes() map[string]schema.Attribute {
	return map[string]schema.Attribute{
		"type": schema.StringAttribute{
			Description: "Required when transport is set. Choose local, ssh, docker or kubernetes.",
			Optional:    true,
			Validators: []validator.String{
				stringvalidator.OneOf("local", "ssh", "docker", "kubernetes"),
			},
		},
	}
}

func transportSchemaBlocks() map[string]schema.Block {
	selection := schema.StringAttribute{
		Optional:    true,
		Validators:  []validator.String{stringvalidator.OneOf(selectionModes...)},
		Description: "Filter matches only. Default unique requires one running match. first and last use lexicographic name order. oldest and newest use creation time, breaking ties by ascending name then ID. Managed resources reject target changes.",
	}
	return map[string]schema.Block{
		"local": schema.SingleNestedBlock{
			Description: "Local transport configuration.",
			Attributes: map[string]schema.Attribute{
				"shell": schema.StringAttribute{
					Description: "Shell executable. Default /usr/bin/env sh.",
					Optional:    true,
				},
				"args": schema.ListAttribute{
					Description: "Shell arguments. Default [\"-s\"].",
					Optional:    true,
					ElementType: types.StringType,
				},
				"command": schema.ListAttribute{
					Description: "Optional command prefix (e.g. [\"ssh\", \"user@host\"]).",
					Optional:    true,
					ElementType: types.StringType,
				},
				"environment": schema.MapAttribute{
					Description: "Non-sensitive environment variables.",
					Optional:    true,
					ElementType: types.StringType,
				},
				"sensitive_environment": schema.MapAttribute{
					Description: "Sensitive environment variables. Stored in resource and data source state.",
					Optional:    true,
					Sensitive:   true,
					ElementType: types.StringType,
				},
			},
		},
		"ssh": schema.SingleNestedBlock{
			Description: "SSH transport configuration.",
			Attributes: map[string]schema.Attribute{
				"host": schema.StringAttribute{
					Description: "SSH host.",
					Optional:    true,
				},
				"port": schema.Int64Attribute{
					Description: "SSH port. Default 22.",
					Optional:    true,
				},
				"user": schema.StringAttribute{
					Description: "SSH user.",
					Optional:    true,
				},
				"private_key": schema.StringAttribute{
					Description: "PEM-encoded private key (stored in resource and data source state).",
					Optional:    true,
					Sensitive:   true,
				},
				"certificate": schema.StringAttribute{
					Description: "OpenSSH certificate paired with private_key (stored in resource and data source state).",
					Optional:    true,
					Sensitive:   true,
				},
				"password": schema.StringAttribute{
					Description: "SSH password (stored in resource and data source state).",
					Optional:    true,
					Sensitive:   true,
				},
				"auth_methods": schema.ListAttribute{
					Description: "Ordered auth methods: agent, publickey, password.",
					Optional:    true,
					ElementType: types.StringType,
				},
				"known_hosts": schema.StringAttribute{
					Description: "known_hosts data. Omit to use ~/.ssh/known_hosts.",
					Optional:    true,
				},
				"host_key_policy": schema.StringAttribute{
					Description: "strict (default), tofu, or insecure.",
					Optional:    true,
					Validators: []validator.String{
						stringvalidator.OneOf("strict", "tofu", "insecure"),
					},
				},
				"shell": schema.StringAttribute{
					Description: "Remote shell. Default /usr/bin/env sh.",
					Optional:    true,
				},
				"connect_timeout": schema.StringAttribute{
					Description: "Connection timeout. Default 30s.",
					Optional:    true,
				},
			},
		},
		"docker": schema.SingleNestedBlock{
			Description: "Docker transport configuration.",
			Attributes: map[string]schema.Attribute{
				"host": schema.StringAttribute{
					Description: "Docker host. Default $DOCKER_HOST or unix socket.",
					Optional:    true,
				},
				"tls_verify": schema.BoolAttribute{
					Description: "Enable verified mutual TLS with cert_path, DOCKER_CERT_PATH or ~/.docker.",
					Optional:    true,
				},
				"cert_path": schema.StringAttribute{
					Description: "Directory containing ca.pem, cert.pem and key.pem. Enables verified TLS.",
					Optional:    true,
				},
				"container": schema.StringAttribute{
					Description: "Container name or ID.",
					Optional:    true,
				},
				"selection": selection,
				"image": schema.StringAttribute{
					Description: "Image name to find running container.",
					Optional:    true,
				},
				"label": schema.MapAttribute{
					Description: "Labels to find running container.",
					Optional:    true,
					ElementType: types.StringType,
				},
				"shell": schema.StringAttribute{
					Description: "Shell inside container. Default /usr/bin/env sh.",
					Optional:    true,
				},
				"user": schema.StringAttribute{
					Description: "Exec as user.",
					Optional:    true,
				},
			},
		},
		"kubernetes": schema.SingleNestedBlock{
			Description: "Kubernetes transport configuration.",
			Attributes: map[string]schema.Attribute{
				"config_paths":             schema.ListAttribute{Optional: true, ElementType: types.StringType, Description: "Ordered kubeconfig paths to merge. Conflicts with config_path. Defaults to KUBE_CONFIG_PATHS, then client-go rules."},
				"config_context_cluster":   schema.StringAttribute{Optional: true, Description: "Cluster name overriding the selected context. Defaults to KUBE_CTX_CLUSTER."},
				"config_context_auth_info": schema.StringAttribute{Optional: true, Description: "User overriding the selected context. Defaults to KUBE_CTX_AUTH_INFO."},
				"config_path": schema.StringAttribute{
					Description: "Path to kubeconfig. Defaults to KUBE_CONFIG_PATH when config_paths is omitted.",
					Optional:    true,
				},
				"config_context": schema.StringAttribute{
					Description: "Kubeconfig context. Defaults to KUBE_CTX or current context.",
					Optional:    true,
				},
				"namespace": schema.StringAttribute{
					Description: "Kubernetes namespace. Defaults to the context namespace or default.",
					Optional:    true,
				},
				"pod": schema.StringAttribute{
					Description: "Pod name.",
					Optional:    true,
				},
				"selection": selection,
				"pod_label": schema.StringAttribute{
					Description: "Pod label selector.",
					Optional:    true,
				},
				"container": schema.StringAttribute{
					Description: "Container name (required for multi-container pods).",
					Optional:    true,
				},
				"shell": schema.StringAttribute{
					Description: "Shell in pod. Default /usr/bin/env sh.",
					Optional:    true,
				},
			},
		},
	}
}
