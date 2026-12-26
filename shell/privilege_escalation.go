// Copyright (c) 2024 aszeszo
// SPDX-License-Identifier: MPL-2.0

package shell

import (
	"context"
	"fmt"
	"strings"

	dschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
)

// PrivilegeEscalationConfig holds resolved sudo/doas/su settings.
type PrivilegeEscalationConfig struct {
	Sudo        bool   `tfsdk:"sudo"`
	SudoUser    string `tfsdk:"sudo_user"`
	Doas        bool   `tfsdk:"doas"`
	DoasUser    string `tfsdk:"doas_user"`
	SuUser      string `tfsdk:"su_user"`
	Password    string `tfsdk:"password"`
	PreserveEnv bool   `tfsdk:"preserve_env"`
}

// privilegeEscalationSchemaBlock returns the schema for the optional
// privilege_escalation block. Used by the provider-side schema helpers; the
// resource/datasource sides re-cast through castToResourceBlocks.
func privilegeEscalationSchemaBlock() schema.SingleNestedBlock {
	return schema.SingleNestedBlock{
		Description: "Optional privilege escalation. Wraps the executed script with sudo, doas, or su on the target.",
		Attributes: map[string]schema.Attribute{
			"sudo": schema.BoolAttribute{
				Description: "Run the script under sudo.",
				Optional:    true,
			},
			"sudo_user": schema.StringAttribute{
				Description: "Target user for sudo (-u). Implies sudo = true.",
				Optional:    true,
			},
			"doas": schema.BoolAttribute{
				Description: "Run the script under doas.",
				Optional:    true,
			},
			"doas_user": schema.StringAttribute{
				Description: "Target user for doas (-u). Implies doas = true.",
				Optional:    true,
			},
			"su_user": schema.StringAttribute{
				Description: "Target user for su. Mutually exclusive with sudo/doas.",
				Optional:    true,
			},
			"password": schema.StringAttribute{
				Description: "Unsupported. Configure passwordless authorization and omit this field.",
				Optional:    true,
				Sensitive:   true,
			},
			"preserve_env": schema.BoolAttribute{
				Description: "Pass -E to sudo to preserve the calling environment. Default false.",
				Optional:    true,
			},
		},
	}
}

// privilegeEscalationResourceBlock returns the resource-flavored block.
func privilegeEscalationResourceBlock() rschema.SingleNestedBlock {
	pb := privilegeEscalationSchemaBlock()
	return rschema.SingleNestedBlock{
		Description: pb.Description,
		Attributes:  castToResourceAttrs(pb.Attributes),
	}
}

// privilegeEscalationDataSourceBlock returns the datasource-flavored block.
func privilegeEscalationDataSourceBlock() dschema.SingleNestedBlock {
	pb := privilegeEscalationSchemaBlock()
	return dschema.SingleNestedBlock{
		Description: pb.Description,
		Attributes:  castToDataSourceAttrs(pb.Attributes),
	}
}

// extractEscalation is a small helper for resource handlers: returns nil when
// the privilege_escalation block was omitted, otherwise the parsed config.
// Diagnostics are appended to the caller's diags.
func extractEscalation(ctx context.Context, obj types.Object, diags *diag.Diagnostics) *PrivilegeEscalationConfig {
	if obj.IsNull() || obj.IsUnknown() {
		return nil
	}
	cfg, d := privilegeEscalationFromObject(ctx, obj)
	diags.Append(d...)
	return cfg
}

func privilegeEscalationFromObject(ctx context.Context, obj types.Object) (*PrivilegeEscalationConfig, diag.Diagnostics) {
	var diags diag.Diagnostics
	if obj.IsNull() || obj.IsUnknown() {
		return nil, diags
	}
	cfg := &PrivilegeEscalationConfig{}
	diags.Append(obj.As(ctx, cfg, basetypes.ObjectAsOptions{UnhandledNullAsEmpty: true})...)
	if diags.HasError() {
		return nil, diags
	}
	if !obj.Attributes()["password"].IsNull() {
		diags.AddError("Unsupported escalation password", "Configure passwordless authorization. The script uses stdin.")
		return nil, diags
	}
	for _, name := range []string{cfg.SuUser, cfg.SudoUser, cfg.DoasUser} {
		if strings.HasPrefix(name, "-") || strings.ContainsRune(name, 0) {
			diags.AddError("Invalid user", "Specify a valid target user.")
			return nil, diags
		}
	}
	if cfg.SudoUser != "" && !cfg.Sudo {
		cfg.Sudo = true
	}
	if cfg.DoasUser != "" && !cfg.Doas {
		cfg.Doas = true
	}
	if cfg.Sudo && cfg.Doas {
		diags.AddError("Conflicting privilege_escalation settings", "Set either sudo or doas, not both.")
		return nil, diags
	}
	if (cfg.Sudo || cfg.Doas) && cfg.SuUser != "" {
		diags.AddError("Conflicting privilege_escalation settings", "su_user is mutually exclusive with sudo/doas.")
		return nil, diags
	}
	return cfg, diags
}

func wrapWithPrivilegeEscalation(script string, cfg *PrivilegeEscalationConfig) string {
	if cfg == nil || (!cfg.Sudo && !cfg.Doas && cfg.SuUser == "") {
		return script
	}

	var invoker string
	switch {
	case cfg.Sudo:
		args := []string{"sudo"}
		if cfg.PreserveEnv {
			args = append(args, "-E")
		}
		if cfg.SudoUser != "" {
			args = append(args, "-u", shellQuote(cfg.SudoUser))
		}
		args = append(args, "-n")
		args = append(args, "--", "/usr/bin/env", "sh")
		invoker = strings.Join(args, " ")
	case cfg.Doas:
		args := []string{"doas", "-n"}
		if cfg.DoasUser != "" {
			args = append(args, "-u", shellQuote(cfg.DoasUser))
		}
		args = append(args, "--", "/usr/bin/env", "sh")
		invoker = strings.Join(args, " ")
	case cfg.SuUser != "":
		// su -c takes a single shell command string; invoke env+sh so the
		// caller's PATH conventions don't matter and behaviour matches the
		// other transports.
		invoker = fmt.Sprintf("su %s -c '/usr/bin/env sh'", shellQuote(cfg.SuUser))
	}

	tag := "__SHELL_PRIV_EOF__"
	for strings.Contains(script, tag) {
		tag += "_"
	}
	return fmt.Sprintf("exec %s <<'%s'\n%s\n%s\n", invoker, tag, script, tag)
}
