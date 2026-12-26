// Copyright (c) 2024 aszeszo
// SPDX-License-Identifier: MPL-2.0

package shell

import (
	"context"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

func New(version string) func() provider.Provider {
	return func() provider.Provider {
		return &shellProvider{version: version}
	}
}

var _ provider.Provider = (*shellProvider)(nil)

type shellProvider struct{ version string }

type shellProviderModel struct {
	Timeout              types.String `tfsdk:"timeout"`
	Environment          types.Map    `tfsdk:"environment"`
	SensitiveEnvironment types.Map    `tfsdk:"sensitive_environment"`
	Interpreter          types.List   `tfsdk:"interpreter"`
	DisableParallelism   types.Bool   `tfsdk:"disable_parallelism"`
	Transport            types.Object `tfsdk:"transport"`
}

func (p *shellProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "shell"
	resp.Version = p.version
}

func (p *shellProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "The shell provider enables Terraform to execute shell scripts on local and remote targets.",
		Attributes: map[string]schema.Attribute{
			"timeout": schema.StringAttribute{Optional: true, Description: "Execution timeout including connection setup, such as 30s or 5m. Defaults to 10m for create/update and 5m for read/delete."},
			"environment": schema.MapAttribute{
				Description: "Default environment variables merged into every resource's execution.",
				Optional:    true,
				ElementType: types.StringType,
			},
			"sensitive_environment": schema.MapAttribute{
				Description: "Default sensitive environment variables (use ephemeral inputs for secrets).",
				Optional:    true,
				Sensitive:   true,
				ElementType: types.StringType,
			},
			"interpreter": schema.ListAttribute{
				Description: "Fallback interpreter for shell_script (ignored when transport is set).",
				Optional:    true,
				ElementType: types.StringType,
			},
			"disable_parallelism": schema.BoolAttribute{
				Description: "If true, serialize all executions within this provider configuration. Default false.",
				Optional:    true,
			},
		},
		Blocks: map[string]schema.Block{
			"transport": schema.SingleNestedBlock{
				Description: "Default transport for all resources/data sources.",
				Attributes:  transportSchemaAttributes(),
				Blocks:      transportSchemaBlocks(),
			},
		},
	}
}

func (p *shellProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var config shellProviderModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	env := make(map[string]string)
	if !config.Environment.IsNull() && !config.Environment.IsUnknown() {
		resp.Diagnostics.Append(config.Environment.ElementsAs(ctx, &env, false)...)
	}

	sensitiveEnv := make(map[string]string)
	if !config.SensitiveEnvironment.IsNull() && !config.SensitiveEnvironment.IsUnknown() {
		resp.Diagnostics.Append(config.SensitiveEnvironment.ElementsAs(ctx, &sensitiveEnv, false)...)
	}

	var interpreter []string
	if !config.Interpreter.IsNull() && !config.Interpreter.IsUnknown() {
		resp.Diagnostics.Append(config.Interpreter.ElementsAs(ctx, &interpreter, false)...)
	}

	disableParallelism := false
	if !config.DisableParallelism.IsNull() && !config.DisableParallelism.IsUnknown() {
		disableParallelism = config.DisableParallelism.ValueBool()
	}

	if resp.Diagnostics.HasError() {
		return
	}

	var transportCfg *TransportConfig
	if !config.Transport.IsNull() {
		tc, diags := transportConfigFromObject(ctx, config.Transport)
		resp.Diagnostics.Append(diags...)
		if resp.Diagnostics.HasError() {
			return
		}
		transportCfg = tc
	}

	pd := &ProviderData{
		Environment:          env,
		SensitiveEnvironment: sensitiveEnv,
		Interpreter:          interpreter,

		Transport: transportCfg,
	}
	if !config.Timeout.IsNull() {
		duration, err := time.ParseDuration(config.Timeout.ValueString())
		if err != nil || duration <= 0 {
			resp.Diagnostics.AddError("Invalid timeout", "Specify a positive duration such as 30s.")
			return
		}
		pd.Timeout = duration
	}
	if disableParallelism {
		pd.Gate = make(chan struct{}, 1)
	}

	pd.prepareClient()
	resp.DataSourceData = pd
	resp.ResourceData = pd
}

func (p *shellProvider) Resources(_ context.Context) []func() resource.Resource {
	return []func() resource.Resource{
		NewShellScriptResource,
		NewShellFileResource,
		NewShellSensitiveFileResource,
		NewShellDirectoryResource,
		NewShellSymlinkResource,
	}
}

func (p *shellProvider) DataSources(_ context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{
		NewShellScriptDataSource,
		NewShellFileDataSource,
		NewShellSensitiveFileDataSource,
		NewShellDirectoryDataSource,
		NewShellSymlinkDataSource,
	}
}
