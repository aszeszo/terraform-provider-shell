// Copyright (c) 2024 aszeszo
// SPDX-License-Identifier: MPL-2.0

package shell

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/mapplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
	"github.com/rs/xid"
)

var (
	_ resource.ResourceWithModifyPlan = &shellScriptResource{}
	_ resource.Resource               = &shellScriptResource{}
	_ resource.ResourceWithConfigure  = &shellScriptResource{}
)

type shellScriptResource struct {
	providerData *ProviderData
}

type shellScriptModel struct {
	UpdateRequired           types.Bool   `tfsdk:"update_required"`
	ID                       types.String `tfsdk:"id"`
	Commands                 types.Object `tfsdk:"commands"`
	CommandsChecksum         types.String `tfsdk:"commands_checksum"`
	ScriptVariables          types.Map    `tfsdk:"script_variables"`
	SensitiveScriptVariables types.Map    `tfsdk:"sensitive_script_variables"`
	ScriptVariablesChecksum  types.String `tfsdk:"script_variables_checksum"`
	Environment              types.Map    `tfsdk:"environment"`
	SensitiveEnvironment     types.Map    `tfsdk:"sensitive_environment"`
	Interpreter              types.List   `tfsdk:"interpreter"`
	WorkingDirectory         types.String `tfsdk:"working_directory"`
	Triggers                 types.Map    `tfsdk:"triggers"`
	Transport                types.Object `tfsdk:"transport"`
	PrivilegeEscalation      types.Object `tfsdk:"privilege_escalation"`
	Output                   types.Map    `tfsdk:"output"`
	SensitiveOutput          types.Map    `tfsdk:"sensitive_output"`
}

type lifecycleCommandsModel struct {
	Create types.String `tfsdk:"create"`
	Read   types.String `tfsdk:"read"`
	Update types.String `tfsdk:"update"`
	Delete types.String `tfsdk:"delete"`
}

func NewShellScriptResource() resource.Resource {
	return &shellScriptResource{}
}

func (r *shellScriptResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_script"
}

func (r *shellScriptResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = rschema.Schema{
		Description: "Executes trusted lifecycle scripts. Print a final JSON object on stdout. A successful empty read or {} means missing. Return update_required=true to request an in-place repair. Commands, variables and outputs persist in state. Script import is unsupported.",
		Attributes: map[string]rschema.Attribute{
			"id": rschema.StringAttribute{
				Computed:    true,
				Description: "Resource identifier.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"commands_checksum": rschema.StringAttribute{
				Sensitive:   true,
				Computed:    true,
				Description: "SHA256 checksum of all commands.",
			},
			"script_variables": rschema.MapAttribute{
				Description: "Variables passed as SHELL_VAR_<name> env vars.",
				Optional:    true,
				ElementType: types.StringType,
			},
			"sensitive_script_variables": rschema.MapAttribute{
				Description: "Sensitive variables (persisted in state).",
				Optional:    true,
				Sensitive:   true,
				ElementType: types.StringType,
			},
			"script_variables_checksum": rschema.StringAttribute{
				Computed:    true,
				Description: "SHA256 checksum of non-sensitive script variables.",
			},
			"environment": rschema.MapAttribute{
				Description: "Environment variables passed under the user's own key names.",
				Optional:    true,
				ElementType: types.StringType,
			},
			"sensitive_environment": rschema.MapAttribute{
				Description: "Sensitive environment variables (persisted in state).",
				Optional:    true,
				Sensitive:   true,
				ElementType: types.StringType,
			},
			"interpreter": rschema.ListAttribute{
				Description: "Interpreter (ignored when transport is set).",
				Optional:    true,
				ElementType: types.StringType,
			},
			"working_directory": rschema.StringAttribute{
				Description: "Working directory. Default \".\".",
				Optional:    true,
			},
			"triggers": rschema.MapAttribute{
				Description:   "Changes force replacement and run delete and create.",
				PlanModifiers: []planmodifier.Map{mapplanmodifier.RequiresReplace()},
				Optional:      true,
				ElementType:   types.StringType,
			},
			"update_required": rschema.BoolAttribute{
				Computed:    true,
				Description: "Whether the read script reports drift via update_required. Plans an in-place update to restore false.",
			},
			"output": rschema.MapAttribute{
				Computed:    true,
				Description: "Non-sensitive output from the script.",
				ElementType: types.StringType,
			},
			"sensitive_output": rschema.MapAttribute{
				Computed:    true,
				Sensitive:   true,
				Description: "Sensitive output from the script.",
				ElementType: types.StringType,
			},
		},
		Blocks: map[string]rschema.Block{
			"commands": rschema.SingleNestedBlock{
				Description: "Required block with create and delete scripts. Read and update are optional.",
				Attributes: map[string]rschema.Attribute{
					"create": rschema.StringAttribute{
						Required:    true,
						Description: "Script body for SHELL_ACTION=create.",
						Sensitive:   true,
					},
					"read": rschema.StringAttribute{
						Optional:    true,
						Description: "Script body for SHELL_ACTION=read. Omit to skip read.",
						Sensitive:   true,
					},
					"update": rschema.StringAttribute{
						Optional:    true,
						Description: "Script body for SHELL_ACTION=update. Omit to re-run create.",
						Sensitive:   true,
					},
					"delete": rschema.StringAttribute{
						Required:    true,
						Description: "Script body for SHELL_ACTION=delete.",
						Sensitive:   true,
					},
				},
			},
			"transport": rschema.SingleNestedBlock{
				Description: "Transport configuration (overrides provider default).",
				Attributes:  castToResourceAttrs(transportSchemaAttributes()),
				Blocks:      castToResourceBlocks(transportSchemaBlocks()),
			},
			"privilege_escalation": privilegeEscalationResourceBlock(),
		},
	}
}

// ModifyPlan turns a read script's drift signal into an in-place repair.
func (r *shellScriptResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.State.Raw.IsNull() || req.Plan.Raw.IsNull() {
		return
	}
	var required types.Bool
	resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("update_required"), &required)...)
	if resp.Diagnostics.HasError() || !required.ValueBool() {
		return
	}
	resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("update_required"), types.BoolValue(false))...)
	resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("output"), types.MapUnknown(types.StringType))...)
	resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("sensitive_output"), types.MapUnknown(types.StringType))...)
}

func (r *shellScriptResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	pd, ok := req.ProviderData.(*ProviderData)
	if !ok {
		resp.Diagnostics.AddError("Unexpected provider data type", fmt.Sprintf("Expected *ProviderData, got %T", req.ProviderData))
		return
	}
	r.providerData = pd
}

func (r *shellScriptResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan shellScriptModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	cmds, diags := r.extractCommands(ctx, plan)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	scriptVars, sensitiveVars, env, sensitiveEnv, transportCfg, escalation, diags := r.extractRunParams(ctx, plan)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	previousJSON := ""
	argv := interpreterArgs(ctx, plan.Interpreter, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	runner := NewCommandRunner(r.providerData)
	result, err := runner.Run(ctx, RunParams{Private: resp.Private, Interpreter: argv, WorkingDirectory: plan.WorkingDirectory.ValueString(),
		Stage:               "create",
		Script:              cmds.Create,
		ScriptVariables:     scriptVars,
		SensitiveScriptVars: sensitiveVars,
		Environment:         env,
		SensitiveEnv:        sensitiveEnv,
		PreviousOutputJSON:  previousJSON,
		TransportConfig:     transportCfg,
		Escalation:          escalation,
	})

	if err != nil {
		resp.Diagnostics.AddError("Script exited with error", err.Error())
		return
	}

	// Fall back to read if output is empty
	if len(result.Output) == 0 && len(result.SensitiveOutput) == 0 && cmds.Read != "" {
		readResult, readErr := runner.Run(ctx, RunParams{Private: resp.Private, Interpreter: argv, WorkingDirectory: plan.WorkingDirectory.ValueString(),
			Stage:               "read",
			Script:              cmds.Read,
			ScriptVariables:     scriptVars,
			SensitiveScriptVars: sensitiveVars,
			Environment:         env,
			SensitiveEnv:        sensitiveEnv,
			PreviousOutputJSON:  "",
			TransportConfig:     transportCfg,
			Escalation:          escalation,
		})
		if readErr != nil {
			resp.Diagnostics.AddError("Script verification failed", readErr.Error())
		} else if len(readResult.Output) == 0 && len(readResult.SensitiveOutput) == 0 {
			resp.Diagnostics.AddError("Script verification failed", "Read reported absence after create.")
		} else {
			result = readResult
		}
	}

	plan.ID = types.StringValue(xid.New().String())
	plan.CommandsChecksum = types.StringValue(ComputeCommandsChecksum(cmds.Create, cmds.Read, cmds.Update, cmds.Delete))
	plan.ScriptVariablesChecksum = types.StringValue(ComputeChecksum(scriptVars))

	r.setOutput(ctx, &plan, result, &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *shellScriptResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state shellScriptModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	cmds, diags := r.extractCommands(ctx, state)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	// If no read command, skip
	if cmds.Read == "" {
		return
	}

	scriptVars, sensitiveVars, env, sensitiveEnv, transportCfg, escalation, diags := r.extractRunParams(ctx, state)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	previousOutput := r.outputToJSON(ctx, state.Output, &resp.Diagnostics)

	argv := interpreterArgs(ctx, state.Interpreter, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	runner := NewCommandRunner(r.providerData)
	result, err := runner.Run(ctx, RunParams{Private: resp.Private, Interpreter: argv, WorkingDirectory: state.WorkingDirectory.ValueString(),
		Stage:               "read",
		Script:              cmds.Read,
		ScriptVariables:     scriptVars,
		SensitiveScriptVars: sensitiveVars,
		Environment:         env,
		SensitiveEnv:        sensitiveEnv,
		PreviousOutputJSON:  previousOutput,
		TransportConfig:     transportCfg,
		Escalation:          escalation,
	})

	if err != nil {
		resp.Diagnostics.AddError("Script read failed", err.Error())
		return
	}

	if len(result.Output) == 0 && len(result.SensitiveOutput) == 0 {
		resp.State.RemoveResource(ctx)
		return
	}

	state.ScriptVariablesChecksum = types.StringValue(ComputeChecksum(scriptVars))
	r.setOutput(ctx, &state, result, &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *shellScriptResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan shellScriptModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	var priorState shellScriptModel
	resp.Diagnostics.Append(req.State.Get(ctx, &priorState)...)
	if resp.Diagnostics.HasError() {
		return
	}

	cmds, diags := r.extractCommands(ctx, plan)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	scriptVars, sensitiveVars, env, sensitiveEnv, transportCfg, escalation, diags := r.extractRunParams(ctx, plan)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	previousOutput := r.outputToJSON(ctx, priorState.Output, &resp.Diagnostics)

	script := cmds.Update
	if script == "" {
		script = cmds.Create
	}

	argv := interpreterArgs(ctx, plan.Interpreter, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	runner := NewCommandRunner(r.providerData)
	result, err := runner.Run(ctx, RunParams{Private: resp.Private, Interpreter: argv, WorkingDirectory: plan.WorkingDirectory.ValueString(),
		Stage:               "update",
		Script:              script,
		ScriptVariables:     scriptVars,
		SensitiveScriptVars: sensitiveVars,
		Environment:         env,
		SensitiveEnv:        sensitiveEnv,
		PreviousOutputJSON:  previousOutput,
		TransportConfig:     transportCfg,
		Escalation:          escalation,
	})

	if err != nil {
		resp.Diagnostics.AddError("Script exited with error", err.Error())
		// Restore prior state
		resp.Diagnostics.Append(resp.State.Set(ctx, &priorState)...)
		return
	}

	// Verify drift repairs even when update returns output.
	if ((len(result.Output) == 0 && len(result.SensitiveOutput) == 0) || priorState.UpdateRequired.ValueBool()) && cmds.Read != "" {
		readResult, readErr := runner.Run(ctx, RunParams{Private: resp.Private, Interpreter: argv, WorkingDirectory: plan.WorkingDirectory.ValueString(),
			Stage:               "read",
			Script:              cmds.Read,
			ScriptVariables:     scriptVars,
			SensitiveScriptVars: sensitiveVars,
			Environment:         env,
			SensitiveEnv:        sensitiveEnv,
			PreviousOutputJSON:  previousOutput,
			TransportConfig:     transportCfg,
			Escalation:          escalation,
		})
		if readErr != nil {
			resp.Diagnostics.AddError("Repair verification failed", readErr.Error())
			return
		}
		if readResult == nil || (len(readResult.Output) == 0 && len(readResult.SensitiveOutput) == 0) {
			resp.Diagnostics.AddError("Repair verification failed", "The read command returned no output after repair, indicating the resource is still missing.")
			return
		}
		result = readResult
	}

	plan.ID = priorState.ID
	plan.CommandsChecksum = types.StringValue(ComputeCommandsChecksum(cmds.Create, cmds.Read, cmds.Update, cmds.Delete))
	plan.ScriptVariablesChecksum = types.StringValue(ComputeChecksum(scriptVars))

	r.setOutput(ctx, &plan, result, &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	if plan.UpdateRequired.ValueBool() {
		resp.Diagnostics.AddError("Script repair incomplete", "The script still reports update_required=true after update. Ensure the update command repairs the detected drift.")
	}
}

func (r *shellScriptResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state shellScriptModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	cmds, diags := r.extractCommands(ctx, state)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	scriptVars, sensitiveVars, env, sensitiveEnv, transportCfg, escalation, diags := r.extractRunParams(ctx, state)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	previousOutput := r.outputToJSON(ctx, state.Output, &resp.Diagnostics)

	argv := interpreterArgs(ctx, state.Interpreter, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	runner := NewCommandRunner(r.providerData)
	_, err := runner.Run(ctx, RunParams{Private: resp.Private, Interpreter: argv, WorkingDirectory: state.WorkingDirectory.ValueString(),
		Stage:               "delete",
		Script:              cmds.Delete,
		ScriptVariables:     scriptVars,
		SensitiveScriptVars: sensitiveVars,
		Environment:         env,
		SensitiveEnv:        sensitiveEnv,
		PreviousOutputJSON:  previousOutput,
		TransportConfig:     transportCfg,
		Escalation:          escalation,
	})

	if err != nil {
		resp.Diagnostics.AddError("Script exited with error", err.Error())
	}
}

type extractedCommands struct {
	Create string
	Read   string
	Update string
	Delete string
}

func (r *shellScriptResource) extractCommands(ctx context.Context, model shellScriptModel) (*extractedCommands, diag.Diagnostics) {
	var diags diag.Diagnostics
	cmds := &extractedCommands{}

	if model.Commands.IsNull() || model.Commands.IsUnknown() {
		diags.AddError("Commands block is required", "The commands block must be provided with at least create and delete.")
		return cmds, diags
	}

	var lc lifecycleCommandsModel
	diags.Append(model.Commands.As(ctx, &lc, basetypes.ObjectAsOptions{})...)
	if diags.HasError() {
		return cmds, diags
	}

	cmds.Create = lc.Create.ValueString()
	cmds.Delete = lc.Delete.ValueString()

	if !lc.Read.IsNull() && !lc.Read.IsUnknown() {
		cmds.Read = lc.Read.ValueString()
	}
	if !lc.Update.IsNull() && !lc.Update.IsUnknown() {
		cmds.Update = lc.Update.ValueString()
	}

	return cmds, diags
}

func (r *shellScriptResource) extractRunParams(ctx context.Context, model shellScriptModel) (
	scriptVars, sensitiveVars, env, sensitiveEnv map[string]string,
	transportCfg *TransportConfig, escalation *PrivilegeEscalationConfig, diags diag.Diagnostics,
) {
	scriptVars = make(map[string]string)
	if !model.ScriptVariables.IsNull() && !model.ScriptVariables.IsUnknown() {
		diags.Append(model.ScriptVariables.ElementsAs(ctx, &scriptVars, false)...)
	}

	sensitiveVars = make(map[string]string)
	if !model.SensitiveScriptVariables.IsNull() && !model.SensitiveScriptVariables.IsUnknown() {
		diags.Append(model.SensitiveScriptVariables.ElementsAs(ctx, &sensitiveVars, false)...)
	}

	env = make(map[string]string)
	if !model.Environment.IsNull() && !model.Environment.IsUnknown() {
		diags.Append(model.Environment.ElementsAs(ctx, &env, false)...)
	}

	sensitiveEnv = make(map[string]string)
	if !model.SensitiveEnvironment.IsNull() && !model.SensitiveEnvironment.IsUnknown() {
		diags.Append(model.SensitiveEnvironment.ElementsAs(ctx, &sensitiveEnv, false)...)
	}

	if !model.Transport.IsNull() {
		tc, d := transportConfigFromObject(ctx, model.Transport)
		diags.Append(d...)
		transportCfg = tc
	}

	escalation = extractEscalation(ctx, model.PrivilegeEscalation, &diags)

	return
}

func (r *shellScriptResource) setOutput(ctx context.Context, model *shellScriptModel, result *RunResult, diags *diag.Diagnostics) {
	if result == nil {
		return
	}

	model.UpdateRequired = types.BoolValue(false)
	if value, ok := result.Output["update_required"]; ok {
		switch value {
		case "true":
			model.UpdateRequired = types.BoolValue(true)
		case "false":
		default:
			diags.AddError("Invalid drift signal", "Script output update_required must be true or false.")
		}
	}

	outputMap, d := types.MapValueFrom(ctx, types.StringType, result.Output)
	diags.Append(d...)
	model.Output = outputMap

	sensitiveMap, d := types.MapValueFrom(ctx, types.StringType, result.SensitiveOutput)
	diags.Append(d...)
	model.SensitiveOutput = sensitiveMap
}

func (r *shellScriptResource) outputToJSON(ctx context.Context, output types.Map, diags *diag.Diagnostics) string {
	if output.IsNull() || output.IsUnknown() {
		return ""
	}
	m := make(map[string]string)
	diags.Append(output.ElementsAs(ctx, &m, false)...)
	if len(m) == 0 {
		return ""
	}
	b, _ := json.Marshal(m)
	return string(b)
}

// castToResourceAttrs converts provider schema attributes to resource schema attributes.
func castToResourceAttrs(providerAttrs map[string]schema.Attribute) map[string]rschema.Attribute {
	result := make(map[string]rschema.Attribute)
	for k, attr := range providerAttrs {
		switch a := attr.(type) {
		case schema.StringAttribute:
			result[k] = rschema.StringAttribute{
				Description: a.Description,
				Optional:    a.Optional,
				Required:    a.Required,
				Sensitive:   a.Sensitive,
				Validators:  a.Validators,
			}
		case schema.BoolAttribute:
			result[k] = rschema.BoolAttribute{
				Description: a.Description,
				Optional:    a.Optional,
				Required:    a.Required,
				Sensitive:   a.Sensitive,
			}
		case schema.Int64Attribute:
			result[k] = rschema.Int64Attribute{
				Description: a.Description,
				Optional:    a.Optional,
				Required:    a.Required,
				Sensitive:   a.Sensitive,
			}
		case schema.ListAttribute:
			result[k] = rschema.ListAttribute{
				Description: a.Description,
				Optional:    a.Optional,
				Required:    a.Required,
				Sensitive:   a.Sensitive,
				ElementType: a.ElementType,
			}
		case schema.MapAttribute:
			result[k] = rschema.MapAttribute{
				Description: a.Description,
				Optional:    a.Optional,
				Required:    a.Required,
				Sensitive:   a.Sensitive,
				ElementType: a.ElementType,
			}
		}
	}
	return result
}

// castToResourceBlocks converts provider schema blocks to resource schema blocks.
func castToResourceBlocks(providerBlocks map[string]schema.Block) map[string]rschema.Block {
	result := make(map[string]rschema.Block)
	for k, block := range providerBlocks {
		switch b := block.(type) {
		case schema.SingleNestedBlock:
			result[k] = rschema.SingleNestedBlock{
				Description: b.Description,
				Attributes:  castToResourceAttrs(b.Attributes),
			}
		}
	}
	return result
}
