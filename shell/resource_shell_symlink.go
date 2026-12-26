// Copyright (c) 2024 aszeszo
// SPDX-License-Identifier: MPL-2.0

package shell

import (
	"context"
	"fmt"
	"strconv"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var (
	_ resource.Resource              = &shellSymlinkResource{}
	_ resource.ResourceWithConfigure = &shellSymlinkResource{}
)

type shellSymlinkResource struct {
	providerData *ProviderData
}

type shellSymlinkModel struct {
	ID                  types.String `tfsdk:"id"`
	Path                types.String `tfsdk:"path"`
	Target              types.String `tfsdk:"target"`
	DirectoryPermission types.String `tfsdk:"directory_permission"`
	ReplaceExisting     types.Bool   `tfsdk:"replace_existing"`
	Owner               types.String `tfsdk:"owner"`
	Group               types.String `tfsdk:"group"`
	Transport           types.Object `tfsdk:"transport"`
	PrivilegeEscalation types.Object `tfsdk:"privilege_escalation"`
	Commands            types.Object `tfsdk:"commands"`
}

func NewShellSymlinkResource() resource.Resource {
	return &shellSymlinkResource{}
}

func (r *shellSymlinkResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_symlink"
}

func (r *shellSymlinkResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = rschema.Schema{
		Description: "Manages a symbolic link on the target via shell commands.",
		Attributes: map[string]rschema.Attribute{
			"id": rschema.StringAttribute{
				Computed:    true,
				Description: "SHA256 of path.",
			},
			"path": rschema.StringAttribute{
				Required:    true,
				Description: "Symlink path on target.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"target": rschema.StringAttribute{
				Required:    true,
				Description: "Symlink target.",
			},
			"directory_permission": rschema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString("0755"),
				Description: "Octal permission for parent directories created by the resource.",
			},
			"replace_existing": rschema.BoolAttribute{
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(false),
				Description: "If true, replace an existing regular file. Directories are refused.",
			},
			"owner": rschema.StringAttribute{
				Optional:    true,
				Description: "Symlink owner, as a user name or numeric UID. Uses chown -h and is skipped when empty.",
			},
			"group": rschema.StringAttribute{
				Optional:    true,
				Description: "Symlink group, as a group name or numeric GID. May be configured independently of owner.",
			},
		},
		Blocks: map[string]rschema.Block{
			"transport": rschema.SingleNestedBlock{
				Description: "Transport configuration.",
				Attributes:  castToResourceAttrs(transportSchemaAttributes()),
				Blocks:      castToResourceBlocks(transportSchemaBlocks()),
			},
			"privilege_escalation": privilegeEscalationResourceBlock(),
			"commands": rschema.SingleNestedBlock{
				Description: "Per-stage script overrides.",
				Attributes: map[string]rschema.Attribute{
					"create": rschema.StringAttribute{
						Optional:    true,
						Description: "Override create script.",
						Sensitive:   true,
					},
					"read": rschema.StringAttribute{
						Optional:    true,
						Description: "Override read script.",
						Sensitive:   true,
					},
					"update": rschema.StringAttribute{
						Optional:    true,
						Description: "Override update script.",
						Sensitive:   true,
					},
					"delete": rschema.StringAttribute{
						Optional:    true,
						Description: "Override delete script.",
						Sensitive:   true,
					},
				},
			},
		},
	}
}

func (r *shellSymlinkResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

func (r *shellSymlinkResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan shellSymlinkModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if r.run(ctx, plan, "create", resp.Private, &resp.Diagnostics) != nil {
		plan.ID = pathID(plan.Path.ValueString())
		resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	}
}

func (r *shellSymlinkResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state shellSymlinkModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	result := r.run(ctx, state, "read", resp.Private, &resp.Diagnostics)
	if result == nil {
		return
	}

	if len(result.Output)+len(result.SensitiveOutput) == 0 {
		resp.State.RemoveResource(ctx)
		return
	}

	decodeTarget(result, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	if result.Output["target"] == "" {
		resp.Diagnostics.AddError("Invalid symlink read", "Expected target.")
		return
	}
	state.Target = types.StringValue(result.Output["target"])
	state.ID = pathID(state.Path.ValueString())
	if !state.Owner.IsNull() {
		state.Owner = reconcileOwnership(state.Owner, result.Output, "owner", "owner_id")
	}
	if !state.Group.IsNull() {
		state.Group = reconcileOwnership(state.Group, result.Output, "group", "group_id")
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *shellSymlinkResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan shellSymlinkModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if r.run(ctx, plan, "update", resp.Private, &resp.Diagnostics) != nil {
		plan.ID = pathID(plan.Path.ValueString())
		resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	}
}

func (r *shellSymlinkResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state shellSymlinkModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	r.run(ctx, state, "delete", resp.Private, &resp.Diagnostics)
}

func (r *shellSymlinkResource) run(ctx context.Context, m shellSymlinkModel, stage string, private targetState, diags *diag.Diagnostics) *RunResult {
	vars := map[string]string{"path": m.Path.ValueString()}
	if stage != "read" {
		vars["owner"] = m.Owner.ValueString()
		vars["group"] = m.Group.ValueString()
		vars["directory_permission"] = m.DirectoryPermission.ValueString()
		vars["target"] = m.Target.ValueString()
		vars["replace_existing"] = strconv.FormatBool(m.ReplaceExisting.ValueBool())
	}
	return runFilesystem(ctx, r.providerData, private, m.Transport, m.PrivilegeEscalation, m.Commands, DefaultSymlinkScript, stage, vars, diags)
}
