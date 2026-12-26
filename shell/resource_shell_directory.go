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
	_ resource.Resource              = &shellDirectoryResource{}
	_ resource.ResourceWithConfigure = &shellDirectoryResource{}
)

type shellDirectoryResource struct {
	providerData *ProviderData
}

type shellDirectoryModel struct {
	ID                  types.String `tfsdk:"id"`
	Path                types.String `tfsdk:"path"`
	DirectoryPermission types.String `tfsdk:"directory_permission"`
	Owner               types.String `tfsdk:"owner"`
	Group               types.String `tfsdk:"group"`
	ForceDestroy        types.Bool   `tfsdk:"force_destroy"`
	Transport           types.Object `tfsdk:"transport"`
	PrivilegeEscalation types.Object `tfsdk:"privilege_escalation"`
	Commands            types.Object `tfsdk:"commands"`
}

func NewShellDirectoryResource() resource.Resource {
	return &shellDirectoryResource{}
}

func (r *shellDirectoryResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_directory"
}

func (r *shellDirectoryResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = rschema.Schema{
		Description: "Manages a directory on the target via shell commands.",
		Attributes: map[string]rschema.Attribute{
			"id": rschema.StringAttribute{
				Computed:    true,
				Description: "SHA256 of path.",
			},
			"path": rschema.StringAttribute{
				Required:    true,
				Description: "Directory path on target.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"directory_permission": rschema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString("0755"),
				Description: "Octal directory permission.",
			},
			"owner": rschema.StringAttribute{
				Optional:    true,
				Description: "Directory owner, as a user name or numeric UID.",
			},
			"group": rschema.StringAttribute{
				Optional:    true,
				Description: "Directory group, as a group name or numeric GID.",
			},
			"force_destroy": rschema.BoolAttribute{
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(false),
				Description: "If true, delete uses rm -rf; otherwise rmdir.",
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

func (r *shellDirectoryResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

func (r *shellDirectoryResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan shellDirectoryModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if r.run(ctx, plan, "create", resp.Private, &resp.Diagnostics) != nil {
		plan.ID = pathID(plan.Path.ValueString())
		resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	}
}

func (r *shellDirectoryResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state shellDirectoryModel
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

	if !validObservedMode(result.Output["permission"], &resp.Diagnostics) {
		return
	}
	state.DirectoryPermission = refreshedMode(state.DirectoryPermission, result.Output["permission"])
	state.ID = pathID(state.Path.ValueString())
	if !state.Owner.IsNull() {
		state.Owner = reconcileOwnership(state.Owner, result.Output, "owner", "owner_id")
	}
	if !state.Group.IsNull() {
		state.Group = reconcileOwnership(state.Group, result.Output, "group", "group_id")
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *shellDirectoryResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan shellDirectoryModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if r.run(ctx, plan, "update", resp.Private, &resp.Diagnostics) != nil {
		plan.ID = pathID(plan.Path.ValueString())
		resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	}
}

func (r *shellDirectoryResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state shellDirectoryModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	r.run(ctx, state, "delete", resp.Private, &resp.Diagnostics)
}

func (r *shellDirectoryResource) run(ctx context.Context, m shellDirectoryModel, stage string, private targetState, diags *diag.Diagnostics) *RunResult {
	vars := map[string]string{"path": m.Path.ValueString()}
	if stage != "read" {
		vars["owner"] = m.Owner.ValueString()
		vars["group"] = m.Group.ValueString()
		vars["directory_permission"] = m.DirectoryPermission.ValueString()
		vars["force_destroy"] = strconv.FormatBool(m.ForceDestroy.ValueBool())
	}
	return runFilesystem(ctx, r.providerData, private, m.Transport, m.PrivilegeEscalation, m.Commands, DefaultDirectoryScript, stage, vars, diags)
}
