// Copyright (c) 2024 aszeszo
// SPDX-License-Identifier: MPL-2.0

package shell

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var (
	_ resource.Resource              = &shellFileResource{}
	_ resource.ResourceWithConfigure = &shellFileResource{}
)

type shellFileResource struct {
	providerData *ProviderData
	sensitive    bool
}

type shellFileModel struct {
	ID                  types.String `tfsdk:"id"`
	ContentWO           types.String `tfsdk:"content_wo"`
	ContentWOVersion    types.Int64  `tfsdk:"content_wo_version"`
	Filename            types.String `tfsdk:"filename"`
	Content             types.String `tfsdk:"content"`
	ContentBase64       types.String `tfsdk:"content_base64"`
	Source              types.String `tfsdk:"source"`
	FilePermission      types.String `tfsdk:"file_permission"`
	DirectoryPermission types.String `tfsdk:"directory_permission"`
	Owner               types.String `tfsdk:"owner"`
	Group               types.String `tfsdk:"group"`
	Transport           types.Object `tfsdk:"transport"`
	PrivilegeEscalation types.Object `tfsdk:"privilege_escalation"`
	Commands            types.Object `tfsdk:"commands"`
	ContentSHA256       types.String `tfsdk:"content_sha256"`
	ContentMD5          types.String `tfsdk:"content_md5"`
}

func NewShellSensitiveFileResource() resource.Resource { return &shellFileResource{sensitive: true} }
func NewShellFileResource() resource.Resource {
	return &shellFileResource{}
}

func (r *shellFileResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_file"
	if r.sensitive {
		resp.TypeName = req.ProviderTypeName + "_sensitive_file"
	}
}

func (r *shellFileResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	fileMode, dirMode := "0644", "0755"
	description := "Manages a file on the target. Normal content is stored in state."
	if r.sensitive {
		fileMode, dirMode = "0600", "0700"
		description = "Manages a file with restrictive defaults. Use content_wo to omit content from state."
	}
	resp.Schema = rschema.Schema{
		Description: description,
		Attributes: map[string]rschema.Attribute{
			"id": rschema.StringAttribute{
				Computed:    true,
				Description: "SHA256 of the configured path.",
			},
			"filename": rschema.StringAttribute{
				Required:    true,
				Description: "Target path.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"content_wo":         rschema.StringAttribute{Optional: true, WriteOnly: true, Sensitive: true, Description: "Write-only UTF-8 bytes. Supply content_wo_version. No digest is stored or compared during refresh. On shell_file specify file_permission explicitly with no group or other access."},
			"content_wo_version": rschema.Int64Attribute{Optional: true, Description: "Positive rotation counter required with content_wo. Change it to write new content."},
			"content": rschema.StringAttribute{Sensitive: r.sensitive,
				Optional:    true,
				Description: "UTF-8 content. Mutually exclusive with content_base64 and source.",
			},
			"content_base64": rschema.StringAttribute{Sensitive: r.sensitive,
				Optional:    true,
				Description: "Base64-encoded binary content.",
			},
			"source": rschema.StringAttribute{
				Optional:    true,
				Description: "Local source file path.",
			},
			"file_permission": rschema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(fileMode),
				Description: "Octal file permission. Default " + fileMode + ".",
			},
			"directory_permission": rschema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(dirMode),
				Description: "Octal mode for a new parent. Default " + dirMode + ".",
			},
			"owner": rschema.StringAttribute{
				Optional:    true,
				Description: "File owner, as a user name or numeric UID.",
			},
			"group": rschema.StringAttribute{
				Optional:    true,
				Description: "File group, as a group name or numeric GID.",
			},
			"content_sha256": rschema.StringAttribute{
				Computed:  true,
				Sensitive: r.sensitive, Description: "Hex SHA256 of content, null for write-only content.",
			},
			"content_md5": rschema.StringAttribute{
				Computed:  true,
				Sensitive: r.sensitive, Description: "Hex MD5 of content, null for write-only content.",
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
				Description: "Per-stage script overrides. Omit or set to null to use built-in defaults.",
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

func (r *shellFileResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

const maxFileSize = 8 << 20

func pathID(name string) types.String {
	return types.StringValue(fmt.Sprintf("%x", sha256.Sum256([]byte(name))))
}

func (r *shellFileResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	importPath(ctx, "filename", req, resp)
}

func (r *shellFileResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return
	}
	var m shellFileModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() || m.Filename.IsUnknown() {
		return
	}
	m.ID = pathID(m.Filename.ValueString())
	if !m.ContentWOVersion.IsNull() {
		m.ContentSHA256 = types.StringNull()
		m.ContentMD5 = types.StringNull()
	} else if !m.Source.IsUnknown() && !m.Content.IsUnknown() && !m.ContentBase64.IsUnknown() {
		data, err := m.resolveContent()
		if err != nil {
			resp.Diagnostics.AddError("Unable to plan file", err.Error())
			return
		}
		m.setDigests(data)
	}
	resp.Diagnostics.Append(resp.Plan.Set(ctx, &m)...)
}

func (m *shellFileModel) setDigests(data []byte) {
	m.ContentSHA256 = types.StringValue(fmt.Sprintf("%x", sha256.Sum256(data)))
	m.ContentMD5 = types.StringValue(fmt.Sprintf("%x", md5.Sum(data)))
}

func (m shellFileModel) resolveContent() ([]byte, error) {
	var data []byte
	var err error
	switch {
	case !m.Source.IsNull():
		f, openErr := os.Open(m.Source.ValueString())
		if openErr != nil {
			return nil, openErr
		}
		defer f.Close()
		data, err = io.ReadAll(io.LimitReader(f, maxFileSize+1))
	case !m.ContentBase64.IsNull():
		data, err = base64.StdEncoding.DecodeString(m.ContentBase64.ValueString())
	case !m.Content.IsNull():
		data = []byte(m.Content.ValueString())
	case !m.ContentWO.IsNull() && !m.ContentWO.IsUnknown():
		data = []byte(m.ContentWO.ValueString())
	default:
		return nil, fmt.Errorf("file content is unavailable")
	}
	if len(data) > maxFileSize {
		return nil, fmt.Errorf("file exceeds 8 MiB limit")
	}
	return data, err
}

func (r *shellFileResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	r.write(ctx, "create", req.Plan, req.Config, &resp.State, resp.Private, &resp.Diagnostics)
}

func (r *shellFileResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	r.write(ctx, "update", req.Plan, req.Config, &resp.State, resp.Private, &resp.Diagnostics)
}

func (r *shellFileResource) write(ctx context.Context, stage string, plan tfsdk.Plan, config tfsdk.Config, state *tfsdk.State, private targetState, diags *diag.Diagnostics) {
	var m shellFileModel
	diags.Append(plan.Get(ctx, &m)...)
	if diags.HasError() {
		return
	}
	if !m.ContentWOVersion.IsNull() {
		if !strings.HasSuffix(m.FilePermission.ValueString(), "00") {
			diags.AddError("Unsafe write-only permissions", "Set file_permission to an owner-only mode such as 0600.")
			return
		}
		diags.Append(config.GetAttribute(ctx, path.Root("content_wo"), &m.ContentWO)...)
		if diags.HasError() {
			return
		}
	}
	data, err := m.resolveContent()
	m.ContentWO = types.StringNull()
	if err != nil {
		diags.AddError("File content unavailable", err.Error())
		return
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(data))
	if m.ContentWOVersion.IsNull() {
		if !m.ContentSHA256.IsUnknown() && m.ContentSHA256.ValueString() != digest {
			diags.AddError("Source changed", "Create a new plan before writing the file.")
			return
		}
		m.setDigests(data)
	}
	m.ID = pathID(m.Filename.ValueString())
	r.run(ctx, m, stage, private, map[string]string{
		"expected_sha256": digest, "content_base64": base64.StdEncoding.EncodeToString(data),
		"file_permission": m.FilePermission.ValueString(), "directory_permission": m.DirectoryPermission.ValueString(),
		"owner": m.Owner.ValueString(), "group": m.Group.ValueString()}, diags)
	if !diags.HasError() {
		diags.Append(state.Set(ctx, &m)...)
	}
}

func (r *shellFileResource) run(ctx context.Context, m shellFileModel, stage string, private targetState, vars map[string]string, diags *diag.Diagnostics) *RunResult {
	vars["filename"] = m.Filename.ValueString()
	return runFilesystem(ctx, r.providerData, private, m.Transport, m.PrivilegeEscalation, m.Commands, DefaultFileScript, stage, vars, diags)
}

func (r *shellFileResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state shellFileModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	res := r.run(ctx, state, "read", resp.Private, map[string]string{}, &resp.Diagnostics)
	if res == nil {
		return
	}
	if len(res.Output)+len(res.SensitiveOutput) == 0 {
		resp.State.RemoveResource(ctx)
		return
	}
	state.ID = pathID(state.Filename.ValueString())
	if state.ContentWOVersion.IsNull() {
		sha := res.Output["sha256"]
		if !shaPattern.MatchString(sha) {
			resp.Diagnostics.AddError("Invalid file read", "Expected a SHA256 digest.")
			return
		}
		if sha != state.ContentSHA256.ValueString() {
			state.ContentMD5 = types.StringNull()
		}
		state.ContentSHA256 = types.StringValue(sha)
	} else {
		state.ContentSHA256 = types.StringNull()
		state.ContentMD5 = types.StringNull()
	}
	if !validObservedMode(res.Output["permission"], &resp.Diagnostics) {
		return
	}
	state.FilePermission = refreshedMode(state.FilePermission, res.Output["permission"])
	if !state.Owner.IsNull() {
		state.Owner = reconcileOwnership(state.Owner, res.Output, "owner", "owner_id")
	}
	if !state.Group.IsNull() {
		state.Group = reconcileOwnership(state.Group, res.Output, "group", "group_id")
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *shellFileResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state shellFileModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if !resp.Diagnostics.HasError() {
		r.run(ctx, state, "delete", resp.Private, map[string]string{}, &resp.Diagnostics)
	}
}
