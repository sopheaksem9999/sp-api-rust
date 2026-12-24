//! The folder, move and delete tools. Unlike the six file tools they name what is missing
//! in a refusal.

// `CoreError` carries `SpApiError`, as in `helpers.rs`.
#![allow(clippy::result_large_err)]

use serde_json::{Map, Value, json};

use crate::auth::Action;
use crate::crud::service::{RecordService, RecordStore};
use crate::modules::attachments::core::{self, CoreCaller, CoreError};
use crate::modules::attachments::{
    AttachmentAccess, AttachmentRuntime, SP_ATTACHMENT_FOLDERS, SP_ATTACHMENT_LINKS,
    SP_ATTACHMENTS, TargetAction,
};

use super::attachment_tools::{
    AttachmentTool, first_link, map_core_error, meta, ok_result, optional_string, parse_uuid_arg,
    reject_unknown,
};
use super::tool::{McpCaller, ToolError, ToolResult};

/// Runs the REST decision for `action` on a table of the module.
async fn require<S: RecordStore>(
    service: &RecordService<S>,
    caller: &McpCaller,
    table: &str,
    action: Action,
) -> Result<(), ToolError> {
    let schema = service
        .registry()
        .get(table)
        .map_err(|_| ToolError::forbidden())?;
    let verb = match action {
        Action::Read => "view",
        Action::Create => "create",
        Action::Update => "update",
        _ => "delete",
    };
    service
        .access()
        .authorize_action(
            schema,
            action,
            caller.principal.as_ref(),
            caller.tenant.as_deref(),
        )
        .await
        .map_err(|_| {
            ToolError::new(
                -32002,
                format!("Forbidden: missing permission {verb}:attachment"),
            )
        })
}

fn folder_meta(row: &Value) -> Value {
    let field = |key: &str| row.get(key).cloned().unwrap_or(Value::Null);
    let parent = row
        .get("parent_id")
        .and_then(Value::as_str)
        .filter(|p| !p.is_empty());
    json!({
        "id": field("id"),
        "name": field("name"),
        "parent_id": parent,
        "visibility": field("visibility"),
        "created_at": field("created_at"),
    })
}

async fn folder_list<S: RecordStore>(
    service: &RecordService<S>,
    caller: &McpCaller,
    core_caller: &CoreCaller,
    args: &Value,
) -> Result<ToolResult, ToolError> {
    let map = reject_unknown(args, &["name", "parent_id", "limit", "cursor"])?;
    let name = optional_string(map, "name")?;
    let parent_id = optional_string(map, "parent_id")?;
    let cursor = optional_string(map, "cursor")?;
    let limit = match map.get("limit") {
        None | Some(Value::Null) => 25,
        Some(v) => v
            .as_u64()
            .filter(|n| (1..=100).contains(n))
            .and_then(|n| usize::try_from(n).ok())
            .ok_or_else(|| ToolError::invalid_params("limit must be an integer from 1 to 100"))?,
    };
    require(service, caller, SP_ATTACHMENT_FOLDERS, Action::Read).await?;

    let mut rows = match core::list_rows(
        service,
        SP_ATTACHMENT_FOLDERS,
        &[],
        &core_caller.tenant_opts(),
    )
    .await
    {
        Ok(rows) => rows,
        Err(e) => return map_core_error(e),
    };
    // Name and parent are compared here: the filter language would read "(a,b)" or quotes as
    // syntax, and these two must match exactly.
    let is = |row: &Value, key: &str, want: &Option<String>| {
        want.as_deref()
            .is_none_or(|want| row.get(key).and_then(Value::as_str) == Some(want))
    };
    rows.retain(|row| is(row, "name", &name) && is(row, "parent_id", &parent_id));
    let id = |row: &Value| {
        row.get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned()
    };
    rows.sort_by_key(|row| id(row));
    if let Some(cursor) = &cursor {
        rows.retain(|row| id(row).as_str() > cursor.as_str());
    }
    let next_cursor = (rows.len() > limit).then(|| id(&rows[limit - 1]));
    rows.truncate(limit);
    let data: Vec<Value> = rows.iter().map(folder_meta).collect();
    Ok(ok_result(json!({"data": data, "next_cursor": next_cursor})))
}

async fn folder_create<S: RecordStore>(
    service: &RecordService<S>,
    caller: &McpCaller,
    core_caller: &CoreCaller,
    args: &Value,
) -> Result<ToolResult, ToolError> {
    let map = reject_unknown(args, &["name", "parent_id"])?;
    let name = optional_string(map, "name")?
        .ok_or_else(|| ToolError::invalid_params("name is required"))?;
    let parent_id = optional_string(map, "parent_id")?;
    require(service, caller, SP_ATTACHMENT_FOLDERS, Action::Create).await?;

    let mut payload = Map::new();
    payload.insert("name".into(), json!(name));
    payload.insert("scope".into(), json!("internal"));
    payload.insert("visibility".into(), json!("private"));
    if let Some(parent) = parent_id {
        match core::check_folder(service, core_caller, Some(&parent)).await {
            Ok(()) => {}
            Err(CoreError::Invalid(_)) => {
                return Ok(ToolResult::error("Parent folder not found"));
            }
            Err(e) => return map_core_error(e),
        }
        payload.insert("parent_id".into(), json!(core::canon(&parent)));
    }
    match service
        .create(
            SP_ATTACHMENT_FOLDERS,
            Value::Object(payload),
            &core_caller.caller_opts(),
        )
        .await
    {
        Ok(row) => Ok(ok_result(folder_meta(&row))),
        Err(e) => map_core_error(CoreError::Record(e)),
    }
}

/// The file a move or delete is about, seen with the caller's own-records scope.
async fn owned<S: RecordStore>(
    service: &RecordService<S>,
    core_caller: &CoreCaller,
    id: &str,
) -> Result<Option<Value>, CoreError> {
    core::find_row(
        service,
        SP_ATTACHMENTS,
        json!(id),
        &core_caller.caller_opts(),
    )
    .await
}

/// Checks the permission, then `view`, then finds the file. `Some` is the answer to give
/// instead of making the change.
async fn refuse_change<S: RecordStore>(
    service: &RecordService<S>,
    caller: &McpCaller,
    core_caller: &CoreCaller,
    id: &str,
    action: Action,
) -> Result<Option<ToolResult>, ToolError> {
    require(service, caller, SP_ATTACHMENTS, action).await?;
    let not_found = || Some(ToolResult::error("Attachment not found"));
    if require(service, caller, SP_ATTACHMENTS, Action::Read)
        .await
        .is_err()
    {
        return Ok(not_found());
    }
    match owned(service, core_caller, id).await {
        Ok(Some(_)) => Ok(None),
        Ok(None) => Ok(not_found()),
        Err(e) => map_core_error(e).map(Some),
    }
}

async fn move_file<S: RecordStore>(
    service: &RecordService<S>,
    caller: &McpCaller,
    core_caller: &CoreCaller,
    args: &Value,
) -> Result<ToolResult, ToolError> {
    let map = reject_unknown(args, &["id", "folder_id"])?;
    let id = parse_uuid_arg(map, "id")?;
    // An omitted folder_id must never read as "the root".
    let folder = match map.get("folder_id") {
        Some(Value::Null) => None,
        Some(Value::String(s)) if !s.is_empty() && s.chars().count() <= 255 => Some(s.clone()),
        _ => {
            return Err(ToolError::invalid_params(
                "folder_id is required: a folder id, or null for the root",
            ));
        }
    };
    if let Some(refusal) = refuse_change(service, caller, core_caller, &id, Action::Update).await? {
        return Ok(refusal);
    }
    if let Err(e) = core::check_folder(service, core_caller, folder.as_deref()).await {
        return map_core_error(e);
    }
    let payload = json!({"folder_id": folder.as_deref().map(core::canon)});
    match service
        .patch(
            SP_ATTACHMENTS,
            &json!(id),
            payload,
            &core_caller.caller_opts(),
            None,
        )
        .await
    {
        Ok(row) => {
            let link = first_link(service, core_caller, &id).await;
            Ok(ok_result(meta(&row, link.as_ref(), true)))
        }
        Err(e) => map_core_error(CoreError::Record(e)),
    }
}

/// Deletes an attachment as `DELETE` does: trashed with soft deletes on, keeping the file
/// and links for a restore; otherwise the row, the file and the links go for good.
async fn remove<S: RecordStore>(
    service: &RecordService<S>,
    core_caller: &CoreCaller,
    id: &str,
) -> Result<(), CoreError> {
    service
        .delete(SP_ATTACHMENTS, &json!(id), &core_caller.caller_opts(), None)
        .await?;
    if service.registry().get(SP_ATTACHMENTS)?.soft_deletes {
        return Ok(());
    }
    let opts = core_caller.tenant_opts();
    let links = core::list_rows(
        service,
        SP_ATTACHMENT_LINKS,
        &[("attachment_id", core::eq(id))],
        &opts,
    )
    .await?;
    for link in links {
        if let Some(link_id) = link.get("id") {
            service
                .delete(SP_ATTACHMENT_LINKS, link_id, &opts, None)
                .await?;
        }
    }
    Ok(())
}

/// Deleting a file takes it from every record it is linked to, so the host's record
/// authorizer must allow unlinking it from each one.
async fn may_unlink<S: RecordStore>(
    rt: &AttachmentRuntime,
    service: &RecordService<S>,
    core_caller: &CoreCaller,
    id: &str,
) -> Result<bool, CoreError> {
    let Some(authorizer) = &rt.authorizer else {
        return Ok(true);
    };
    let principal = core_caller.require_principal()?;
    let links = core::list_rows(
        service,
        SP_ATTACHMENT_LINKS,
        &[("attachment_id", core::eq(id))],
        &core_caller.tenant_opts(),
    )
    .await?;
    let text = |row: &Value, key: &str| match row.get(key) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    };
    Ok(links.iter().all(|link| {
        authorizer.authorize(&AttachmentAccess {
            principal: &principal.id,
            action: TargetAction::Unlink,
            table: &text(link, "record_type"),
            record_id: &text(link, "record_id"),
            tenant: core_caller.tenant.as_deref(),
        })
    }))
}

async fn delete_file<S: RecordStore>(
    rt: &AttachmentRuntime,
    service: &RecordService<S>,
    caller: &McpCaller,
    core_caller: &CoreCaller,
    args: &Value,
) -> Result<ToolResult, ToolError> {
    let map = reject_unknown(args, &["id"])?;
    let id = parse_uuid_arg(map, "id")?;
    if let Some(refusal) = refuse_change(service, caller, core_caller, &id, Action::Delete).await? {
        return Ok(refusal);
    }
    match may_unlink(rt, service, core_caller, &id).await {
        Ok(true) => {}
        Ok(false) => {
            return Err(ToolError::new(
                -32002,
                "Forbidden: no unlink access to a linked record".to_owned(),
            ));
        }
        Err(e) => return map_core_error(e),
    }
    match remove(service, core_caller, &id).await {
        Ok(()) => Ok(ok_result(json!({"id": id, "deleted": true}))),
        Err(e) => map_core_error(e),
    }
}

/// The attachments of a folder, listed before an upload so that [`remove_folder_copies`]
/// never removes one stored by a concurrent upload.
pub(super) async fn folder_files<S: RecordStore>(
    service: &RecordService<S>,
    core_caller: &CoreCaller,
    folder_id: &str,
) -> Result<Vec<Value>, CoreError> {
    core::list_rows(
        service,
        SP_ATTACHMENTS,
        &[("folder_id", core::eq(folder_id))],
        &core_caller.tenant_opts(),
    )
    .await
}

/// `replace_old` for a folder upload: of the files listed `before` `kept` was stored, deletes
/// those with exactly its file name. A file linked to a record belongs to that record and
/// stays, as does one outside the caller's own-records scope. `kept` is stored by now, so a
/// copy that cannot be removed is left, as other cleanups of the module are.
pub(super) async fn remove_folder_copies<S: RecordStore>(
    service: &RecordService<S>,
    core_caller: &CoreCaller,
    kept: &Value,
    before: &[Value],
) {
    let text = |row: &Value, key: &str| {
        row.get(key)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned()
    };
    let (kept_id, name) = (text(kept, "id"), text(kept, "filename"));
    let opts = core_caller.tenant_opts();
    for row in before {
        let id = text(row, "id");
        if id == kept_id || text(row, "filename") != name {
            continue;
        }
        if !matches!(owned(service, core_caller, &id).await, Ok(Some(_))) {
            continue;
        }
        let links = core::list_rows(
            service,
            SP_ATTACHMENT_LINKS,
            &[("attachment_id", core::eq(&id))],
            &opts,
        )
        .await;
        if links.is_ok_and(|links| links.is_empty()) {
            let _ = remove(service, core_caller, &id).await;
        }
    }
}

/// Executes one folder, move or delete tool call.
pub(super) async fn call<S: RecordStore>(
    rt: &AttachmentRuntime,
    service: &RecordService<S>,
    caller: &McpCaller,
    core_caller: &CoreCaller,
    tool: AttachmentTool,
    args: &Value,
) -> Result<ToolResult, ToolError> {
    match tool {
        AttachmentTool::FolderList => folder_list(service, caller, core_caller, args).await,
        AttachmentTool::FolderCreate => folder_create(service, caller, core_caller, args).await,
        AttachmentTool::Move => move_file(service, caller, core_caller, args).await,
        AttachmentTool::Delete => delete_file(rt, service, caller, core_caller, args).await,
        _ => Err(ToolError::not_found()),
    }
}
