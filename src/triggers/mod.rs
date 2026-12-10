use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::SpApiError;

/// Lifecycle action for [`RecordService::publish_event`](crate::crud::service::RecordService::publish_event).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishAction {
    Created,
    Updated,
    Deleted,
    Restored,
    ForceDeleted,
}

/// Boxed future returned by [`RecordTrigger`] lifecycle hooks.
pub type TriggerFuture<'a> = Pin<Box<dyn Future<Output = Result<(), SpApiError>> + Send + 'a>>;

/// Request and row context passed to [`RecordTrigger`] context-aware hooks.
#[derive(Debug, Clone, Copy, Default)]
pub struct TriggerContext<'a> {
    /// Authenticated caller (`WriteOptions::actor_id`), `None` when anonymous or trusted.
    pub actor_id: Option<&'a str>,
    /// Active tenant (`WriteOptions::tenant_id`), `None` when tenancy is disabled or unset.
    pub tenant_id: Option<&'a str>,
    /// Existing row before the mutation (`before_update`, `before_delete`, `before_restore`),
    /// `None` on creates and `after_*` hooks.
    pub current: Option<&'a Value>,
}

/// Domain events emitted after a record write commits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
#[non_exhaustive]
pub enum RecordEvent {
    RecordCreated {
        table: String,
        id: Value,
        record: Value,
        tenant_id: Option<String>,
        /// A child row written through its parent's nested payload (PHP audits the parent
        /// only).
        #[serde(default)]
        nested: bool,
    },
    RecordUpdated {
        table: String,
        id: Value,
        record: Value,
        tenant_id: Option<String>,
        /// The row as it was before the write, for the audit trail's old/new diff.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        previous: Option<Value>,
    },
    RecordDeleted {
        table: String,
        id: Value,
        record: Value,
        tenant_id: Option<String>,
    },
    RecordRestored {
        table: String,
        id: Value,
        record: Value,
        tenant_id: Option<String>,
    },
    RecordForceDeleted {
        table: String,
        id: Value,
        record: Value,
        tenant_id: Option<String>,
    },
    /// One bulk upsert (`POST {table}/bulk/upsert` or `upsert` operations of a mixed bulk): the
    /// ids of the rows written and the `match_on` values of each. The per-row created / updated
    /// events of the same batch are still emitted for the cache, audit and webhooks; the
    /// realtime broadcast sends this one summary instead (PHP `upserted`).
    RecordsUpserted {
        table: String,
        ids: Vec<Value>,
        match_on: Vec<String>,
        keys: Vec<Value>,
        tenant_id: Option<String>,
    },
}

/// Lifecycle hooks invoked around CRUD mutations inside the write transaction.
pub trait RecordTrigger: Send + Sync {
    fn before_create<'a>(
        &'a self,
        _table: &'a str,
        _data: &'a mut Map<String, Value>,
    ) -> TriggerFuture<'a> {
        Box::pin(async { Ok(()) })
    }

    fn after_create<'a>(&'a self, _table: &'a str, _record: &'a Value) -> TriggerFuture<'a> {
        Box::pin(async { Ok(()) })
    }

    fn before_update<'a>(
        &'a self,
        _table: &'a str,
        _id: &'a Value,
        _data: &'a mut Map<String, Value>,
    ) -> TriggerFuture<'a> {
        Box::pin(async { Ok(()) })
    }

    fn after_update<'a>(&'a self, _table: &'a str, _record: &'a Value) -> TriggerFuture<'a> {
        Box::pin(async { Ok(()) })
    }

    fn before_delete<'a>(
        &'a self,
        _table: &'a str,
        _id: &'a Value,
        _force: bool,
    ) -> TriggerFuture<'a> {
        Box::pin(async { Ok(()) })
    }

    fn after_delete<'a>(
        &'a self,
        _table: &'a str,
        _record: &'a Value,
        _force: bool,
    ) -> TriggerFuture<'a> {
        Box::pin(async { Ok(()) })
    }

    fn before_restore<'a>(&'a self, _table: &'a str, _id: &'a Value) -> TriggerFuture<'a> {
        Box::pin(async { Ok(()) })
    }

    fn after_restore<'a>(&'a self, _table: &'a str, _record: &'a Value) -> TriggerFuture<'a> {
        Box::pin(async { Ok(()) })
    }

    fn before_create_with_context<'a>(
        &'a self,
        table: &'a str,
        data: &'a mut Map<String, Value>,
        _ctx: TriggerContext<'a>,
    ) -> TriggerFuture<'a> {
        self.before_create(table, data)
    }

    fn after_create_with_context<'a>(
        &'a self,
        table: &'a str,
        record: &'a Value,
        _ctx: TriggerContext<'a>,
    ) -> TriggerFuture<'a> {
        self.after_create(table, record)
    }

    fn before_update_with_context<'a>(
        &'a self,
        table: &'a str,
        id: &'a Value,
        data: &'a mut Map<String, Value>,
        _ctx: TriggerContext<'a>,
    ) -> TriggerFuture<'a> {
        self.before_update(table, id, data)
    }

    fn after_update_with_context<'a>(
        &'a self,
        table: &'a str,
        record: &'a Value,
        _ctx: TriggerContext<'a>,
    ) -> TriggerFuture<'a> {
        self.after_update(table, record)
    }

    fn before_delete_with_context<'a>(
        &'a self,
        table: &'a str,
        id: &'a Value,
        force: bool,
        _ctx: TriggerContext<'a>,
    ) -> TriggerFuture<'a> {
        self.before_delete(table, id, force)
    }

    fn after_delete_with_context<'a>(
        &'a self,
        table: &'a str,
        record: &'a Value,
        force: bool,
        _ctx: TriggerContext<'a>,
    ) -> TriggerFuture<'a> {
        self.after_delete(table, record, force)
    }

    fn before_restore_with_context<'a>(
        &'a self,
        table: &'a str,
        id: &'a Value,
        _ctx: TriggerContext<'a>,
    ) -> TriggerFuture<'a> {
        self.before_restore(table, id)
    }

    fn after_restore_with_context<'a>(
        &'a self,
        table: &'a str,
        record: &'a Value,
        _ctx: TriggerContext<'a>,
    ) -> TriggerFuture<'a> {
        self.after_restore(table, record)
    }
}

/// Registry of per-table [`RecordTrigger`] hooks.
#[derive(Default, Clone)]
pub struct TriggerRegistry {
    triggers: BTreeMap<String, Vec<Arc<dyn RecordTrigger>>>,
}

impl TriggerRegistry {
    pub fn register(&mut self, table: impl Into<String>, trigger: Arc<dyn RecordTrigger>) {
        self.triggers.entry(table.into()).or_default().push(trigger);
    }

    pub fn for_table(&self, table: &str) -> &[Arc<dyn RecordTrigger>] {
        self.triggers.get(table).map(Vec::as_slice).unwrap_or(&[])
    }
}
