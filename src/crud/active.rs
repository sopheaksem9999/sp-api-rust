//! The record store the application runs on (SPAPI-109): the in-memory store this crate ships,
//! or, with the `postgres` feature, a [`PgRecordStore`](crate::crud::pg_store::PgRecordStore).
//!
//! The service wiring names one type, [`ActiveRecordStore`], so handlers, modules and tests do
//! not depend on which store was selected (`SP_API_RECORD_STORE`, see
//! [`crate::config::SpRecordConfig::store`]). Every method delegates to the selected store. A
//! transaction ([`ActiveTx`]) belongs to the store that opened it.

use serde_json::{Map, Value};

use crate::crud::service::{
    InMemoryRecordStore, InMemoryTx, RecordStore, StoreFuture, StoreListPage,
};
use crate::error::{HttpErrorCode, SpApiError};
use crate::helpers::PaginatedQueryPlan;
use crate::schema::{RelationDef, TableSchema};

#[cfg(feature = "postgres")]
use crate::crud::pg_store::{PgRecordStore, PgTx};

/// The selected record store.
#[derive(Clone)]
pub enum ActiveRecordStore {
    Memory(InMemoryRecordStore),
    #[cfg(feature = "postgres")]
    Postgres(PgRecordStore),
}

impl Default for ActiveRecordStore {
    fn default() -> Self {
        Self::Memory(InMemoryRecordStore::default())
    }
}

impl From<InMemoryRecordStore> for ActiveRecordStore {
    fn from(store: InMemoryRecordStore) -> Self {
        Self::Memory(store)
    }
}

#[cfg(feature = "postgres")]
impl From<PgRecordStore> for ActiveRecordStore {
    fn from(store: PgRecordStore) -> Self {
        Self::Postgres(store)
    }
}

impl ActiveRecordStore {
    /// The PostgreSQL store, when that is the selected one.
    #[cfg(feature = "postgres")]
    pub fn postgres(&self) -> Option<&PgRecordStore> {
        match self {
            Self::Postgres(store) => Some(store),
            Self::Memory(_) => None,
        }
    }

    /// The number of rows of `table` the store holds (every tenant, trashed rows included).
    pub async fn count(&self, table: &str) -> usize {
        match self {
            Self::Memory(store) => store.count(table).await,
            #[cfg(feature = "postgres")]
            Self::Postgres(store) => store.count(table).await.unwrap_or(0),
        }
    }

    /// Whether the selected store is the in-memory one.
    pub fn is_memory(&self) -> bool {
        matches!(self, Self::Memory(_))
    }
}

/// A transaction of an [`ActiveRecordStore`].
pub enum ActiveTx {
    Memory(InMemoryTx),
    #[cfg(feature = "postgres")]
    Postgres(PgTx),
}

fn mismatch() -> SpApiError {
    SpApiError::new(
        500,
        HttpErrorCode::InternalServerError,
        "A transaction was used with a different record store than the one that opened it.",
    )
}

/// Runs `$method` on the store the transaction belongs to.
macro_rules! dispatch {
    ($self:ident, $tx:ident, $method:ident($($arg:expr),*)) => {
        match ($self, $tx) {
            (Self::Memory(store), ActiveTx::Memory(tx)) => store.$method(tx, $($arg),*),
            #[cfg(feature = "postgres")]
            (Self::Postgres(store), ActiveTx::Postgres(tx)) => store.$method(tx, $($arg),*),
            #[allow(unreachable_patterns)]
            _ => Box::pin(async { Err(mismatch()) }),
        }
    };
}

impl RecordStore for ActiveRecordStore {
    type Tx = ActiveTx;

    fn begin_tx(&self) -> StoreFuture<'_, Self::Tx> {
        match self {
            Self::Memory(store) => {
                Box::pin(async move { Ok(ActiveTx::Memory(store.begin_tx().await?)) })
            }
            #[cfg(feature = "postgres")]
            Self::Postgres(store) => {
                Box::pin(async move { Ok(ActiveTx::Postgres(store.begin_tx().await?)) })
            }
        }
    }

    fn commit(&self, tx: Self::Tx) -> StoreFuture<'_, ()> {
        match (self, tx) {
            (Self::Memory(store), ActiveTx::Memory(tx)) => store.commit(tx),
            #[cfg(feature = "postgres")]
            (Self::Postgres(store), ActiveTx::Postgres(tx)) => store.commit(tx),
            #[allow(unreachable_patterns)]
            _ => Box::pin(async { Err(mismatch()) }),
        }
    }

    fn rollback(&self, tx: Self::Tx) -> StoreFuture<'_, ()> {
        match (self, tx) {
            (Self::Memory(store), ActiveTx::Memory(tx)) => store.rollback(tx),
            #[cfg(feature = "postgres")]
            (Self::Postgres(store), ActiveTx::Postgres(tx)) => store.rollback(tx),
            #[allow(unreachable_patterns)]
            _ => Box::pin(async { Err(mismatch()) }),
        }
    }

    fn find_by_id<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        id: &'a Value,
        tenant_id: Option<&'a str>,
        include_trashed: bool,
    ) -> StoreFuture<'a, Option<Value>> {
        dispatch!(self, tx, find_by_id(schema, id, tenant_id, include_trashed))
    }

    fn find_by_id_for_update<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        id: &'a Value,
        tenant_id: Option<&'a str>,
        include_trashed: bool,
    ) -> StoreFuture<'a, Option<Value>> {
        dispatch!(
            self,
            tx,
            find_by_id_for_update(schema, id, tenant_id, include_trashed)
        )
    }

    fn find_by_keys<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        data: &'a Map<String, Value>,
        conflict_keys: &'a [String],
        tenant_id: Option<&'a str>,
    ) -> StoreFuture<'a, Option<Value>> {
        dispatch!(
            self,
            tx,
            find_by_keys(schema, data, conflict_keys, tenant_id)
        )
    }

    fn find_by_keys_for_update<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        data: &'a Map<String, Value>,
        conflict_keys: &'a [String],
        tenant_id: Option<&'a str>,
    ) -> StoreFuture<'a, Option<Value>> {
        dispatch!(
            self,
            tx,
            find_by_keys_for_update(schema, data, conflict_keys, tenant_id)
        )
    }

    fn find_all_by_keys<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        data: &'a Map<String, Value>,
        keys: &'a [String],
        tenant_id: Option<&'a str>,
        include_trashed: bool,
    ) -> StoreFuture<'a, Vec<Value>> {
        dispatch!(
            self,
            tx,
            find_all_by_keys(schema, data, keys, tenant_id, include_trashed)
        )
    }

    fn insert<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        data: Map<String, Value>,
    ) -> StoreFuture<'a, Value> {
        dispatch!(self, tx, insert(schema, data))
    }

    fn update<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        id: &'a Value,
        data: Map<String, Value>,
        tenant_id: Option<&'a str>,
    ) -> StoreFuture<'a, Option<Value>> {
        dispatch!(self, tx, update(schema, id, data, tenant_id))
    }

    fn upsert<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        data: Map<String, Value>,
        conflict_keys: &'a [String],
        tenant_id: Option<&'a str>,
    ) -> StoreFuture<'a, (Value, bool)> {
        dispatch!(self, tx, upsert(schema, data, conflict_keys, tenant_id))
    }

    fn soft_delete<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        id: &'a Value,
        deleted_by: Option<&'a str>,
        tenant_id: Option<&'a str>,
    ) -> StoreFuture<'a, Option<Value>> {
        dispatch!(self, tx, soft_delete(schema, id, deleted_by, tenant_id))
    }

    fn restore<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        id: &'a Value,
        updated_by: Option<&'a str>,
        tenant_id: Option<&'a str>,
    ) -> StoreFuture<'a, Option<Value>> {
        dispatch!(self, tx, restore(schema, id, updated_by, tenant_id))
    }

    fn force_delete<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        id: &'a Value,
        tenant_id: Option<&'a str>,
    ) -> StoreFuture<'a, Option<Value>> {
        dispatch!(self, tx, force_delete(schema, id, tenant_id))
    }

    fn list<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        plan: &'a PaginatedQueryPlan,
        tenant_id: Option<&'a str>,
    ) -> StoreFuture<'a, StoreListPage> {
        dispatch!(self, tx, list(schema, plan, tenant_id))
    }

    fn load_related<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        relation: &'a RelationDef,
        target: &'a TableSchema,
        keys: &'a [Value],
        tenant_id: Option<&'a str>,
    ) -> StoreFuture<'a, Vec<Value>> {
        dispatch!(self, tx, load_related(relation, target, keys, tenant_id))
    }
}
