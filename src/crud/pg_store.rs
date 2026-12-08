//! PostgreSQL [`RecordStore`] (SPAPI-109). Skeleton: the type and its constructor.

use laravel::db::Connection;
use laravel::db::sqlx::Postgres;

/// A [`RecordStore`](crate::crud::service::RecordStore) over a PostgreSQL connection.
#[derive(Clone)]
pub struct PgRecordStore {
    connection: Connection<Postgres>,
    log_statements: bool,
}

impl PgRecordStore {
    pub fn new(connection: Connection<Postgres>) -> Self {
        Self {
            connection,
            log_statements: false,
        }
    }

    /// Records the SQL of every statement a transaction runs (for tests).
    #[must_use]
    pub fn with_statement_log(mut self) -> Self {
        self.log_statements = true;
        self
    }
}
