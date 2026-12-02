use serde_json::Value;

use crate::error::{HttpErrorCode, SpApiError};
use crate::schema::TableSchema;

/// Parsed optimistic concurrency expectation from `If-Match` or payload version fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExpectedVersion {
    /// Wildcard `*` matches any existing record version.
    Any,
    /// Exact version value that must match the stored record version.
    Exact(Value),
}

impl ExpectedVersion {
    /// Parses an `If-Match` HTTP header into an [`ExpectedVersion`].
    #[allow(clippy::result_large_err)]
    pub fn from_if_match(header: &str) -> Result<Self, SpApiError> {
        let parsed = parse_if_match(header)?;
        if parsed.as_str() == Some("*") {
            Ok(Self::Any)
        } else {
            Ok(Self::Exact(parsed))
        }
    }
}

/// Parses an `If-Match` header value (supporting optional `W/` weak prefix,
/// surrounding `"..."`, integer, string, or `"*"`).
///
/// Rejects empty, unterminated quotes, or malformed values with `412 Precondition Failed`.
#[allow(clippy::result_large_err)]
pub fn parse_if_match(header: &str) -> Result<Value, SpApiError> {
    let trimmed = header.trim();
    if trimmed.is_empty() {
        return Err(invalid_if_match());
    }

    if trimmed == "*" {
        return Ok(Value::String("*".to_owned()));
    }

    let token = trimmed.strip_prefix("W/").unwrap_or(trimmed).trim();
    if token.is_empty() {
        return Err(invalid_if_match());
    }

    if token.starts_with('"') {
        if token.len() < 2 || !token.ends_with('"') {
            return Err(invalid_if_match());
        }
        let inner = &token[1..token.len() - 1];
        if inner.is_empty() || inner.contains('"') {
            return Err(invalid_if_match());
        }
        return Ok(parse_version_scalar(inner));
    }

    if token.contains('"') || token.chars().any(char::is_whitespace) {
        return Err(invalid_if_match());
    }

    Ok(parse_version_scalar(token))
}

/// Verifies optimistic concurrency against `current_record` using `if_match` (when provided)
/// or `expected_version`.
///
/// Returns `412` on malformed `If-Match`, or `409` (`HttpErrorCode::VersionConflict` `10016`)
/// containing `current_record` on version mismatch.
#[allow(clippy::result_large_err)]
pub fn check_optimistic_concurrency(
    current_record: &Value,
    schema: &TableSchema,
    expected_version: Option<&Value>,
    if_match: Option<&str>,
) -> Result<(), SpApiError> {
    let expected = if let Some(raw_header) = if_match {
        ExpectedVersion::from_if_match(raw_header)?
    } else if let Some(ver) = expected_version {
        ExpectedVersion::Exact(ver.clone())
    } else {
        return Ok(());
    };

    let ExpectedVersion::Exact(expected_val) = expected else {
        return Ok(());
    };

    let version_col = schema.version_column.as_deref().unwrap_or("version");
    let Some(actual) = current_record.get(version_col) else {
        return Err(SpApiError::version_conflict(current_record.clone()));
    };

    if versions_match(actual, &expected_val) {
        Ok(())
    } else {
        Err(SpApiError::version_conflict(current_record.clone()))
    }
}

fn parse_version_scalar(raw: &str) -> Value {
    if let Ok(n) = raw.parse::<i64>() {
        Value::Number(n.into())
    } else {
        Value::String(raw.to_owned())
    }
}

fn versions_match(actual: &Value, expected: &Value) -> bool {
    if actual == expected {
        return true;
    }
    match (actual, expected) {
        (Value::Number(a), Value::String(b)) | (Value::String(b), Value::Number(a)) => {
            a.to_string() == *b
        }
        _ => false,
    }
}

fn invalid_if_match() -> SpApiError {
    SpApiError::new(
        412,
        HttpErrorCode::GeneralError,
        "Malformed If-Match header",
    )
}
