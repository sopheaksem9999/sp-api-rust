use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::SpRecordConfig;
use crate::error::{HttpErrorCode, SpApiError};
use crate::query::select::SortSpec;
use crate::schema::TableSchema;

const BASE64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CursorDirection {
    #[default]
    Next,
    Prev,
}

impl CursorDirection {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Next => "next",
            Self::Prev => "prev",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CursorToken {
    pub col: String,
    pub val: Value,
    pub id: Value,
}

impl CursorToken {
    /// Encode this cursor token as RFC 4648 URL-safe unpadded base64 of its JSON representation.
    #[allow(clippy::result_large_err)]
    pub fn encode(&self) -> Result<String, SpApiError> {
        let json = serde_json::to_vec(self).map_err(|err| {
            SpApiError::new(
                500,
                HttpErrorCode::InternalServerError,
                format!("Failed to serialize cursor token: {err}"),
            )
        })?;
        Ok(base64url_encode_no_pad(&json))
    }

    /// Decode an RFC 4648 URL-safe unpadded base64 cursor token, returning 422 on invalid input.
    #[allow(clippy::result_large_err)]
    pub fn decode(token: &str) -> Result<Self, SpApiError> {
        let bytes = base64url_decode_no_pad(token)
            .ok_or_else(|| invalid_request("Invalid cursor token: malformed base64url"))?;

        let utf8 = std::str::from_utf8(&bytes)
            .map_err(|_| invalid_request("Invalid cursor token: invalid UTF-8"))?;

        let parsed: Self = serde_json::from_str(utf8)
            .map_err(|_| invalid_request("Invalid cursor token: malformed JSON"))?;

        if parsed.col.trim().is_empty() {
            return Err(invalid_request(
                "Invalid cursor token: `col` must not be empty",
            ));
        }

        Ok(parsed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CursorOptions {
    pub default_per_page: u32,
    pub per_page_max: u32,
    pub skip_total_default: bool,
    pub ignore_page_param: bool,
}

impl Default for CursorOptions {
    fn default() -> Self {
        Self {
            default_per_page: 25,
            per_page_max: 10_000,
            skip_total_default: false,
            ignore_page_param: false,
        }
    }
}

impl CursorOptions {
    pub fn from_config(config: &SpRecordConfig) -> Self {
        Self {
            default_per_page: config.default_per_page,
            per_page_max: config.per_page_max,
            skip_total_default: config.skip_total_default,
            ignore_page_param: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CursorQuery {
    pub cursor: Option<CursorToken>,
    pub direction: CursorDirection,
    pub cursor_column: String,
    pub per_page: u32,
    pub include_total: bool,
}

/// Parse and validate cursor pagination query parameters against `sort`, `schema`, and `opts`.
#[allow(clippy::result_large_err)]
pub fn parse_cursor_params(
    params: &[(&str, &str)],
    sort: &SortSpec,
    schema: &TableSchema,
    opts: &CursorOptions,
) -> Result<CursorQuery, SpApiError> {
    if !opts.ignore_page_param && params.iter().any(|(k, _)| *k == "page") {
        return Err(invalid_request(
            "Offset pagination is not supported; use cursor pagination",
        ));
    }

    let cursor_column = resolve_cursor_column(params, sort, schema)?;
    let cursor = parse_cursor_token(params, &cursor_column)?;
    let direction = parse_direction(params)?;
    let per_page = parse_per_page(params, opts)?;
    let include_total = resolve_include_total(params, opts)?;

    Ok(CursorQuery {
        cursor,
        direction,
        cursor_column,
        per_page,
        include_total,
    })
}

#[allow(clippy::result_large_err)]
fn resolve_cursor_column(
    params: &[(&str, &str)],
    sort: &SortSpec,
    schema: &TableSchema,
) -> Result<String, SpApiError> {
    if let Some(explicit) = find_last_non_empty(params, "cursor_column") {
        if !schema.columns.contains_key(explicit) {
            return Err(invalid_request(format!(
                "Unknown cursor_column `{explicit}` on table `{}`",
                schema.name
            )));
        }
        return Ok(explicit.to_owned());
    }

    if !sort.column.trim().is_empty() {
        return Ok(sort.column.clone());
    }

    if schema.columns.contains_key("created_at") {
        return Ok("created_at".to_owned());
    }

    Ok(schema.primary_key.clone())
}

#[allow(clippy::result_large_err)]
fn parse_cursor_token(
    params: &[(&str, &str)],
    cursor_column: &str,
) -> Result<Option<CursorToken>, SpApiError> {
    let Some(raw) = find_last_non_empty(params, "cursor") else {
        return Ok(None);
    };

    let token = CursorToken::decode(raw)?;
    if token.col != cursor_column {
        return Err(invalid_request(format!(
            "Cursor token column `{}` does not match active cursor column `{cursor_column}`",
            token.col
        )));
    }

    Ok(Some(token))
}

#[allow(clippy::result_large_err)]
fn parse_direction(params: &[(&str, &str)]) -> Result<CursorDirection, SpApiError> {
    let Some(raw) = find_last_non_empty(params, "direction") else {
        return Ok(CursorDirection::Next);
    };

    match raw.to_ascii_lowercase().as_str() {
        "next" => Ok(CursorDirection::Next),
        "prev" => Ok(CursorDirection::Prev),
        _ => Err(invalid_request(format!(
            "Invalid cursor direction `{raw}`; expected `next` or `prev`"
        ))),
    }
}

#[allow(clippy::result_large_err)]
fn parse_per_page(params: &[(&str, &str)], opts: &CursorOptions) -> Result<u32, SpApiError> {
    let Some(raw) = find_last_non_empty(params, "per_page") else {
        return Ok(opts.default_per_page);
    };

    let parsed = raw.parse::<u32>().map_err(|_| {
        invalid_request(format!(
            "Invalid per_page `{raw}`; expected a positive integer"
        ))
    })?;

    if parsed == 0 || parsed > opts.per_page_max {
        return Err(invalid_request(format!(
            "per_page must be between 1 and {}",
            opts.per_page_max
        )));
    }

    Ok(parsed)
}

#[allow(clippy::result_large_err)]
fn resolve_include_total(
    params: &[(&str, &str)],
    opts: &CursorOptions,
) -> Result<bool, SpApiError> {
    let mut include_total = !opts.skip_total_default;

    for &(key, raw) in params {
        let trimmed = raw.trim();
        match key {
            "total" if !trimmed.is_empty() => {
                include_total = parse_bool_flag(trimmed, "total")?;
            }
            "skip_total" => {
                include_total = !(trimmed.is_empty() || parse_bool_flag(trimmed, "skip_total")?);
            }
            "add_total" => {
                include_total = trimmed.is_empty() || parse_bool_flag(trimmed, "add_total")?;
            }
            _ => {}
        }
    }

    Ok(include_total)
}

#[allow(clippy::result_large_err)]
fn parse_bool_flag(raw: &str, name: &str) -> Result<bool, SpApiError> {
    match raw.to_ascii_lowercase().as_str() {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        _ => Err(invalid_request(format!(
            "Invalid `{name}` value `{raw}`; expected boolean"
        ))),
    }
}

fn find_last_non_empty<'a>(params: &'a [(&str, &'a str)], key: &str) -> Option<&'a str> {
    params
        .iter()
        .rev()
        .find(|(k, _)| *k == key)
        .map(|(_, v)| v.trim())
        .filter(|v| !v.is_empty())
}

fn invalid_request(message: impl Into<String>) -> SpApiError {
    SpApiError::new(422, HttpErrorCode::InvalidRequest, message)
}

fn base64url_encode_no_pad(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, remainder) = input.as_chunks::<3>();

    for chunk in chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(BASE64URL_ALPHABET[((n >> 18) & 0x3F) as usize] as char);
        out.push(BASE64URL_ALPHABET[((n >> 12) & 0x3F) as usize] as char);
        out.push(BASE64URL_ALPHABET[((n >> 6) & 0x3F) as usize] as char);
        out.push(BASE64URL_ALPHABET[(n & 0x3F) as usize] as char);
    }

    match remainder {
        [a] => {
            let n = u32::from(*a) << 16;
            out.push(BASE64URL_ALPHABET[((n >> 18) & 0x3F) as usize] as char);
            out.push(BASE64URL_ALPHABET[((n >> 12) & 0x3F) as usize] as char);
        }
        [a, b] => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            out.push(BASE64URL_ALPHABET[((n >> 18) & 0x3F) as usize] as char);
            out.push(BASE64URL_ALPHABET[((n >> 12) & 0x3F) as usize] as char);
            out.push(BASE64URL_ALPHABET[((n >> 6) & 0x3F) as usize] as char);
        }
        _ => {}
    }

    out
}

fn base64url_decode_no_pad(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }

    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let (chunks, remainder) = bytes.as_chunks::<4>();

    for chunk in chunks {
        let a = decode_sextet(chunk[0])?;
        let b = decode_sextet(chunk[1])?;
        let c = decode_sextet(chunk[2])?;
        let d = decode_sextet(chunk[3])?;
        let n = (u32::from(a) << 18)
            | (u32::from(b) << 12)
            | (u32::from(c) << 6)
            | u32::from(d);
        out.push(((n >> 16) & 0xFF) as u8);
        out.push(((n >> 8) & 0xFF) as u8);
        out.push((n & 0xFF) as u8);
    }

    match remainder {
        [] => {}
        [c0, c1] => {
            let a = decode_sextet(*c0)?;
            let b = decode_sextet(*c1)?;
            // Canonical RFC 4648 unpadded encoding requires unused trailing bits to be zero.
            if (b & 0x0F) != 0 {
                return None;
            }
            out.push((a << 2) | (b >> 4));
        }
        [c0, c1, c2] => {
            let a = decode_sextet(*c0)?;
            let b = decode_sextet(*c1)?;
            let c = decode_sextet(*c2)?;
            if (c & 0x03) != 0 {
                return None;
            }
            out.push((a << 2) | (b >> 4));
            out.push(((b & 0x0F) << 4) | (c >> 2));
        }
        _ => return None,
    }

    Some(out)
}

const fn decode_sextet(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}
