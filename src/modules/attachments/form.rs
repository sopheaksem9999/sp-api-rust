//! Request input of the attachment endpoints: JSON, query string or `multipart/form-data`,
//! with Laravel-style field validation.

use std::collections::BTreeMap;

use laravel::axum::body::Bytes;
use laravel::axum::http::header;
use laravel::time::Timestamp;
use serde_json::{Map, Value};

use crate::error::SpApiError;
use crate::modules::rpc::RpcContext;
use crate::query::datetime::parse_instant;

/// Most multipart fields read from one request.
const MAX_FIELDS: usize = 100;
/// Longest text field (the largest legitimate one is a `caption`).
const MAX_TEXT_FIELD_BYTES: usize = 64 * 1024;

/// The file part of an upload.
#[derive(Debug, Clone)]
pub struct UploadedFile {
    /// The client's file name, untrusted.
    pub name: String,
    /// The client's declared type, untrusted.
    pub content_type: Option<String>,
    pub bytes: Bytes,
}

/// Fields (and the optional `file` part) of one request.
#[derive(Debug, Default)]
pub struct Input {
    pub fields: Map<String, Value>,
    pub file: Option<UploadedFile>,
    /// A `file` part exceeded the limit while it was being read (the rest was discarded).
    pub file_too_large: bool,
}

fn invalid(message: &str) -> SpApiError {
    SpApiError::new(422, crate::error::HttpErrorCode::InvalidRequest, message)
}

impl Input {
    /// Reads the request. A `multipart/form-data` body is parsed part by part and the `file`
    /// part is cut off at `max_file_bytes` (the parser stops collecting it). The dispatcher
    /// has already read the whole body into memory, bounded by the function's body limit
    /// (`max_upload + 1 MiB`), so peak memory is a few times the file size per request, not
    /// unbounded. Other bodies are JSON (already parsed by the dispatcher); the query string
    /// fills in what the body does not carry.
    pub async fn from_ctx(ctx: &RpcContext, max_file_bytes: u64) -> Result<Self, SpApiError> {
        let content_type = ctx
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if content_type
            .to_ascii_lowercase()
            .starts_with("multipart/form-data")
        {
            let mut input =
                Self::parse_multipart(content_type, ctx.raw_body.clone(), max_file_bytes).await?;
            for (key, value) in &ctx.query {
                input
                    .fields
                    .entry(key.clone())
                    .or_insert_with(|| Value::String(value.clone()));
            }
            return Ok(input);
        }
        let mut fields = match &ctx.body {
            Value::Object(map) => map.clone(),
            _ => Map::new(),
        };
        for (key, value) in &ctx.query {
            fields
                .entry(key.clone())
                .or_insert_with(|| Value::String(value.clone()));
        }
        Ok(Self {
            fields,
            file: None,
            file_too_large: false,
        })
    }

    async fn parse_multipart(
        content_type: &str,
        body: Bytes,
        max_file_bytes: u64,
    ) -> Result<Self, SpApiError> {
        let boundary = multer::parse_boundary(content_type)
            .map_err(|_| invalid("Malformed multipart body."))?;
        let stream =
            futures_util::stream::once(async move { Ok::<Bytes, std::convert::Infallible>(body) });
        let mut multipart = multer::Multipart::new(stream, boundary);
        let mut input = Self::default();
        let mut seen = 0usize;
        while let Some(mut field) = multipart
            .next_field()
            .await
            .map_err(|_| invalid("Malformed multipart body."))?
        {
            seen += 1;
            if seen > MAX_FIELDS {
                return Err(invalid("Too many form fields."));
            }
            let name = field.name().unwrap_or("").to_owned();
            let is_file = field.file_name().is_some();
            if is_file && name == "file" && input.file.is_none() {
                let file_name = field.file_name().unwrap_or("").to_owned();
                let declared = field.content_type().map(ToString::to_string);
                let mut data = Vec::new();
                let mut too_large = false;
                while let Some(chunk) = field
                    .chunk()
                    .await
                    .map_err(|_| invalid("Malformed multipart body."))?
                {
                    if too_large {
                        continue;
                    }
                    if (data.len() + chunk.len()) as u64 > max_file_bytes {
                        too_large = true;
                        data = Vec::new();
                        continue;
                    }
                    data.extend_from_slice(&chunk);
                }
                if too_large {
                    input.file_too_large = true;
                } else {
                    input.file = Some(UploadedFile {
                        name: file_name,
                        content_type: declared,
                        bytes: Bytes::from(data),
                    });
                }
            } else if is_file {
                // Another file part is not part of the contract: read it away unbuffered.
                while field
                    .chunk()
                    .await
                    .map_err(|_| invalid("Malformed multipart body."))?
                    .is_some()
                {}
            } else {
                let mut text = Vec::new();
                while let Some(chunk) = field
                    .chunk()
                    .await
                    .map_err(|_| invalid("Malformed multipart body."))?
                {
                    if text.len() + chunk.len() > MAX_TEXT_FIELD_BYTES {
                        return Err(invalid("A form field is too large."));
                    }
                    text.extend_from_slice(&chunk);
                }
                if !name.is_empty() {
                    let text = String::from_utf8(text)
                        .map_err(|_| invalid("Malformed multipart body."))?;
                    input.fields.insert(name, Value::String(text));
                }
            }
        }
        Ok(input)
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        self.fields.get(key).filter(|v| !v.is_null())
    }

    /// The value as text when it is a non-empty string, number or bool.
    pub fn string(&self, key: &str) -> Option<String> {
        match self.get(key)? {
            Value::String(s) if !s.trim().is_empty() => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            Value::Bool(b) => Some(b.to_string()),
            _ => None,
        }
    }

    /// Laravel `filled`: present and not an empty string.
    pub fn filled(&self, key: &str) -> bool {
        self.string(key).is_some()
    }

    /// Laravel `$request->boolean($key, $default)`.
    pub fn boolean(&self, key: &str, default: bool) -> bool {
        self.get(key).and_then(parse_bool).unwrap_or(default)
    }
}

/// `true`, `false`, `1`, `0` and their string forms (also `"true"` / `"false"` in any case,
/// as PHP's `normalizeBooleanInputs` accepts).
pub fn parse_bool(value: &Value) -> Option<bool> {
    match value {
        Value::Bool(b) => Some(*b),
        Value::Number(n) => match n.as_i64() {
            Some(1) => Some(true),
            Some(0) => Some(false),
            _ => None,
        },
        Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" => Some(true),
            "false" | "0" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

/// Collects Laravel-style field errors; [`Self::finish`] turns them into the `422` envelope.
pub struct Validator<'a> {
    input: &'a Input,
    errors: BTreeMap<String, Vec<String>>,
    first: Option<String>,
}

impl<'a> Validator<'a> {
    pub fn new(input: &'a Input) -> Self {
        Self {
            input,
            errors: BTreeMap::new(),
            first: None,
        }
    }

    pub fn fail(&mut self, key: &str, message: impl Into<String>) {
        let message = message.into();
        if self.first.is_none() {
            self.first = Some(message.clone());
        }
        self.errors.entry(key.to_owned()).or_default().push(message);
    }

    pub fn required_string(&mut self, key: &str, max: usize) -> Option<String> {
        if self.input.get(key).is_none() || !self.input.filled(key) {
            self.fail(key, format!("The {key} field is required."));
            return None;
        }
        self.string(key, max)
    }

    /// An optional string of at most `max` characters.
    pub fn string(&mut self, key: &str, max: usize) -> Option<String> {
        match self.input.get(key)? {
            Value::String(s) => {
                if s.chars().count() > max {
                    self.fail(
                        key,
                        format!("The {key} may not be greater than {max} characters."),
                    );
                    return None;
                }
                (!s.trim().is_empty()).then(|| s.clone())
            }
            Value::Number(n) => Some(n.to_string()),
            _ => {
                self.fail(key, format!("The {key} must be a string."));
                None
            }
        }
    }

    pub fn integer(&mut self, key: &str, min: i64, max: i64) -> Option<i64> {
        let value = self.input.get(key)?;
        let parsed = match value {
            Value::Number(n) => n.as_i64(),
            Value::String(s) if s.trim().is_empty() => return None,
            Value::String(s) => s.trim().parse::<i64>().ok(),
            _ => None,
        };
        match parsed {
            None => {
                self.fail(key, format!("The {key} must be an integer."));
                None
            }
            Some(n) if n < min => {
                self.fail(key, format!("The {key} must be at least {min}."));
                None
            }
            Some(n) if n > max => {
                self.fail(key, format!("The {key} may not be greater than {max}."));
                None
            }
            Some(n) => Some(n),
        }
    }

    pub fn boolean(&mut self, key: &str) -> Option<bool> {
        let value = self.input.get(key)?;
        if matches!(value, Value::String(s) if s.is_empty()) {
            return None;
        }
        let parsed = parse_bool(value);
        if parsed.is_none() {
            self.fail(key, format!("The {key} field must be true or false."));
        }
        parsed
    }

    pub fn one_of(&mut self, key: &str, allowed: &[&str]) -> Option<String> {
        let value = self.input.string(key)?;
        if allowed.contains(&value.as_str()) {
            Some(value)
        } else {
            self.fail(key, format!("The selected {key} is invalid."));
            None
        }
    }

    pub fn date(&mut self, key: &str) -> Option<Timestamp> {
        let value = self.input.string(key)?;
        let parsed = parse_instant(&value);
        if parsed.is_none() {
            self.fail(key, format!("The {key} is not a valid date."));
        }
        parsed
    }

    pub fn finish(self) -> Result<(), SpApiError> {
        match self.first {
            None => Ok(()),
            Some(message) => Err(SpApiError::validation(message, self.errors)),
        }
    }
}
