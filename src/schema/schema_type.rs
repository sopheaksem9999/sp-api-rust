//! Typed OpenAPI schema builder for [`RpcFunction`](crate::modules::rpc::RpcFunction)
//! `payload_schema` / `query_schema` / `response_schema` (PHP `RecordSchemaType`).
//!
//! `build()` checks the schema the way the PHP constructor does (properties only on objects,
//! `items` only on arrays, `required` names a declared property, a format that fits the type,
//! enum values of the type, keywords that fit the type) and returns the plain JSON value the
//! OpenAPI generator reads. [`schema_problems`] lints a hand-written `json!` schema the same way.
//!
//! ```
//! use sp_api_rust::schema::schema_type::SchemaType;
//!
//! let schema = SchemaType::object()
//!     .prop("booking_id", SchemaType::uuid().description("Target booking"))
//!     .prop("status", SchemaType::string().enum_values(["accepted", "rejected"]))
//!     .required(["booking_id", "status"])
//!     .build()
//!     .expect("a valid schema");
//! assert_eq!(schema["properties"]["status"]["enum"][0], "accepted");
//! ```

use std::fmt;

use serde_json::{Map, Value, json};

const SCHEMA_TYPES: [&str; 7] = [
    "object", "array", "string", "integer", "number", "boolean", "null",
];

/// The JSON Schema `type` of a [`SchemaType`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Object,
    Array,
    String,
    Integer,
    Number,
    Boolean,
}

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Kind::Object => "object",
            Kind::Array => "array",
            Kind::String => "string",
            Kind::Integer => "integer",
            Kind::Number => "number",
            Kind::Boolean => "boolean",
        }
    }
}

/// Everything wrong with a schema, one message per problem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaError(pub Vec<String>);

impl fmt::Display for SchemaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid schema: {}", self.0.join("; "))
    }
}

impl std::error::Error for SchemaError {}

/// A typed schema node. Build with the constructors, refine with the chained setters and
/// finish with [`SchemaType::build`].
#[derive(Debug, Clone)]
pub struct SchemaType {
    kind: Kind,
    format: Option<String>,
    title: Option<String>,
    description: Option<String>,
    example: Option<Value>,
    default: Option<Value>,
    nullable: bool,
    enum_values: Option<Vec<Value>>,
    properties: Option<Vec<(String, SchemaType)>>,
    required: Option<Vec<String>>,
    items: Option<Box<SchemaType>>,
    additional_properties: Option<bool>,
    minimum: Option<f64>,
    maximum: Option<f64>,
    min_length: Option<u64>,
    max_length: Option<u64>,
    pattern: Option<String>,
    min_items: Option<u64>,
    max_items: Option<u64>,
    read_only: bool,
    write_only: bool,
}

impl SchemaType {
    fn new(kind: Kind) -> Self {
        Self {
            kind,
            format: None,
            title: None,
            description: None,
            example: None,
            default: None,
            nullable: false,
            enum_values: None,
            properties: None,
            required: None,
            items: None,
            additional_properties: None,
            minimum: None,
            maximum: None,
            min_length: None,
            max_length: None,
            pattern: None,
            min_items: None,
            max_items: None,
            read_only: false,
            write_only: false,
        }
    }

    pub fn object() -> Self {
        Self::new(Kind::Object)
    }
    pub fn array(items: SchemaType) -> Self {
        let mut s = Self::new(Kind::Array);
        s.items = Some(Box::new(items));
        s
    }
    pub fn string() -> Self {
        Self::new(Kind::String)
    }
    pub fn integer() -> Self {
        Self::new(Kind::Integer)
    }
    pub fn number() -> Self {
        Self::new(Kind::Number)
    }
    pub fn boolean() -> Self {
        Self::new(Kind::Boolean)
    }
    pub fn uuid() -> Self {
        Self::string().format("uuid")
    }
    pub fn date() -> Self {
        Self::string().format("date")
    }
    pub fn date_time() -> Self {
        Self::string().format("date-time")
    }

    /// Adds (or replaces) an object property, keeping declaration order.
    pub fn prop(mut self, name: impl Into<String>, schema: SchemaType) -> Self {
        let name = name.into();
        let props = self.properties.get_or_insert_with(Vec::new);
        match props.iter_mut().find(|(n, _)| *n == name) {
            Some(slot) => slot.1 = schema,
            None => props.push((name, schema)),
        }
        self
    }
    pub fn required<I, S>(mut self, names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.required = Some(names.into_iter().map(Into::into).collect());
        self
    }
    pub fn format(mut self, format: impl Into<String>) -> Self {
        self.format = Some(format.into());
        self
    }
    pub fn title(mut self, title: impl Into<String>) -> Self {
        self.title = Some(title.into());
        self
    }
    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }
    pub fn example(mut self, example: impl Into<Value>) -> Self {
        self.example = Some(example.into());
        self
    }
    pub fn default_value(mut self, default: impl Into<Value>) -> Self {
        self.default = Some(default.into());
        self
    }
    pub fn nullable(mut self) -> Self {
        self.nullable = true;
        self
    }
    pub fn enum_values<I, V>(mut self, values: I) -> Self
    where
        I: IntoIterator<Item = V>,
        V: Into<Value>,
    {
        self.enum_values = Some(values.into_iter().map(Into::into).collect());
        self
    }
    pub fn additional_properties(mut self, allowed: bool) -> Self {
        self.additional_properties = Some(allowed);
        self
    }
    pub fn minimum(mut self, minimum: f64) -> Self {
        self.minimum = Some(minimum);
        self
    }
    pub fn maximum(mut self, maximum: f64) -> Self {
        self.maximum = Some(maximum);
        self
    }
    pub fn min_length(mut self, n: u64) -> Self {
        self.min_length = Some(n);
        self
    }
    pub fn max_length(mut self, n: u64) -> Self {
        self.max_length = Some(n);
        self
    }
    pub fn pattern(mut self, pattern: impl Into<String>) -> Self {
        self.pattern = Some(pattern.into());
        self
    }
    pub fn min_items(mut self, n: u64) -> Self {
        self.min_items = Some(n);
        self
    }
    pub fn max_items(mut self, n: u64) -> Self {
        self.max_items = Some(n);
        self
    }
    pub fn read_only(mut self) -> Self {
        self.read_only = true;
        self
    }
    pub fn write_only(mut self) -> Self {
        self.write_only = true;
        self
    }

    /// Validates the whole tree and returns the OpenAPI JSON value.
    pub fn build(self) -> Result<Value, SchemaError> {
        let mut problems = Vec::new();
        self.check("schema", &mut problems);
        if problems.is_empty() {
            Ok(self.to_value())
        } else {
            Err(SchemaError(problems))
        }
    }

    fn check(&self, label: &str, out: &mut Vec<String>) {
        let kind = self.kind.as_str();
        let is_object = self.kind == Kind::Object;
        let is_array = self.kind == Kind::Array;
        let is_text = self.kind == Kind::String;
        let is_numeric = matches!(self.kind, Kind::Integer | Kind::Number);

        if !is_object && (self.properties.is_some() || self.required.is_some()) {
            out.push(format!(
                "{label}: properties and required apply only to object schemas, not {kind}"
            ));
        }
        if !is_array
            && (self.items.is_some() || self.min_items.is_some() || self.max_items.is_some())
        {
            out.push(format!(
                "{label}: items, minItems and maxItems apply only to array schemas, not {kind}"
            ));
        }
        if !is_text
            && (self.min_length.is_some() || self.max_length.is_some() || self.pattern.is_some())
        {
            out.push(format!(
                "{label}: minLength, maxLength and pattern apply only to string schemas, not {kind}"
            ));
        }
        if !is_numeric && (self.minimum.is_some() || self.maximum.is_some()) {
            out.push(format!(
                "{label}: minimum and maximum apply only to integer and number schemas, not {kind}"
            ));
        }
        if !is_object && self.additional_properties.is_some() {
            out.push(format!(
                "{label}: additionalProperties applies only to object schemas, not {kind}"
            ));
        }
        if let (Some(min), Some(max)) = (self.minimum, self.maximum)
            && min > max
        {
            out.push(format!(
                "{label}: minimum {min} is greater than maximum {max}"
            ));
        }
        if let (Some(min), Some(max)) = (self.min_length, self.max_length)
            && min > max
        {
            out.push(format!(
                "{label}: minLength {min} is greater than maxLength {max}"
            ));
        }
        if let (Some(min), Some(max)) = (self.min_items, self.max_items)
            && min > max
        {
            out.push(format!(
                "{label}: minItems {min} is greater than maxItems {max}"
            ));
        }
        if is_array && self.items.is_none() {
            out.push(format!("{label}: an array schema needs items"));
        }
        if let Some(format) = &self.format
            && !format_fits(format, self.kind)
        {
            out.push(format!(
                "{label}: format {format} does not apply to {kind} schemas"
            ));
        }
        if let Some(values) = &self.enum_values {
            if values.is_empty() {
                out.push(format!("{label}: enum cannot be empty if provided"));
            }
            for value in values {
                if !self.value_fits(value) {
                    out.push(format!("{label}: enum value {value} is not a {kind}"));
                }
            }
        }
        if self.read_only && self.write_only {
            out.push(format!(
                "{label}: a schema cannot be both readOnly and writeOnly"
            ));
        }
        for (name, property) in self.properties.iter().flatten() {
            if name.is_empty() {
                out.push(format!("{label}: object properties must be keyed by name"));
            }
            property.check(&format!("{label}.properties.{name}"), out);
        }
        let declared: Vec<&str> = self
            .properties
            .iter()
            .flatten()
            .map(|(n, _)| n.as_str())
            .collect();
        let unknown: Vec<&str> = self
            .required
            .iter()
            .flatten()
            .map(String::as_str)
            .filter(|n| !declared.contains(n))
            .collect();
        if !unknown.is_empty() {
            out.push(format!(
                "{label}: required lists properties that are not declared: {}",
                unknown.join(", ")
            ));
        }
        if let Some(items) = &self.items {
            items.check(&format!("{label}.items"), out);
        }
    }

    fn value_fits(&self, value: &Value) -> bool {
        match (self.kind, value) {
            (_, Value::Null) => self.nullable,
            (Kind::String, Value::String(_)) => true,
            (Kind::Integer, Value::Number(n)) => n.is_i64() || n.is_u64(),
            (Kind::Number, Value::Number(_)) => true,
            (Kind::Boolean, Value::Bool(_)) => true,
            _ => false,
        }
    }

    fn to_value(&self) -> Value {
        let mut out = Map::new();
        out.insert("type".into(), json!(self.kind.as_str()));
        let mut put = |key: &str, value: Option<Value>| {
            if let Some(value) = value {
                out.insert(key.into(), value);
            }
        };
        put("format", self.format.clone().map(Value::from));
        put("title", self.title.clone().map(Value::from));
        put("description", self.description.clone().map(Value::from));
        put("example", self.example.clone());
        put("default", self.default.clone());
        put("nullable", self.nullable.then_some(Value::Bool(true)));
        put("enum", self.enum_values.clone().map(Value::Array));
        put(
            "properties",
            self.properties.as_ref().map(|props| {
                Value::Object(
                    props
                        .iter()
                        .map(|(name, schema)| (name.clone(), schema.to_value()))
                        .collect(),
                )
            }),
        );
        put(
            "required",
            self.required
                .as_ref()
                .filter(|r| !r.is_empty())
                .map(|r| json!(r)),
        );
        put("items", self.items.as_ref().map(|i| i.to_value()));
        put(
            "additionalProperties",
            self.additional_properties.map(Value::Bool),
        );
        put("minimum", self.minimum.map(number));
        put("maximum", self.maximum.map(number));
        put("minLength", self.min_length.map(Value::from));
        put("maxLength", self.max_length.map(Value::from));
        put("pattern", self.pattern.clone().map(Value::from));
        put("minItems", self.min_items.map(Value::from));
        put("maxItems", self.max_items.map(Value::from));
        put("readOnly", self.read_only.then_some(Value::Bool(true)));
        put("writeOnly", self.write_only.then_some(Value::Bool(true)));
        Value::Object(out)
    }
}

/// Whole numbers stay integers (`1`, not `1.0`) in the generated document.
fn number(n: f64) -> Value {
    if n.fract() == 0.0 && n.abs() < 9.0e15 {
        Value::from(n as i64)
    } else {
        Value::from(n)
    }
}

fn format_fits(format: &str, kind: Kind) -> bool {
    match format {
        "uuid" | "date" | "date-time" | "email" | "uri" | "hostname" | "ipv4" | "ipv6" | "byte"
        | "binary" | "password" => kind == Kind::String,
        "int32" | "int64" => kind == Kind::Integer,
        "float" | "double" => kind == Kind::Number,
        _ => true,
    }
}

/// Problems in a hand-written (`json!`) schema, as messages (PHP `schemaProblems`): an unknown
/// `type`, a non-object `properties`, a malformed `required` or one naming an undeclared
/// property, checked through nested properties and `items`. An empty list means it is fine.
pub fn schema_problems(label: &str, schema: &Value) -> Vec<String> {
    let Some(object) = schema.as_object() else {
        return if schema.is_null() {
            Vec::new()
        } else {
            vec![format!("{label} must be a JSON object")]
        };
    };
    let mut problems = Vec::new();
    let types: Vec<&Value> = match object.get("type") {
        Some(Value::Array(items)) => items.iter().collect(),
        Some(one) => vec![one],
        None => Vec::new(),
    };
    for one in types {
        match one.as_str() {
            Some(t) if SCHEMA_TYPES.contains(&t) => {}
            Some(t) => problems.push(format!(
                "{label}.type must be one of [{}]; got: {t}",
                SCHEMA_TYPES.join(", ")
            )),
            None => problems.push(format!(
                "{label}.type must be one of [{}]; got a non-string",
                SCHEMA_TYPES.join(", ")
            )),
        }
    }
    let properties = match object.get("properties") {
        Some(Value::Object(map)) => Some(map),
        Some(_) => {
            problems.push(format!("{label}.properties must be an object"));
            None
        }
        None => None,
    };
    if let Some(required) = object.get("required") {
        match required.as_array() {
            Some(list)
                if list
                    .iter()
                    .all(|f| f.as_str().is_some_and(|s| !s.is_empty())) =>
            {
                if let Some(properties) = properties {
                    let unknown: Vec<&str> = list
                        .iter()
                        .filter_map(Value::as_str)
                        .filter(|name| !properties.contains_key(*name))
                        .collect();
                    if !unknown.is_empty() {
                        problems.push(format!(
                            "{label}.required lists properties that are not declared: {}",
                            unknown.join(", ")
                        ));
                    }
                }
            }
            _ => problems.push(format!("{label}.required must be a list of property names")),
        }
    }
    for (name, definition) in properties.into_iter().flatten() {
        if definition.is_object() {
            problems.extend(schema_problems(
                &format!("{label}.properties.{name}"),
                definition,
            ));
        }
    }
    if let Some(items) = object.get("items")
        && items.is_object()
    {
        problems.extend(schema_problems(&format!("{label}.items"), items));
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_the_openapi_value_in_declaration_order() {
        let schema = SchemaType::object()
            .prop(
                "booking_id",
                SchemaType::uuid().description("Target booking"),
            )
            .prop(
                "status",
                SchemaType::string().enum_values(["accepted", "rejected"]),
            )
            .prop("tags", SchemaType::array(SchemaType::string()).max_items(5))
            .prop("qty", SchemaType::integer().minimum(1.0).maximum(10.0))
            .required(["booking_id", "status"])
            .build()
            .unwrap();
        assert_eq!(schema["type"], "object");
        assert_eq!(schema["properties"]["booking_id"]["format"], "uuid");
        assert_eq!(
            schema["properties"]["status"]["enum"],
            json!(["accepted", "rejected"])
        );
        assert_eq!(schema["properties"]["tags"]["items"]["type"], "string");
        assert_eq!(schema["properties"]["qty"]["minimum"], 1);
        assert_eq!(schema["required"], json!(["booking_id", "status"]));
        let keys: Vec<&String> = schema["properties"].as_object().unwrap().keys().collect();
        assert_eq!(keys.len(), 4);
    }

    #[test]
    fn rejects_required_names_that_are_not_declared() {
        let err = SchemaType::object()
            .prop("a", SchemaType::string())
            .required(["a", "b"])
            .build()
            .unwrap_err();
        assert!(err.0[0].contains("not declared: b"), "{err}");
    }

    #[test]
    fn rejects_keywords_that_do_not_fit_the_type() {
        let err = SchemaType::string()
            .minimum(1.0)
            .prop("x", SchemaType::string())
            .build()
            .unwrap_err();
        let all = err.to_string();
        assert!(all.contains("minimum and maximum apply only"), "{all}");
        assert!(
            all.contains("properties and required apply only to object"),
            "{all}"
        );
        assert!(SchemaType::integer().max_length(3).build().is_err());
        assert!(SchemaType::object().max_items(3).build().is_err());
    }

    #[test]
    fn rejects_bad_formats_enums_and_ranges() {
        assert!(SchemaType::integer().format("uuid").build().is_err());
        assert!(
            SchemaType::string()
                .enum_values(Vec::<Value>::new())
                .build()
                .is_err()
        );
        assert!(
            SchemaType::string()
                .enum_values([json!(1)])
                .build()
                .is_err()
        );
        assert!(
            SchemaType::string()
                .enum_values([Value::Null])
                .build()
                .is_err()
        );
        assert!(
            SchemaType::string()
                .nullable()
                .enum_values([Value::Null])
                .build()
                .is_ok()
        );
        assert!(
            SchemaType::number()
                .minimum(5.0)
                .maximum(1.0)
                .build()
                .is_err()
        );
        assert!(
            SchemaType::integer()
                .read_only()
                .write_only()
                .build()
                .is_err()
        );
    }

    #[test]
    fn reports_the_path_of_a_nested_problem() {
        let err = SchemaType::object()
            .prop(
                "items",
                SchemaType::array(SchemaType::integer().format("date")),
            )
            .build()
            .unwrap_err();
        assert!(
            err.0[0].starts_with("schema.properties.items.items:"),
            "{err}"
        );
    }

    #[test]
    fn lints_a_raw_json_schema() {
        assert!(
            schema_problems(
                "payload",
                &json!({
                    "type": "object",
                    "properties": { "a": { "type": "string" } },
                    "required": ["a"],
                })
            )
            .is_empty()
        );
        let problems = schema_problems(
            "payload",
            &json!({
                "type": "objekt",
                "properties": { "a": { "type": "strng" } },
                "required": ["a", "z"],
            }),
        );
        assert_eq!(problems.len(), 3, "{problems:?}");
        assert!(
            problems
                .iter()
                .any(|p| p.contains("payload.properties.a.type"))
        );
        assert!(!schema_problems("q", &json!({ "properties": [], "required": "a" })).is_empty());
    }
}
