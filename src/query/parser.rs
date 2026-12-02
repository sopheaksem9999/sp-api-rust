use crate::error::{HttpErrorCode, SpApiError};
use crate::query::catalog::{DbDialect, FilterOperator, FilterOperatorCatalog, ResolvedOperator};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Quantifier {
    Any,
    All,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterCondition {
    pub relation: Option<String>,
    pub column: String,
    pub operator: FilterOperator,
    pub negated: bool,
    pub quantifier: Option<Quantifier>,
    pub values: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterExpr {
    And(Vec<FilterExpr>),
    Or(Vec<FilterExpr>),
    Condition(FilterCondition),
}

fn invalid_request(message: impl Into<String>) -> SpApiError {
    SpApiError::new(422, HttpErrorCode::InvalidRequest, message)
}

#[allow(clippy::result_large_err)]
pub fn parse_query_filters(
    params: &[(&str, &str)],
    dialect: DbDialect,
) -> Result<Option<FilterExpr>, SpApiError> {
    if params.is_empty() {
        return Ok(None);
    }

    let mut exprs = Vec::with_capacity(params.len());
    for &(key, value) in params {
        exprs.push(parse_filter_param(key, value, dialect)?);
    }

    if exprs.len() == 1 {
        Ok(exprs.into_iter().next())
    } else {
        Ok(Some(FilterExpr::And(exprs)))
    }
}

#[allow(clippy::result_large_err)]
pub fn parse_filter_param(
    key: &str,
    value: &str,
    dialect: DbDialect,
) -> Result<FilterExpr, SpApiError> {
    let key = key.trim();
    if key == "and" || key == "or" {
        let items = split_group_body(value, key)?;
        let mut parsed = Vec::with_capacity(items.len());
        for item in items {
            parsed.push(parse_group_item(item, dialect)?);
        }
        return Ok(if key == "and" {
            FilterExpr::And(parsed)
        } else {
            FilterExpr::Or(parsed)
        });
    }

    let (relation, column) = parse_target_key(key)?;
    let (op_spec, raw_val) = split_top_level_op_and_value(value)?;
    let condition = build_condition(relation, column, op_spec, raw_val, dialect)?;
    Ok(FilterExpr::Condition(condition))
}

#[allow(clippy::result_large_err)]
fn parse_group_item(item: &str, dialect: DbDialect) -> Result<FilterExpr, SpApiError> {
    let item = item.trim();
    if item.is_empty() {
        return Err(invalid_request("Empty filter expression inside group"));
    }

    if let Some(rest) = item.strip_prefix("and(") {
        let _ = rest;
        let items = split_group_body(item.strip_prefix("and").unwrap_or(""), "and")?;
        let mut parsed = Vec::with_capacity(items.len());
        for sub in items {
            parsed.push(parse_group_item(sub, dialect)?);
        }
        return Ok(FilterExpr::And(parsed));
    }

    if let Some(rest) = item.strip_prefix("or(") {
        let _ = rest;
        let items = split_group_body(item.strip_prefix("or").unwrap_or(""), "or")?;
        let mut parsed = Vec::with_capacity(items.len());
        for sub in items {
            parsed.push(parse_group_item(sub, dialect)?);
        }
        return Ok(FilterExpr::Or(parsed));
    }

    let parts = split_group_condition(item, dialect)?;
    let condition = build_condition(
        parts.relation,
        parts.column,
        parts.op_spec,
        parts.raw_val,
        dialect,
    )?;
    Ok(FilterExpr::Condition(condition))
}

struct GroupConditionParts<'a> {
    relation: Option<String>,
    column: String,
    op_spec: &'a str,
    raw_val: Option<&'a str>,
}

#[allow(clippy::result_large_err)]
fn parse_target_key(key: &str) -> Result<(Option<String>, String), SpApiError> {
    if key.is_empty() {
        return Err(invalid_request("Filter column name cannot be empty"));
    }
    let parts: Vec<&str> = key.split('.').collect();
    match parts.as_slice() {
        [col] if is_valid_ident(col) => Ok((None, (*col).to_owned())),
        [rel, col] if is_valid_ident(rel) && is_valid_ident(col) => {
            Ok((Some((*rel).to_owned()), (*col).to_owned()))
        }
        _ => Err(invalid_request(format!(
            "Invalid filter target `{key}`: only `column` or one-level `relation.column` is supported"
        ))),
    }
}

fn is_valid_ident(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

#[allow(clippy::result_large_err)]
fn split_top_level_op_and_value(value: &str) -> Result<(&str, Option<&str>), SpApiError> {
    let value = value.trim();
    if value.is_empty() {
        return Err(invalid_request("Filter operator cannot be empty"));
    }

    if let Some(after_not) = value.strip_prefix("not.") {
        match after_not.find('.') {
            Some(idx) => {
                let op_end = 4 + idx;
                Ok((&value[..op_end], Some(&value[op_end + 1..])))
            }
            None => Ok((value, None)),
        }
    } else {
        match value.find('.') {
            Some(idx) => Ok((&value[..idx], Some(&value[idx + 1..]))),
            None => Ok((value, None)),
        }
    }
}

#[allow(clippy::result_large_err)]
fn split_group_condition(
    item: &str,
    dialect: DbDialect,
) -> Result<GroupConditionParts<'_>, SpApiError> {
    let (seg0, rest0) = item
        .split_once('.')
        .ok_or_else(|| invalid_request(format!("Malformed filter condition `{item}`")))?;
    if !is_valid_ident(seg0) {
        return Err(invalid_request(format!(
            "Invalid column or relation name in `{item}`"
        )));
    }

    let (seg1, rest1_opt) = match rest0.split_once('.') {
        Some((s, r)) => (s, Some(r)),
        None => (rest0, None),
    };

    // Case 1: `col.not.<op>(.<val>)?`
    if seg1 == "not" {
        let rest1 = rest1_opt
            .ok_or_else(|| invalid_request(format!("Incomplete `not.` operator in `{item}`")))?;
        let (op_tok, val_opt) = match rest1.split_once('.') {
            Some((o, v)) => (o, Some(v)),
            None => (rest1, None),
        };
        let op_len = "not.".len() + op_tok.len();
        let op_spec = &rest0[..op_len];
        return Ok(GroupConditionParts {
            relation: None,
            column: seg0.to_owned(),
            op_spec,
            raw_val: val_opt,
        });
    }

    // Case 2: `col.<op>(.<val>)?` where seg1 is a recognized operator token
    if looks_like_operator(seg1, dialect) {
        return Ok(GroupConditionParts {
            relation: None,
            column: seg0.to_owned(),
            op_spec: seg1,
            raw_val: rest1_opt,
        });
    }

    // Case 3: `rel.col.<op>...` or `rel.col.not.<op>...`
    if !is_valid_ident(seg1) {
        return Err(invalid_request(format!(
            "Unknown operator or invalid column `{seg1}` in `{item}`"
        )));
    }
    let rest1 =
        rest1_opt.ok_or_else(|| invalid_request(format!("Missing filter operator in `{item}`")))?;

    let (seg2, rest2_opt) = match rest1.split_once('.') {
        Some((s, r)) => (s, Some(r)),
        None => (rest1, None),
    };

    if seg2 == "not" {
        let rest2 = rest2_opt
            .ok_or_else(|| invalid_request(format!("Incomplete `not.` operator in `{item}`")))?;
        let (op_tok, val_opt) = match rest2.split_once('.') {
            Some((o, v)) => (o, Some(v)),
            None => (rest2, None),
        };
        let op_len = "not.".len() + op_tok.len();
        let op_spec = &rest1[..op_len];
        return Ok(GroupConditionParts {
            relation: Some(seg0.to_owned()),
            column: seg1.to_owned(),
            op_spec,
            raw_val: val_opt,
        });
    }

    if looks_like_operator(seg2, dialect) {
        return Ok(GroupConditionParts {
            relation: Some(seg0.to_owned()),
            column: seg1.to_owned(),
            op_spec: seg2,
            raw_val: rest2_opt,
        });
    }

    Err(invalid_request(format!(
        "Invalid filter target or unknown operator in `{item}`"
    )))
}

fn looks_like_operator(token: &str, dialect: DbDialect) -> bool {
    let base = strip_quantifier_suffix(token).0;
    FilterOperatorCatalog::parse(base, dialect).is_ok()
}

fn strip_quantifier_suffix(op_spec: &str) -> (&str, Option<Quantifier>) {
    if let Some(base) = op_spec.strip_suffix("(any)") {
        (base, Some(Quantifier::Any))
    } else if let Some(base) = op_spec.strip_suffix("(all)") {
        (base, Some(Quantifier::All))
    } else {
        (op_spec, None)
    }
}

#[allow(clippy::result_large_err)]
fn build_condition(
    relation: Option<String>,
    column: String,
    op_spec: &str,
    raw_val: Option<&str>,
    dialect: DbDialect,
) -> Result<FilterCondition, SpApiError> {
    let (base_op, quantifier) = strip_quantifier_suffix(op_spec);
    let ResolvedOperator { operator, negated } = FilterOperatorCatalog::parse(base_op, dialect)?;

    if quantifier.is_some()
        && matches!(
            operator,
            FilterOperator::Is
                | FilterOperator::IsNot
                | FilterOperator::Empty
                | FilterOperator::NotEmpty
                | FilterOperator::In
                | FilterOperator::NotIn
                | FilterOperator::Between
                | FilterOperator::NotBetween
        )
    {
        return Err(invalid_request(format!(
            "Quantifier cannot be used with operator `{}`",
            operator.as_str()
        )));
    }

    let values = parse_operator_values(operator, quantifier, raw_val)?;

    Ok(FilterCondition {
        relation,
        column,
        operator,
        negated,
        quantifier,
        values,
    })
}

#[allow(clippy::result_large_err)]
fn parse_operator_values(
    operator: FilterOperator,
    quantifier: Option<Quantifier>,
    raw_val: Option<&str>,
) -> Result<Vec<String>, SpApiError> {
    match operator {
        FilterOperator::Empty | FilterOperator::NotEmpty => {
            if let Some(v) = raw_val
                && !v.is_empty()
                && !v.eq_ignore_ascii_case("true")
            {
                return Err(invalid_request(format!(
                    "Operator `{}` does not accept value `{v}`",
                    operator.as_str()
                )));
            }
            Ok(Vec::new())
        }
        FilterOperator::Is | FilterOperator::IsNot => {
            let v = raw_val
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    invalid_request(format!("Operator `{}` requires a value", operator.as_str()))
                })?;
            let normalized = v.to_ascii_lowercase();
            if matches!(normalized.as_str(), "null" | "true" | "false") {
                Ok(vec![normalized])
            } else {
                Err(invalid_request(format!(
                    "Operator `{}` only accepts `null`, `true`, or `false`, got `{v}`",
                    operator.as_str()
                )))
            }
        }
        _ if quantifier.is_some() => {
            let v = raw_val.ok_or_else(|| {
                invalid_request(format!(
                    "Operator `{}` requires a value list",
                    operator.as_str()
                ))
            })?;
            parse_value_list(v, true)
        }
        FilterOperator::In | FilterOperator::NotIn => {
            let v = raw_val.ok_or_else(|| {
                invalid_request(format!(
                    "Operator `{}` requires a value list",
                    operator.as_str()
                ))
            })?;
            // PHP parity: `in.()` is an empty list (Laravel `whereIn([])` -> no rows,
            // `whereNotIn([])` -> every row), not an error. Clients send it for `in: []`.
            if is_empty_list_literal(v) {
                return Ok(Vec::new());
            }
            parse_value_list(v, true)
        }
        FilterOperator::Between | FilterOperator::NotBetween => {
            let v = raw_val.ok_or_else(|| {
                invalid_request(format!(
                    "Operator `{}` requires two values",
                    operator.as_str()
                ))
            })?;
            let items = parse_value_list(v, false)?;
            if items.len() != 2 {
                return Err(invalid_request(format!(
                    "Operator `{}` requires exactly 2 values, got {}",
                    operator.as_str(),
                    items.len()
                )));
            }
            Ok(items)
        }
        FilterOperator::Eq | FilterOperator::Neq => {
            let v = raw_val.ok_or_else(|| {
                invalid_request(format!("Operator `{}` requires a value", operator.as_str()))
            })?;
            let trimmed = v.trim();
            if trimmed.starts_with('{') && trimmed.ends_with('}') && trimmed.len() >= 2 {
                return Ok(vec![trimmed[1..trimmed.len() - 1].to_owned()]);
            }
            if trimmed.starts_with('(') && trimmed.ends_with(')') && trimmed.len() >= 2 {
                return parse_value_list(trimmed, false);
            }
            Ok(vec![parse_single_atom(trimmed)?])
        }
        _ => {
            let v = raw_val.ok_or_else(|| {
                invalid_request(format!("Operator `{}` requires a value", operator.as_str()))
            })?;
            let trimmed = v.trim();
            if trimmed.starts_with('{') && trimmed.ends_with('}') && trimmed.len() >= 2 {
                return Ok(vec![trimmed[1..trimmed.len() - 1].to_owned()]);
            }
            Ok(vec![parse_single_atom(trimmed)?])
        }
    }
}

/// `()` or `{}` with only whitespace inside.
fn is_empty_list_literal(raw: &str) -> bool {
    let trimmed = raw.trim();
    let wrapped = (trimmed.starts_with('(') && trimmed.ends_with(')'))
        || (trimmed.starts_with('{') && trimmed.ends_with('}'));
    wrapped && trimmed.len() >= 2 && trimmed[1..trimmed.len() - 1].trim().is_empty()
}

#[allow(clippy::result_large_err)]
fn parse_single_atom(raw: &str) -> Result<String, SpApiError> {
    if raw.starts_with('"') {
        unquote_double_quoted(raw)
    } else {
        Ok(raw.to_owned())
    }
}

#[allow(clippy::result_large_err)]
fn unquote_double_quoted(raw: &str) -> Result<String, SpApiError> {
    let mut chars = raw.chars();
    if chars.next() != Some('"') {
        return Err(invalid_request("Expected opening double quote"));
    }
    let mut out = String::with_capacity(raw.len());
    let mut escaped = false;
    let mut closed = false;
    for ch in chars {
        if closed {
            return Err(invalid_request(format!(
                "Unexpected trailing characters after quoted string in `{raw}`"
            )));
        }
        if escaped {
            match ch {
                '"' | '\\' => out.push(ch),
                other => {
                    out.push('\\');
                    out.push(other);
                }
            }
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            closed = true;
        } else {
            out.push(ch);
        }
    }
    if !closed || escaped {
        return Err(invalid_request(format!(
            "Unterminated quoted string `{raw}`"
        )));
    }
    Ok(out)
}

#[allow(clippy::result_large_err)]
fn parse_value_list(raw: &str, allow_braces: bool) -> Result<Vec<String>, SpApiError> {
    let trimmed = raw.trim();
    let is_paren_wrapped = trimmed.starts_with('(') && trimmed.ends_with(')') && trimmed.len() >= 2;
    let is_brace_wrapped =
        allow_braces && trimmed.starts_with('{') && trimmed.ends_with('}') && trimmed.len() >= 2;
    let inner = if is_paren_wrapped || is_brace_wrapped {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    };

    if inner.trim().is_empty() {
        return Err(invalid_request("Filter value list cannot be empty"));
    }

    let parts = split_top_level_commas(inner)?;
    let mut out = Vec::with_capacity(parts.len());
    for part in parts {
        let p = part.trim();
        if p.is_empty() {
            return Err(invalid_request("Empty item in filter value list"));
        }
        out.push(parse_single_atom(p)?);
    }
    Ok(out)
}

#[allow(clippy::result_large_err)]
fn split_group_body<'a>(value: &'a str, group_name: &str) -> Result<Vec<&'a str>, SpApiError> {
    let trimmed = value.trim();
    if !(trimmed.starts_with('(') && trimmed.ends_with(')') && trimmed.len() >= 2) {
        return Err(invalid_request(format!(
            "Group `{group_name}` must be wrapped in parentheses"
        )));
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    if inner.trim().is_empty() {
        return Err(invalid_request(format!(
            "Group `{group_name}` cannot be empty"
        )));
    }
    split_top_level_commas(inner)
}

#[allow(clippy::result_large_err)]
fn split_top_level_commas(input: &str) -> Result<Vec<&str>, SpApiError> {
    let mut items = Vec::new();
    let mut start = 0usize;
    let mut paren_depth = 0usize;
    let mut brace_depth = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;

    for (idx, ch) in input.char_indices() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
            continue;
        }

        match ch {
            '"' => in_quotes = true,
            '(' => paren_depth += 1,
            ')' => {
                if paren_depth == 0 {
                    return Err(invalid_request(format!(
                        "Unmatched `)` in filter expression `{input}`"
                    )));
                }
                paren_depth -= 1;
            }
            '{' => brace_depth += 1,
            '}' => {
                if brace_depth == 0 {
                    return Err(invalid_request(format!(
                        "Unmatched `}}` in filter expression `{input}`"
                    )));
                }
                brace_depth -= 1;
            }
            ',' if paren_depth == 0 && brace_depth == 0 => {
                items.push(&input[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }

    if in_quotes {
        return Err(invalid_request(format!(
            "Unterminated quote in filter expression `{input}`"
        )));
    }
    if paren_depth != 0 || brace_depth != 0 {
        return Err(invalid_request(format!(
            "Unbalanced delimiters in filter expression `{input}`"
        )));
    }

    items.push(&input[start..]);
    Ok(items)
}
