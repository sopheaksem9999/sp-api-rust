use std::collections::BTreeMap;

use crate::error::{HttpErrorCode, SpApiError};
use crate::schema::TableSchema;

/// Parsed PostgREST-style `select` / `with` projection and relation inclusion tree.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SelectTree {
    pub include_all: bool,
    pub columns: Vec<String>,
    pub relations: BTreeMap<String, SelectTree>,
}

impl SelectTree {
    /// Merge another [`SelectTree`] into `self`, combining `include_all`, unique columns, and nested relations.
    pub fn merge(&mut self, other: Self) {
        self.include_all = self.include_all || other.include_all;
        for col in other.columns {
            if !self.columns.contains(&col) {
                self.columns.push(col);
            }
        }
        for (rel_name, child) in other.relations {
            match self.relations.get_mut(&rel_name) {
                Some(existing) => existing.merge(child),
                None => {
                    self.relations.insert(rel_name, child);
                }
            }
        }
    }
}

/// Parser for PostgREST-style `select` and `with` query parameters.
pub struct SelectParser;

impl SelectParser {
    /// Parse `select` (e.g. `*,customer(*,orders(*))`) and `with` (e.g. `customer,items.product`),
    /// merging both when present and enforcing `max_depth`.
    #[allow(clippy::result_large_err)]
    pub fn parse(
        select: Option<&str>,
        with: Option<&str>,
        max_depth: usize,
    ) -> Result<SelectTree, SpApiError> {
        let mut tree = match select.map(str::trim).filter(|s| !s.is_empty()) {
            Some(sel) => parse_select_expr(sel, 0, max_depth)?,
            None => SelectTree {
                include_all: true,
                columns: Vec::new(),
                relations: BTreeMap::new(),
            },
        };

        if let Some(w) = with.map(str::trim).filter(|s| !s.is_empty()) {
            let with_relations = parse_with_expr(w, max_depth)?;
            for (rel_name, child) in with_relations {
                match tree.relations.get_mut(&rel_name) {
                    Some(existing) => existing.merge(child),
                    None => {
                        tree.relations.insert(rel_name, child);
                    }
                }
            }
        }

        Ok(tree)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SortOrder {
    #[default]
    Asc,
    Desc,
}

impl SortOrder {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Asc => "asc",
            Self::Desc => "desc",
        }
    }

    pub const fn as_sql(self) -> &'static str {
        match self {
            Self::Asc => "ASC",
            Self::Desc => "DESC",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SortSpec {
    pub column: String,
    pub order: SortOrder,
}

/// Parse `sortby` and `order` against `schema`, falling back to `created_at` (if present) or `primary_key`
/// when `sortby` is omitted or undeclared in `schema.columns` / `schema.sortable`.
#[allow(clippy::result_large_err)]
pub fn parse_sort(
    sortby: Option<&str>,
    order: Option<&str>,
    schema: &TableSchema,
) -> Result<SortSpec, SpApiError> {
    // PHP defaults `order` to desc (newest first); the JS client relies on it.
    let sort_order = match order.map(str::trim).filter(|s| !s.is_empty()) {
        None => SortOrder::Desc,
        Some(raw) => match raw.to_ascii_lowercase().as_str() {
            "asc" => SortOrder::Asc,
            "desc" => SortOrder::Desc,
            _ => {
                return Err(invalid_request(format!(
                    "Invalid sort order `{raw}`; expected `asc` or `desc`"
                )));
            }
        },
    };

    let fallback = || {
        if schema.columns.contains_key("created_at") && !schema.is_hidden_column("created_at") {
            "created_at".to_owned()
        } else {
            schema.primary_key.clone()
        }
    };

    let column = match sortby.map(str::trim).filter(|s| !s.is_empty()) {
        // Sorting on a hidden column would order rows by a value the API never shows.
        Some(col) if schema.is_hidden_column(col) => {
            return Err(invalid_request(format!(
                "Column `{col}` is hidden and cannot be sorted on table `{}`",
                schema.name
            )));
        }
        Some(col) => {
            let in_columns = schema.columns.contains_key(col);
            let allowed = schema.sortable.is_empty() || schema.sortable.contains(col);
            if in_columns && allowed {
                col.to_owned()
            } else {
                fallback()
            }
        }
        None => fallback(),
    };

    Ok(SortSpec {
        column,
        order: sort_order,
    })
}

fn invalid_request(message: impl Into<String>) -> SpApiError {
    SpApiError::new(422, HttpErrorCode::InvalidRequest, message)
}

#[allow(clippy::result_large_err)]
fn split_top_level_commas(input: &str) -> Result<Vec<&str>, SpApiError> {
    let mut parts = Vec::new();
    let mut depth: usize = 0;
    let mut start = 0;

    for (idx, ch) in input.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                if depth == 0 {
                    return Err(invalid_request(
                        "Unbalanced parentheses in select expression",
                    ));
                }
                depth -= 1;
            }
            ',' if depth == 0 => {
                parts.push(&input[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }

    if depth != 0 {
        return Err(invalid_request(
            "Unbalanced parentheses in select expression",
        ));
    }

    parts.push(&input[start..]);
    Ok(parts)
}

#[allow(clippy::result_large_err)]
fn parse_select_expr(
    input: &str,
    depth: usize,
    max_depth: usize,
) -> Result<SelectTree, SpApiError> {
    let mut tree = SelectTree::default();

    for raw in split_top_level_commas(input)? {
        let item = raw.trim();
        if item.is_empty() {
            return Err(invalid_request("Empty item in select expression"));
        }

        if item == "*" {
            tree.include_all = true;
            continue;
        }

        if let Some(open_idx) = item.find('(') {
            if !item.ends_with(')') {
                return Err(invalid_request(format!(
                    "Unexpected trailing characters in select expression `{item}`"
                )));
            }
            let rel_name = item[..open_idx].trim();
            if rel_name.is_empty() {
                return Err(invalid_request("Empty relation name in select expression"));
            }

            let next_depth = depth + 1;
            if next_depth > max_depth {
                return Err(invalid_request(format!(
                    "Relation nesting depth {next_depth} exceeds maximum depth of {max_depth}"
                )));
            }

            let inner = item[open_idx + 1..item.len() - 1].trim();
            if inner.is_empty() {
                return Err(invalid_request(format!(
                    "Empty selection for relation `{rel_name}`"
                )));
            }

            let child = parse_select_expr(inner, next_depth, max_depth)?;
            match tree.relations.get_mut(rel_name) {
                Some(existing) => existing.merge(child),
                None => {
                    tree.relations.insert(rel_name.to_owned(), child);
                }
            }
        } else {
            if !tree.columns.iter().any(|c| c == item) {
                tree.columns.push(item.to_owned());
            }
        }
    }

    Ok(tree)
}

#[allow(clippy::result_large_err)]
fn parse_with_expr(
    input: &str,
    max_depth: usize,
) -> Result<BTreeMap<String, SelectTree>, SpApiError> {
    let mut relations: BTreeMap<String, SelectTree> = BTreeMap::new();

    for raw in split_top_level_commas(input)? {
        let item = raw.trim();
        if item.is_empty() {
            return Err(invalid_request("Empty item in `with` expression"));
        }

        let (path_str, inner_opt) = if let Some(open_idx) = item.find('(') {
            if !item.ends_with(')') {
                return Err(invalid_request(format!(
                    "Unexpected trailing characters in `with` expression `{item}`"
                )));
            }
            let path = item[..open_idx].trim();
            let inner = item[open_idx + 1..item.len() - 1].trim();
            if inner.is_empty() {
                return Err(invalid_request(format!(
                    "Empty selection for relation `{path}`"
                )));
            }
            (path, Some(inner))
        } else {
            (item, None)
        };

        let segments: Vec<&str> = path_str.split('.').map(str::trim).collect();
        if segments.is_empty() || segments.iter().any(|s| s.is_empty()) {
            return Err(invalid_request("Empty relation name in `with` expression"));
        }

        if segments.len() > max_depth {
            return Err(invalid_request(format!(
                "Relation nesting depth {} exceeds maximum depth of {max_depth}",
                segments.len()
            )));
        }

        let leaf_tree = match inner_opt {
            Some(inner) => parse_select_expr(inner, segments.len(), max_depth)?,
            None => SelectTree {
                include_all: true,
                columns: Vec::new(),
                relations: BTreeMap::new(),
            },
        };

        insert_with_path(&mut relations, &segments, leaf_tree);
    }

    Ok(relations)
}

fn insert_with_path(
    relations: &mut BTreeMap<String, SelectTree>,
    segments: &[&str],
    leaf_tree: SelectTree,
) {
    let Some((first, rest)) = segments.split_first() else {
        return;
    };

    if rest.is_empty() {
        match relations.entry((*first).to_owned()) {
            std::collections::btree_map::Entry::Occupied(mut occupied) => {
                occupied.get_mut().merge(leaf_tree);
            }
            std::collections::btree_map::Entry::Vacant(vacant) => {
                vacant.insert(leaf_tree);
            }
        }
    } else {
        let entry = relations
            .entry((*first).to_owned())
            .or_insert_with(|| SelectTree {
                include_all: true,
                columns: Vec::new(),
                relations: BTreeMap::new(),
            });
        insert_with_path(&mut entry.relations, rest, leaf_tree);
    }
}
