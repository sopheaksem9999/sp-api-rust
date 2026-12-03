use crate::error::{HttpErrorCode, SpApiError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbDialect {
    Postgres,
    Mysql,
    Sqlite,
}

impl DbDialect {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Postgres => "postgres",
            Self::Mysql => "mysql",
            Self::Sqlite => "sqlite",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FilterOperator {
    // Equality / Null
    Eq,
    Neq,
    Is,
    IsNot,
    Empty,
    NotEmpty,
    // Lists
    In,
    NotIn,
    // Pattern
    Like,
    Contains,
    NotLike,
    StartsWith,
    NotStartsWith,
    EndsWith,
    NotEndsWith,
    Ilike,
    NotIlike,
    Regex,
    Match,
    Imatch,
    // Comparison / Range / Dates
    Gt,
    Gte,
    Lt,
    Lte,
    Between,
    NotBetween,
    DateEq,
    DateNeq,
    DateGt,
    DateGte,
    DateLt,
    DateLte,
    // PostgreSQL Full-Text Search
    Fts,
    Plfts,
    Phfts,
    Wfts,
    // PostgreSQL Array / Range
    Cs,
    Cd,
    Ov,
    Sl,
    Sr,
    Nxl,
    Nxr,
    Adj,
}

impl FilterOperator {
    pub const ALL: &'static [Self] = &[
        Self::Eq,
        Self::Neq,
        Self::Is,
        Self::IsNot,
        Self::Empty,
        Self::NotEmpty,
        Self::In,
        Self::NotIn,
        Self::Like,
        Self::Contains,
        Self::NotLike,
        Self::StartsWith,
        Self::NotStartsWith,
        Self::EndsWith,
        Self::NotEndsWith,
        Self::Ilike,
        Self::NotIlike,
        Self::Regex,
        Self::Match,
        Self::Imatch,
        Self::Gt,
        Self::Gte,
        Self::Lt,
        Self::Lte,
        Self::Between,
        Self::NotBetween,
        Self::DateEq,
        Self::DateNeq,
        Self::DateGt,
        Self::DateGte,
        Self::DateLt,
        Self::DateLte,
        Self::Fts,
        Self::Plfts,
        Self::Phfts,
        Self::Wfts,
        Self::Cs,
        Self::Cd,
        Self::Ov,
        Self::Sl,
        Self::Sr,
        Self::Nxl,
        Self::Nxr,
        Self::Adj,
    ];

    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Eq => "eq",
            Self::Neq => "neq",
            Self::Is => "is",
            Self::IsNot => "is_not",
            Self::Empty => "empty",
            Self::NotEmpty => "not_empty",
            Self::In => "in",
            Self::NotIn => "not_in",
            Self::Like => "like",
            Self::Contains => "contains",
            Self::NotLike => "not_like",
            Self::StartsWith => "starts_with",
            Self::NotStartsWith => "not_starts_with",
            Self::EndsWith => "ends_with",
            Self::NotEndsWith => "not_ends_with",
            Self::Ilike => "ilike",
            Self::NotIlike => "not_ilike",
            Self::Regex => "regex",
            Self::Match => "match",
            Self::Imatch => "imatch",
            Self::Gt => "gt",
            Self::Gte => "gte",
            Self::Lt => "lt",
            Self::Lte => "lte",
            Self::Between => "between",
            Self::NotBetween => "not_between",
            Self::DateEq => "date_eq",
            Self::DateNeq => "date_neq",
            Self::DateGt => "date_gt",
            Self::DateGte => "date_gte",
            Self::DateLt => "date_lt",
            Self::DateLte => "date_lte",
            Self::Fts => "fts",
            Self::Plfts => "plfts",
            Self::Phfts => "phfts",
            Self::Wfts => "wfts",
            Self::Cs => "cs",
            Self::Cd => "cd",
            Self::Ov => "ov",
            Self::Sl => "sl",
            Self::Sr => "sr",
            Self::Nxl => "nxl",
            Self::Nxr => "nxr",
            Self::Adj => "adj",
        }
    }

    pub const fn supports_dialect(&self, dialect: DbDialect) -> bool {
        match self {
            Self::Fts
            | Self::Plfts
            | Self::Phfts
            | Self::Wfts
            | Self::Cs
            | Self::Cd
            | Self::Ov
            | Self::Sl
            | Self::Sr
            | Self::Nxl
            | Self::Nxr
            | Self::Adj => matches!(dialect, DbDialect::Postgres),
            Self::Regex | Self::Match | Self::Imatch => {
                matches!(dialect, DbDialect::Postgres | DbDialect::Mysql)
            }
            _ => true,
        }
    }

    fn from_token(token: &str) -> Option<Self> {
        match token {
            "eq" => Some(Self::Eq),
            "neq" => Some(Self::Neq),
            "is" => Some(Self::Is),
            "is_not" => Some(Self::IsNot),
            "empty" => Some(Self::Empty),
            "not_empty" => Some(Self::NotEmpty),
            "in" => Some(Self::In),
            "not_in" => Some(Self::NotIn),
            "like" => Some(Self::Like),
            "contains" => Some(Self::Contains),
            "not_like" => Some(Self::NotLike),
            "starts_with" => Some(Self::StartsWith),
            "not_starts_with" => Some(Self::NotStartsWith),
            "ends_with" => Some(Self::EndsWith),
            "not_ends_with" => Some(Self::NotEndsWith),
            "ilike" => Some(Self::Ilike),
            "not_ilike" => Some(Self::NotIlike),
            "regex" => Some(Self::Regex),
            "match" => Some(Self::Match),
            "imatch" => Some(Self::Imatch),
            "gt" => Some(Self::Gt),
            "gte" => Some(Self::Gte),
            "lt" => Some(Self::Lt),
            "lte" => Some(Self::Lte),
            "between" => Some(Self::Between),
            "not_between" => Some(Self::NotBetween),
            "date_eq" => Some(Self::DateEq),
            "date_neq" => Some(Self::DateNeq),
            "date_gt" => Some(Self::DateGt),
            "date_gte" => Some(Self::DateGte),
            "date_lt" => Some(Self::DateLt),
            "date_lte" => Some(Self::DateLte),
            "fts" => Some(Self::Fts),
            "plfts" => Some(Self::Plfts),
            "phfts" => Some(Self::Phfts),
            "wfts" => Some(Self::Wfts),
            "cs" => Some(Self::Cs),
            "cd" => Some(Self::Cd),
            "ov" => Some(Self::Ov),
            "sl" => Some(Self::Sl),
            "sr" => Some(Self::Sr),
            "nxl" => Some(Self::Nxl),
            "nxr" => Some(Self::Nxr),
            "adj" => Some(Self::Adj),
            _ => None,
        }
    }

    const fn negated_equivalent(self) -> Option<Self> {
        match self {
            Self::Eq => Some(Self::Neq),
            Self::In => Some(Self::NotIn),
            Self::Is => Some(Self::IsNot),
            Self::Empty => Some(Self::NotEmpty),
            Self::Like => Some(Self::NotLike),
            Self::StartsWith => Some(Self::NotStartsWith),
            Self::EndsWith => Some(Self::NotEndsWith),
            Self::Between => Some(Self::NotBetween),
            Self::DateEq => Some(Self::DateNeq),
            _ => None,
        }
    }

    const fn is_already_negated(self) -> bool {
        matches!(
            self,
            Self::Neq
                | Self::NotIn
                | Self::IsNot
                | Self::NotEmpty
                | Self::NotLike
                | Self::NotIlike
                | Self::NotStartsWith
                | Self::NotEndsWith
                | Self::NotBetween
                | Self::DateNeq
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedOperator {
    pub operator: FilterOperator,
    pub negated: bool,
}

pub struct FilterOperatorCatalog;

impl FilterOperatorCatalog {
    pub const fn all_operators() -> &'static [FilterOperator] {
        FilterOperator::ALL
    }

    #[allow(clippy::result_large_err)]
    pub fn parse(token: &str, dialect: DbDialect) -> Result<ResolvedOperator, SpApiError> {
        let resolved = if let Some(inner) = token.strip_prefix("not.") {
            let op = FilterOperator::from_token(inner).ok_or_else(|| {
                SpApiError::new(
                    422,
                    HttpErrorCode::InvalidRequest,
                    format!("Unknown filter operator `not.{inner}`"),
                )
            })?;

            if op.is_already_negated() {
                return Err(SpApiError::new(
                    422,
                    HttpErrorCode::InvalidRequest,
                    format!("Filter operator `{inner}` cannot be negated with `not.`"),
                ));
            }

            match op.negated_equivalent() {
                Some(normalized) => ResolvedOperator {
                    operator: normalized,
                    negated: false,
                },
                None => ResolvedOperator {
                    operator: op,
                    negated: true,
                },
            }
        } else {
            let op = FilterOperator::from_token(token).ok_or_else(|| {
                SpApiError::new(
                    422,
                    HttpErrorCode::InvalidRequest,
                    format!("Unknown filter operator `{token}`"),
                )
            })?;
            ResolvedOperator {
                operator: op,
                negated: false,
            }
        };

        if !resolved.operator.supports_dialect(dialect) {
            return Err(SpApiError::new(
                422,
                HttpErrorCode::InvalidRequest,
                format!(
                    "Filter operator `{}` is not supported on `{}` dialect",
                    resolved.operator.as_str(),
                    dialect.as_str()
                ),
            ));
        }

        Ok(resolved)
    }
}
