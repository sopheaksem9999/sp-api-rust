use sp_api_rust::error::HttpErrorCode;
use sp_api_rust::query::catalog::{DbDialect, FilterOperator, FilterOperatorCatalog, ResolvedOperator};

#[test]
fn parses_all_catalog_operators_on_postgres_and_round_trips() {
    let all = FilterOperatorCatalog::all_operators();
    assert_eq!(all.len(), 43);

    for &op in all {
        let token = op.as_str();
        let resolved = FilterOperatorCatalog::parse(token, DbDialect::Postgres)
            .unwrap_or_else(|e| panic!("expected `{token}` to parse on postgres: {e}"));
        assert_eq!(
            resolved,
            ResolvedOperator {
                operator: op,
                negated: false,
            }
        );
        assert!(op.supports_dialect(DbDialect::Postgres));
    }
}

#[test]
fn normalizes_negated_pairs_and_sets_negated_flag_for_others() {
    let normalized = [
        ("not.eq", FilterOperator::Neq),
        ("not.in", FilterOperator::NotIn),
        ("not.is", FilterOperator::IsNot),
        ("not.empty", FilterOperator::NotEmpty),
        ("not.like", FilterOperator::NotLike),
        ("not.starts_with", FilterOperator::NotStartsWith),
        ("not.ends_with", FilterOperator::NotEndsWith),
        ("not.between", FilterOperator::NotBetween),
        ("not.date_eq", FilterOperator::DateNeq),
    ];

    for (token, expected) in normalized {
        let resolved = FilterOperatorCatalog::parse(token, DbDialect::Postgres)
            .unwrap_or_else(|e| panic!("expected `{token}` to normalize: {e}"));
        assert_eq!(
            resolved,
            ResolvedOperator {
                operator: expected,
                negated: false,
            },
            "for token `{token}`"
        );
    }

    let negated_flag = [
        ("not.gt", FilterOperator::Gt),
        ("not.gte", FilterOperator::Gte),
        ("not.lt", FilterOperator::Lt),
        ("not.lte", FilterOperator::Lte),
        ("not.ilike", FilterOperator::Ilike),
        ("not.contains", FilterOperator::Contains),
        ("not.date_gt", FilterOperator::DateGt),
        ("not.date_gte", FilterOperator::DateGte),
        ("not.date_lt", FilterOperator::DateLt),
        ("not.date_lte", FilterOperator::DateLte),
        ("not.regex", FilterOperator::Regex),
        ("not.match", FilterOperator::Match),
        ("not.imatch", FilterOperator::Imatch),
        ("not.fts", FilterOperator::Fts),
        ("not.cs", FilterOperator::Cs),
    ];

    for (token, expected) in negated_flag {
        let resolved = FilterOperatorCatalog::parse(token, DbDialect::Postgres)
            .unwrap_or_else(|e| panic!("expected `{token}` to parse with negated=true: {e}"));
        assert_eq!(
            resolved,
            ResolvedOperator {
                operator: expected,
                negated: true,
            },
            "for token `{token}`"
        );
    }
}

#[test]
fn rejects_double_negation_with_422_naming_the_operator() {
    let invalid = [
        ("not.not_like", "not_like"),
        ("not.neq", "neq"),
        ("not.not_in", "not_in"),
        ("not.is_not", "is_not"),
        ("not.not_empty", "not_empty"),
        ("not.not_starts_with", "not_starts_with"),
        ("not.not_ends_with", "not_ends_with"),
        ("not.not_between", "not_between"),
        ("not.date_neq", "date_neq"),
    ];

    for (token, op_name) in invalid {
        let err = FilterOperatorCatalog::parse(token, DbDialect::Postgres)
            .expect_err(&format!("expected `{token}` to be rejected"));
        assert_eq!(err.status_code(), 422, "for token `{token}`");
        assert_eq!(
            err.error_code(),
            HttpErrorCode::InvalidRequest,
            "for token `{token}`"
        );
        let msg = err.to_string();
        assert!(
            msg.contains(op_name),
            "expected error message `{msg}` for `{token}` to name `{op_name}`"
        );
    }
}

#[test]
fn rejects_unknown_operators_with_422() {
    for token in ["", "unknown", "not.", "not.unknown", "eq "] {
        let err = FilterOperatorCatalog::parse(token, DbDialect::Postgres)
            .expect_err(&format!("expected `{token}` to be rejected"));
        assert_eq!(err.status_code(), 422);
        assert_eq!(err.error_code(), HttpErrorCode::InvalidRequest);
    }
}

#[test]
fn enforces_dialect_restrictions_with_422() {
    let pg_only = [
        "fts", "plfts", "phfts", "wfts", "cs", "cd", "ov", "sl", "sr", "nxl", "nxr", "adj",
    ];
    for token in pg_only {
        assert!(FilterOperatorCatalog::parse(token, DbDialect::Postgres).is_ok());

        for dialect in [DbDialect::Mysql, DbDialect::Sqlite] {
            let err = FilterOperatorCatalog::parse(token, dialect)
                .expect_err(&format!("expected `{token}` to fail on {dialect:?}"));
            assert_eq!(err.status_code(), 422);
            assert_eq!(err.error_code(), HttpErrorCode::InvalidRequest);
        }

        let err = FilterOperatorCatalog::parse(&format!("not.{token}"), DbDialect::Sqlite)
            .expect_err(&format!("expected `not.{token}` to fail on Sqlite"));
        assert_eq!(err.status_code(), 422);
        assert_eq!(err.error_code(), HttpErrorCode::InvalidRequest);
    }

    let regex_ops = ["regex", "match", "imatch"];
    for token in regex_ops {
        assert!(FilterOperatorCatalog::parse(token, DbDialect::Postgres).is_ok());
        assert!(FilterOperatorCatalog::parse(token, DbDialect::Mysql).is_ok());

        let err = FilterOperatorCatalog::parse(token, DbDialect::Sqlite)
            .expect_err(&format!("expected `{token}` to fail on Sqlite"));
        assert_eq!(err.status_code(), 422);
        assert_eq!(err.error_code(), HttpErrorCode::InvalidRequest);
    }

    assert!(FilterOperatorCatalog::parse("eq", DbDialect::Sqlite).is_ok());
    assert!(FilterOperatorCatalog::parse("ilike", DbDialect::Mysql).is_ok());
    assert!(FilterOperatorCatalog::parse("between", DbDialect::Sqlite).is_ok());
}
