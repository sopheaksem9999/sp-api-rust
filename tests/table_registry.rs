use sp_api_rust::error::HttpErrorCode;
use sp_api_rust::schema::{
    ColumnDef, ColumnType, IdType, RelationDef, RelationKind, SpModelSchema, TableRegistry,
    TableSchema,
};

struct MockPostModel;

impl SpModelSchema for MockPostModel {
    fn base_schema() -> TableSchema {
        TableSchema::new("posts")
            .primary_key("uuid")
            .id_type(IdType::Uuid)
            .column(
                ColumnDef::new("uuid", ColumnType::Uuid)
                    .nullable(false)
                    .read_only(true),
            )
            .column(ColumnDef::new("title", ColumnType::String).nullable(false))
            .column(ColumnDef::new("internal_notes", ColumnType::Text).hidden(true))
            .tenant("tenant_id")
            .version_column("version")
    }
}

#[test]
fn registry_resolves_known_and_rejects_unknown_tables() {
    let mut reg = TableRegistry::default();
    reg.register_table(
        TableSchema::new("posts")
            .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
            .column(ColumnDef::new("title", ColumnType::String))
            .searchable(["title"])
            .filterable(["id", "title"])
            .sortable(["id"]),
    );

    assert!(reg.get("posts").is_ok());
    let err = reg.get("missing").unwrap_err();
    assert_eq!(err.status_code(), 404);
    assert_eq!(err.error_code(), HttpErrorCode::ResourceNotFound);
    assert_eq!(err.to_string(), "Dynamic Table [missing] not found.");
}

#[test]
fn registry_supports_register_model_relations_and_schema_options() {
    let mut reg = TableRegistry::default();
    reg.register_model::<MockPostModel>(|schema| {
        schema
            .searchable(["title"])
            .filterable(["uuid", "title"])
            .sortable(["title"])
            .hidden(["internal_notes", "tenant_id"])
            .soft_deletes(true)
            .userstamps(true)
            .auth_read(false)
            .auth_write(true)
            .relation(RelationDef::new(
                "author",
                RelationKind::BelongsTo,
                "users",
                "author_id",
                "id",
            ))
            .relation(RelationDef::new(
                "comments",
                RelationKind::HasMany,
                "comments",
                "post_uuid",
                "uuid",
            ))
    });

    let posts = reg.get("posts").expect("posts should be registered");
    assert_eq!(posts.primary_key, "uuid");
    assert_eq!(posts.id_type, IdType::Uuid);
    assert_eq!(posts.tenant_column.as_deref(), Some("tenant_id"));
    assert_eq!(posts.version_column.as_deref(), Some("version"));
    assert!(posts.soft_deletes);
    assert!(posts.userstamps);
    assert!(!posts.auth_read);
    assert!(posts.auth_write);

    assert!(posts.hidden.contains("internal_notes"));
    assert!(posts.hidden.contains("tenant_id"));
    assert!(posts.columns["uuid"].read_only);
    assert!(!posts.columns["uuid"].nullable);
    assert!(posts.columns["internal_notes"].hidden);

    let author = posts.relations.get("author").expect("author relation");
    assert_eq!(author.kind, RelationKind::BelongsTo);
    assert_eq!(author.target_table, "users");
    assert_eq!(author.foreign_key, "author_id");
    assert_eq!(author.owner_key, "id");

    let comments = posts.relations.get("comments").expect("comments relation");
    assert_eq!(comments.kind, RelationKind::HasMany);
    assert_eq!(comments.target_table, "comments");
}
