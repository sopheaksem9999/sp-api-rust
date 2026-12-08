-- SPAPI-109: a small, sanitized stand-in for an existing Laravel PostgreSQL schema.
--
-- It mirrors what the PHP migrations leave behind (`$table->id()`, `$table->uuid('id')`,
-- `softDeletes()`, `timestamps()`, `jsonb`, `decimal`) with values the Rust store must read back
-- unchanged: non-default timestamp precision, JSON with its own key order and spacing, trashed
-- rows, rows of two tenants. Tenant 1 / tenant A and tenant 2 / tenant B never share a row.
--
-- The harness runs this file as the connecting user inside a throwaway schema (search_path is
-- already set), then grants the non-owner test role and enables row-level security.

-- bigint id, bigint tenant ---------------------------------------------------------------
CREATE TABLE store_orders (
    id           bigserial PRIMARY KEY,
    tenant_id    bigint        NOT NULL,
    number       varchar(32)   NOT NULL,
    external_ref varchar(64),
    status       varchar(16)   NOT NULL DEFAULT 'draft',
    total        numeric(12,2) NOT NULL DEFAULT 0,
    payload      jsonb,
    placed_at    timestamptz(6),
    shipped_at   timestamp(3) without time zone,
    created_by   bigint,
    updated_by   bigint,
    deleted_by   bigint,
    version      integer       NOT NULL DEFAULT 1,
    created_at   timestamp(0) without time zone,
    updated_at   timestamp(0) without time zone,
    deleted_at   timestamptz
);
-- composite unique (per tenant) and a plain unique index, as Laravel `unique()` creates them
CREATE UNIQUE INDEX store_orders_tenant_number_unique ON store_orders (tenant_id, number);
CREATE UNIQUE INDEX store_orders_external_ref_unique ON store_orders (external_ref);

CREATE TABLE store_order_lines (
    id         bigserial PRIMARY KEY,
    tenant_id  bigint      NOT NULL,
    order_id   bigint      NOT NULL REFERENCES store_orders (id),
    sku        varchar(32) NOT NULL,
    qty        integer     NOT NULL DEFAULT 1,
    deleted_at timestamptz
);

-- uuid id, uuid tenant -------------------------------------------------------------------
CREATE TABLE store_docs (
    id           uuid PRIMARY KEY,
    tenant_id    uuid         NOT NULL,
    title        varchar(128) NOT NULL,
    body         jsonb,
    owner_id     uuid,
    published_at timestamptz(6),
    version      integer      NOT NULL DEFAULT 1,
    created_at   timestamp(0) without time zone,
    updated_at   timestamp(0) without time zone,
    deleted_at   timestamptz
);
CREATE UNIQUE INDEX store_docs_tenant_title_unique ON store_docs (tenant_id, title);

-- data ---------------------------------------------------------------------------------------
-- tenant 1: two live orders, one trashed order
INSERT INTO store_orders (id, tenant_id, number, external_ref, status, total, payload, placed_at, shipped_at, created_by, version, created_at, updated_at, deleted_at) VALUES
 (1, 1, 'A-001', 'ext-a-1', 'paid',  120.50, '{"b": 1,   "a": [1, 2,3]}',   '2026-12-03 10:00:00.123456+00', '2026-12-04 08:30:00.5',  7, 3, '2026-12-01 09:00:00', '2026-12-02 09:00:00', NULL),
 (2, 1, 'A-002', 'ext-a-2', 'draft', 0.10,   NULL,                          '2026-12-03 10:00:00+00',        NULL,                     8, 1, '2026-12-01 09:05:00', '2026-12-01 09:05:00', NULL),
 (3, 1, 'A-003', NULL,      'void',  9.99,   '{"note": "trashed"}',         NULL,                            NULL,                     7, 2, '2026-12-01 09:10:00', '2026-12-02 10:00:00', '2026-12-02 10:00:00+00');
-- tenant 2: one live order, one trashed order, and a number tenant 1 also uses
INSERT INTO store_orders (id, tenant_id, number, external_ref, status, total, payload, placed_at, shipped_at, created_by, version, created_at, updated_at, deleted_at) VALUES
 (4, 2, 'B-001', 'ext-b-1', 'paid',  300.00, '{"k": "v"}',                  '2026-12-05 12:00:00.5+00',      '2026-12-06 07:00:00.125', 9, 1, '2026-12-03 09:00:00', '2026-12-03 09:00:00', NULL),
 (5, 2, 'A-001', 'ext-b-2', 'draft', 1.00,   NULL,                          NULL,                            NULL,                     9, 1, '2026-12-03 09:10:00', '2026-12-03 09:10:00', NULL),
 (6, 2, 'B-003', NULL,      'void',  2.00,   NULL,                          NULL,                            NULL,                     9, 1, '2026-12-03 09:20:00', '2026-12-03 09:20:00', '2026-12-03 10:00:00+00');
SELECT setval('store_orders_id_seq', 6);

INSERT INTO store_order_lines (id, tenant_id, order_id, sku, qty, deleted_at) VALUES
 (1, 1, 1, 'SKU-A1', 2, NULL),
 (2, 1, 1, 'SKU-A2', 1, NULL),
 (3, 2, 4, 'SKU-B1', 5, NULL),
 (4, 2, 4, 'SKU-B2', 1, '2026-12-06 07:00:00+00');
SELECT setval('store_order_lines_id_seq', 4);

INSERT INTO store_docs (id, tenant_id, title, body, owner_id, published_at, version, created_at, updated_at, deleted_at) VALUES
 ('aaaaaaaa-0000-4000-8000-000000000001', '11111111-1111-4111-8111-111111111111', 'Welcome',  '{"blocks": [ {"t":"h1"} ]}', '0f0f0f0f-0000-4000-8000-000000000001', '2026-12-03 10:00:00.123456+00', 1, '2026-12-01 09:00:00', '2026-12-01 09:00:00', NULL),
 ('aaaaaaaa-0000-4000-8000-000000000002', '11111111-1111-4111-8111-111111111111', 'Archived', NULL,                          NULL,                                   NULL,                           2, '2026-12-01 09:00:00', '2026-12-02 09:00:00', '2026-12-02 09:00:00+00'),
 ('bbbbbbbb-0000-4000-8000-000000000001', '22222222-2222-4222-8222-222222222222', 'Welcome',  '{"other": true}',            '0f0f0f0f-0000-4000-8000-000000000002', '2026-12-05 12:00:00+00',        1, '2026-12-03 09:00:00', '2026-12-03 09:00:00', NULL);
