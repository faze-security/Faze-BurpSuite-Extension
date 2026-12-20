# FAZE API contract for the Burp extension

Status: **implemented on `Finder-host` branch `feature/burp-capture` (not merged or deployed)**. The three `Burp*` functions below are additive; every existing function, including `Interception_*`, is unchanged. The discovery notes further down are kept as background.

## Burp functions (schema version 1)

All three use the normal Gateway shape: `POST https://api.faze.security/<Function>`, header `apikey`, JSON body, HTTP 200 with `{"Error", "Function", "Data"}`.

### Credential

The ART integration credential is three values together:

| Value | Where | Check |
| --- | --- | --- |
| FAZE API key | `apikey` header only | Normal Gateway key checks; tenant and user come from the key |
| Client token | body `client_token` | Must equal the tenant's `clients.token` (constant-time compare, case-insensitive, 3 to 24 characters) |
| ART UUID | body `uuid` | Must be an ART in that tenant **and** the key's user must be an ART member |

Every mismatch (bad format, wrong client token, unknown UUID, foreign ART, not a member) returns the same `Error: 4`, `Data: "Access Denied"`, and records one auth failure. The server always performs both the client-token and the ART lookup, so a wrong token and an unknown UUID cost the same work. While the same API-key user has 10 or more failures in the last 10 minutes, all three functions return `Error: 9` with `Data.retry_after: 600` (the length of the failure window) before any credential is evaluated. This prevents ART UUID enumeration.

### `BurpGetSession`

Body: `client_token`, `uuid`, optional `if_scope_version` (64 lowercase hex characters; any other value is ignored and the full scope is returned).

`Data`:

| Field | Meaning |
| --- | --- |
| `art` | `{uuid, name}`. The numeric id is never returned |
| `role` | `editor` (Editor or above) or `viewer` |
| `can_ingest` | `true` for Editor and above. Viewers can log in but the client disables capture |
| `scope_version` | SHA-256 over the public scope fields |
| `unchanged` | `true` when `if_scope_version` matches; `assets` and `exclude` are then omitted |
| `limits` | `max_records` (100), `max_batch_bytes` (1 MiB), `max_record_b64` (256 KiB) |
| `assets[]` | `{asset_id, asset, protocol, type}` for non-removed, non-skipped assets. Asset tokens are never returned |
| `exclude[]` | `art.exclude` strings |

### `BurpUploadTraffic`

Body: `client_token`, `uuid`, `batch`. **`batch` is a JSON-encoded string**, not a nested object: the public Gateway path turns the body into a flat form, which would reduce a nested object to its first key. The decoded value follows [`contracts/upload_batch.schema.json`](../contracts/upload_batch.schema.json) and may be at most 1 MiB.

Order of checks: request size (the larger of the decoded batch and `Content-Length`), credential, Editor role, batch schema, quota, then a per-batch lock (`Error: 9`, `retry_after: 5` while another request holds it; the lock expires after 10 minutes).

Quota: per API-key user, at most 60 upload requests or 30 MiB in any 60 s, measured from the request size, not from client-reported values. Every request that passes validation counts, including retries and requests that end up all-duplicate. Over the limit: `Error: 9`, `retry_after: 60`. Usage is kept in `burp_capture_usage` for one day.

The server re-matches every URL against the current scope (the same rules as [`contracts/scope_vectors.json`](../contracts/scope_vectors.json)), strips sensitive headers again, replaces values of sensitive query parameters (`token`, `api_key`, `password`, `session_id`, `signature`, ...) with `REDACTED` in the URL and request line, and never trusts a client asset id. Paths are compared after resolving `.`/`..` segments; a path containing an encoded `/` or `\` never matches a path-scoped asset.

Idempotency: `capture_id` is the key. Records the client re-queues are re-sent in a new batch with the same `capture_id`; the server answers `duplicate` when the stored SHA-256 matches and `rejected`/`conflict` when it does not. Two concurrent requests carrying the same record get the same answer (the database insert decides, not an earlier read). The S3 object key is derived from the batch id and its record ids, so a retry overwrites its own object instead of creating a new one.

Ingest stops writing to S3 after 4 minutes; records not yet written come back `retryable` (`storage_unavailable`).

`Data.records[]` holds one entry per record: `{capture_id, status, reason?}`.

| Status | Client action |
| --- | --- |
| `accepted` | Done |
| `duplicate` | Done (same `capture_id` and same content already stored) |
| `rejected` | Done; `reason` is `out_of_scope`, `excluded`, `invalid_url`, `invalid_record`, `too_large`, `source_not_allowed`, or `conflict` |
| `retryable` | Re-send later with the same `capture_id` (`storage_unavailable`, `index_unavailable`) |

Storage: encrypted JSONL in the tenant `.new` bucket at `burp_capture/{art_id}/{asset_token}/{YYYY/MM/DD}/{batch_id}-{hash}.jsonl`, one object per asset per batch, where the day is the earliest `captured_at` in the object and `hash` covers the record ids. Rows go to `burp_capture_records` and `burp_capture_batches` (Alembic `0020`, which also creates `burp_capture_auth_failures` and `burp_capture_usage`). Records are indexed only after their S3 object is written.

Retention: S3 lifecycle rule expires `burp_capture/` after 30 days; a schema-loop job (run for every tenant, active or not) purges record and batch rows older than 30 days and auth-failure and usage rows older than one day. Deleting an ART deletes its S3 prefix and rows, then sweeps again 10 minutes later to remove anything an upload already in flight wrote afterwards. The second sweep runs in a background thread; if the server restarts in between, the leftovers expire with the 30-day rule.

Optional Forms bridge (`BURP_CAPTURE_FORMS_BRIDGE`, default off): after records are indexed, writes one legacy-shaped object per unique request shape to `interception/{asset_token}/...json`, at most 500 per asset per day. Requests whose `Host` header does not match the URL host are not bridged.

### `BurpGetBatchStatus`

Body: `client_token`, `uuid`, `batch_id`. `Data`: `{known, records[]}` with the same record statuses. The client calls this after a network failure, before re-sending, so a batch that was already committed is not uploaded twice.

---

## Discovery notes (background)

### Real public API shape

Public docs and Gateway code agree on this shape:

- Host: `https://api.faze.security/<Function>`
- Method: `POST`
- Auth header: `apikey` (case-insensitive). Gateway copies it into form field `apiKey`.
- Body: JSON (form is also accepted on the rewrite path)
- Success and most failures: HTTP 200 with `{"Error": <code>, "Function": "<name>", "Data": ...}`
- `Error: 0` is success. Access denied is `Error: 4`.
- Missing public-API host gate, blocked key, or overlong key: empty HTTP 500
- Direct UI-gateway `POST /api` is not the customer contract. The public host rewrite (`THIS_API=True`) is required.

There is no OAuth login, no refresh-token API, and no `/v1/art/...` REST surface.

Cookie JWT (`CTX_Session`) authenticates the dashboard UI. The Burp extension must not use cookie sessions.

### Key checks (`client_api/auth.py`, `client_api/module.py`)

- Key stored in shared `live.api.token`
- Tenant API switch, key status, license, and EULA are enforced
- Tenant and user identity are derived from the key, never from a client-supplied tenant id

## ART identity

| Identity | Source | Use |
| --- | --- | --- |
| `art.id` | numeric PK | Internal FKs, most UI routes, `GetAssets` after UUID rewrite |
| `art.uuid` | UUID v4, unique | Public third-party identity |

`client_api.client_api.start` calls `art_projects.identity.apply_art_uuid`. A UUID in `art_uuid` or a UUID-shaped `art_id` is resolved to numeric `art_id`. Unknown UUID becomes `art_id=0` with `art_uuid_unresolved`.

## Existing functions the extension can reuse

### `GetArtProjects`

- Docs: `POST /GetArtProjects`, header `apikey`
- Optional `art_uuid`, or a UUID in `art_id`, selects one project
- Numeric `art_id` on this function still lists (legacy)
- Response `Data.data[]` includes `id`, `uuid`, `name`, `exclude`, `status`, `total_assets`, ...
- Membership scoped. Unknown UUID returns an empty page, same as a foreign id

This is the real ART verify call. It does not require the assets API integration token.

### `GetAssets`

- Requires `art_id` (numeric, or UUID after rewrite)
- Optional `search`, `limit` (default 20), `offset`
- Permission: `require_art_member`
- Pagination: `prev`, `next`, `page_total`, `total`, `size`, `next_offset`, `prev_offset`
- Rows are full `get_assets` projections, including `id`, `asset`, `art_id`, scan-state fields. Docs samples are thinner than runtime rows.

This works with the user API key alone. It does not require the per-ART integration token.

### `GetArtAssets`

- Requires body `uuid` (or `art_uuid`) **and** body `token` (per-ART `assets_api_token`, not the user API key)
- UI must turn the assets API integration on (`POST /set_art_assets_api_integration`)
- Checks: API key, UUID, enabled switch, `hmac.compare_digest` of the integration token, `require_art_member`
- Any mismatch: Access Denied
- Optional `search`, `limit`, `offset`
- Same list payload as `GetAssets`

The V1 login form in the design spec listed API key/token + ART UUID. The real third-party assets API needs **two** secrets when `GetArtAssets` is used: user `apikey` and ART integration `token`. `GetAssets` after `GetArtProjects` UUID lookup is the path that needs only the user API key.

### Scope-related reads that exist

| Function | What it actually is |
| --- | --- |
| `GetArtProjects` | Returns `exclude` JSON array of strings on the ART row |
| `GetConfigurations` | Lists ART configurations. Login values are masked |
| `GetAssetsScope` | Classification flags (`api`, `grpc`, `staging`, `internal`, scan-mode flags). **Not** URL scope |
| `AddArtExclude` | Writes `art.exclude` string list. Example values in docs: `"/logout"`, `"/signout"` |
| `AddIncludeOnlyConfiguration` / `EditIncludeOnlyConfiguration` | Per-asset include-only JSON string list |

There is **no** public `GetArtExclude`. There is **no** asset-row field for scheme, port, path, or wildcard. `assets.asset` is a URL/host string (`varchar(255)`). `assets.protocol` is `http` / `https` / `grpc` or empty for schemeless types.

ART asset rows do not define wildcard, apex, port or range semantics, so the Burp capture defines them (product decision, 2026-12-20, widened the same day): a host asset covers http, https, ws and wss on every port, and the asset's registrable domain plus every name under it (`a.attackit.co.il:80` covers `b.attackit.co.il`, `z.a.attackit.co.il`, port 8081 and `wss://attackit.co.il/`); `*.host` covers subdomains only; IPv4 CIDR / dash ranges up to a /16 cover IP-literal URLs; the most specific match wins and exclusions always win. Full rules: Finder-host `burp_capture/README.md`, vectors: `contracts/scope_vectors.json`.

### Existing Burp-style upload (legacy, not V1 ingest)

Public functions, implemented in `interception/`:

| Function | Body |
| --- | --- |
| `Interception_UploadFile` | `token`, `request`, `response`, `port`, `app`, `url`, `protocol` |
| `Interception_Validation` | `token` |
| `Interception_GetScanStatus` | `token` |
| `Interception_TargetPause` / `Interception_TargetUnPause` | `token` |
| `Interception_CheckCreds` | `token` |

Behavior:

- `token` is a scan/asset token (`assets.token` or `targets.token`), **not** the ART UUID and **not** the assets API integration token
- ART asset tokens always pass the interception-enabled check. Classic scans require `targets.interception == 'True'`
- Permission: classic target owner/admin, or ART **Editor**
- One request/response pair per call
- Stored as encrypted JSON at `interception/{token}/{utc}{rand}.json` in `{db_token}.new`
- `uploads_file(..., burp=True)` return value is currently ignored
- No batch, no idempotency key, no per-record ACK, no size validation in the route
- Scanner consumes objects only while a scan for that token is running (`INTERCEPTION=True` loop, plus a pull at scan start)
- Pause/unpause helpers change target scan state. The new extension must not call those.

This path is a scan-seeding upload. It does not satisfy the V1 design (ART-scoped batches, quotas, durable ACK, redaction profile, Forms pipeline independent of a running scan).

## Proposed design paths (not found)

These names appear only in the design spec:

- `POST /v1/auth/session`
- `GET /v1/art/{art_uuid}`
- `GET /v1/art/{art_uuid}/assets`
- `POST /v1/art/{art_uuid}/traffic/batches`
- `GET /v1/art/{art_uuid}/traffic/batches/{batch_id}`

**NONE FOUND** on the Gateway.

## Adapter mapping considered during discovery (superseded by the `Burp*` functions above)

| Need | Real call today | Gap |
| --- | --- | --- |
| Authenticate | Header `apikey` on `https://api.faze.security/<Function>` | None for auth itself |
| Verify ART | `GetArtProjects` with `art_uuid` | None |
| List assets | `GetAssets` with UUID `art_id`, or `GetArtAssets` with UUID + integration token | Scope rules are host/URL strings, not explicit scheme/port/path/wildcard objects |
| Refresh scope | Re-call asset list. No ETag contract found | Conditional fetch not documented |
| Upload captures | Only `Interception_UploadFile` per asset token | No ART batch ingest, no durable per-record ACK, no quotas matching the spec |
| Forms / WebAI | Scanner writes `forms/{token}.json`. WebAI reads `faze_forms.json` from Mongo export | No Burp-batch → Forms job |

## Additive backend work (approved and implemented as the `Burp*` functions)

If the product must match the design spec, Gateway needs narrow additive functions, following existing `/api` conventions, for example:

- ART-scoped traffic batch ingest with schema version, idempotency, per-record scope revalidation, quotas, and durable ACK
- Optional batch receipt lookup
- A scope snapshot that includes assets, `art.exclude`, include-only rules, and an explicit scope version

Do not change existing `Interception_*` names, Forms S3 keys, bucket naming, or encryption wire format without a reviewed requirement.

Backend changes belong in `Finder-host` (and scanner/Forms consumers only if capture objects must enter the existing Forms pipeline). They do not belong in this JAR repository.
