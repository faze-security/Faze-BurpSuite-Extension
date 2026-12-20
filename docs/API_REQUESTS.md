# API requests sent by the FAZE Burp extension

This file lists every outbound request the extension sends. All values below are synthetic. Do not use a live API key, client token, or ART UUID in examples.

Production base URL: `https://api.faze.security`. The local `-dev` JAR may use another HTTPS URL, or plain HTTP only to `localhost`, `127.0.0.1`, or `[::1]`.

FAZE calls are `POST {base}/{Function}` with:

- `Content-Type: application/json`
- `Accept: application/json`
- `apikey: <FAZE API key>`
- `User-Agent: FAZE-Burp-Extension/1.0`
- JSON body that always includes `client_token` and `uuid`

The client does not follow redirects. Success and most application failures are HTTP 200 with `{"Error": <code>, "Function": "<name>", "Data": ...}`. `Error: 0` is success. `Error: 4` is access denied. `Error: 9` is a rate limit or cooldown.

Login is `POST /BurpGetSession`. There is no separate login path. Logout, start capture, and stop capture send no request. The extension does not call `GetArtProjects`, `GetAssets`, or any dashboard cookie API.

The live body is compact JSON. Before the request, the extension lowercases the client token and the ART UUID. Examples below use that wire form.

## Paths

| # | Method | Path | When |
| --- | --- | --- | --- |
| 1 | POST | `/BurpGetSession` | Login, then every 60 seconds to refresh assets and excludes |
| 2 | POST | `/BurpUploadTraffic` | Upload one captured batch |
| 3 | POST | `/BurpGetBatchStatus` | After a failed upload, before re-sending the same batch |
| 4 | GET | `https://api.github.com/repos/faze-security/Faze-BurpSuite-Extension/releases/latest` | Startup update check, and Check for updates |
| 5 | GET | `https://github.com/faze-security/Faze-BurpSuite-Extension/releases/download/<tag>/<file>` | After the user confirms a download |
| 6 | GET | `https://release-assets.githubusercontent.com/...` or `https://objects.githubusercontent.com/...` | Only as a redirect from the GitHub release download |

Synthetic credential used in the FAZE examples:

- `apikey`: `demo-key-not-real`
- `client_token`: `demotoken1`
- `uuid`: `3f2b8c1e-9d4a-4b7e-8f21-6a0c5d9e1b37`

---

## 1. `POST /BurpGetSession`

Login sends only `client_token` and `uuid`. The login reply is the first asset and exclude list. Every 60 seconds after that, the same path refreshes assets and excludes. There is no separate refresh path and no Refresh button. A refresh sends `if_scope_version` with the scope version from the last successful session. The server returns the full scope, or `unchanged: true` with `assets` and `exclude` omitted when that version still matches. The tab rebuilds the Assets table and the Exclude list only when `scope_version` changes.

### Example 1 — editor login

```http
POST /BurpGetSession HTTP/1.1
Host: api.faze.security
Content-Type: application/json
Accept: application/json
apikey: demo-key-not-real
User-Agent: FAZE-Burp-Extension/1.0

{"client_token":"demotoken1","uuid":"3f2b8c1e-9d4a-4b7e-8f21-6a0c5d9e1b37"}
```

```json
{"Error":0,"Function":"BurpGetSession","Data":{"art":{"uuid":"3f2b8c1e-9d4a-4b7e-8f21-6a0c5d9e1b37","name":"Synthetic ART"},"role":"editor","can_ingest":true,"scope_version":"0d5f1c1d2b0e7a4c9f63b8e2a1d4c7f0e9b8a7c6d5e4f3a2b1c0d9e8f7a6b5c4","unchanged":false,"limits":{"max_records":100,"max_batch_bytes":1048576,"max_record_b64":262144},"assets":[{"asset_id":101,"asset":"app.example.com","protocol":"https","type":"web"}],"exclude":["/logout"]}}
```

### Example 2 — refresh with the current scope version

```json
{"if_scope_version":"0d5f1c1d2b0e7a4c9f63b8e2a1d4c7f0e9b8a7c6d5e4f3a2b1c0d9e8f7a6b5c4","client_token":"demotoken1","uuid":"3f2b8c1e-9d4a-4b7e-8f21-6a0c5d9e1b37"}
```

```json
{"Error":0,"Function":"BurpGetSession","Data":{"art":{"uuid":"3f2b8c1e-9d4a-4b7e-8f21-6a0c5d9e1b37","name":"Synthetic ART"},"role":"editor","can_ingest":true,"scope_version":"0d5f1c1d2b0e7a4c9f63b8e2a1d4c7f0e9b8a7c6d5e4f3a2b1c0d9e8f7a6b5c4","unchanged":true,"limits":{"max_records":100,"max_batch_bytes":1048576,"max_record_b64":262144}}}
```

### Example 3 — refresh after assets changed

```json
{"if_scope_version":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","client_token":"demotoken1","uuid":"3f2b8c1e-9d4a-4b7e-8f21-6a0c5d9e1b37"}
```

```json
{"Error":0,"Function":"BurpGetSession","Data":{"art":{"uuid":"3f2b8c1e-9d4a-4b7e-8f21-6a0c5d9e1b37","name":"Synthetic ART"},"role":"editor","can_ingest":true,"scope_version":"1111111111111111111111111111111111111111111111111111111111111111","unchanged":false,"limits":{"max_records":100,"max_batch_bytes":1048576,"max_record_b64":262144},"assets":[{"asset_id":101,"asset":"app.example.com","protocol":"https","type":"web"},{"asset_id":102,"asset":"api.example.com","protocol":"https","type":"web"}],"exclude":["/logout"]}}
```

### Example 4 — viewer login

Same request as example 1. The reply has `"role":"viewer"` and `"can_ingest":false`. The extension stays connected and does not upload.

### Example 5 — wrong client token

```json
{"client_token":"wrongtoken","uuid":"3f2b8c1e-9d4a-4b7e-8f21-6a0c5d9e1b37"}
```

```json
{"Error":4,"Function":"BurpGetSession","Data":"Access Denied"}
```

### Example 6 — unknown ART UUID

```json
{"client_token":"demotoken1","uuid":"00000000-0000-4000-8000-000000000000"}
```

Same `Error: 4` body as example 5. The extension shows one message for every credential failure.

### Example 7 — user is not an ART member

Same request shape as example 1, with a UUID the key's user cannot access. Reply is again `Error: 4` / `Access Denied`.

### Example 8 — malformed `if_scope_version`

```json
{"if_scope_version":"not-a-sha256","client_token":"demotoken1","uuid":"3f2b8c1e-9d4a-4b7e-8f21-6a0c5d9e1b37"}
```

The server ignores the bad value and returns the full scope.

### Example 9 — login cooldown

```json
{"Error":9,"Function":"BurpGetSession","Data":{"retry_after":600}}
```

The extension waits, capped at 15 minutes, and does not treat this as a wrong credential.

### Example 10 — second ART for the same tenant

```json
{"client_token":"demotoken1","uuid":"7c1e9a20-4b55-4d2a-9f18-2a6c0e7b1d44"}
```

A successful reply names that ART and returns only that ART's assets and excludes.

### Example 11 — local dev URL

```http
POST /BurpGetSession HTTP/1.1
Host: 127.0.0.1:8080
```

Only the `-dev` JAR can send this. The production JAR always uses `https://api.faze.security`.

### Example 12 — empty scope

Successful login whose `assets` array is empty and whose `exclude` array is empty. Capture stays on, and every URL is out of scope.

### Asset and exclude refresh

The first refresh is 60 seconds after the extension starts its scheduler, then every 60 seconds while logged in. Login already delivered the current assets and excludes. Each refresh is the same `POST /BurpGetSession`, with the same `apikey` header.

#### Refresh example 1 — nothing changed

```http
POST /BurpGetSession HTTP/1.1
Host: api.faze.security
Content-Type: application/json
Accept: application/json
apikey: demo-key-not-real
User-Agent: FAZE-Burp-Extension/1.0

{"if_scope_version":"0d5f1c1d2b0e7a4c9f63b8e2a1d4c7f0e9b8a7c6d5e4f3a2b1c0d9e8f7a6b5c4","client_token":"demotoken1","uuid":"3f2b8c1e-9d4a-4b7e-8f21-6a0c5d9e1b37"}
```

```json
{"Error":0,"Function":"BurpGetSession","Data":{"art":{"uuid":"3f2b8c1e-9d4a-4b7e-8f21-6a0c5d9e1b37","name":"Synthetic ART"},"role":"editor","can_ingest":true,"scope_version":"0d5f1c1d2b0e7a4c9f63b8e2a1d4c7f0e9b8a7c6d5e4f3a2b1c0d9e8f7a6b5c4","unchanged":true,"limits":{"max_records":100,"max_batch_bytes":1048576,"max_record_b64":262144}}}
```

`assets` and `exclude` are omitted. The extension keeps the lists from the previous successful reply.

#### Refresh example 2 — one asset added

```json
{"if_scope_version":"0d5f1c1d2b0e7a4c9f63b8e2a1d4c7f0e9b8a7c6d5e4f3a2b1c0d9e8f7a6b5c4","client_token":"demotoken1","uuid":"3f2b8c1e-9d4a-4b7e-8f21-6a0c5d9e1b37"}
```

```json
{"Error":0,"Function":"BurpGetSession","Data":{"art":{"uuid":"3f2b8c1e-9d4a-4b7e-8f21-6a0c5d9e1b37","name":"Synthetic ART"},"role":"editor","can_ingest":true,"scope_version":"2222222222222222222222222222222222222222222222222222222222222222","unchanged":false,"limits":{"max_records":100,"max_batch_bytes":1048576,"max_record_b64":262144},"assets":[{"asset_id":101,"asset":"app.example.com","protocol":"https","type":"web"},{"asset_id":202,"asset":"shop.example.com","protocol":"https","type":"web"}],"exclude":["/logout"]}}
```

#### Refresh example 3 — one asset removed

Same request shape as refresh example 2. The reply has a new `scope_version`, `unchanged: false`, and `assets` that no longer contains `shop.example.com`.

#### Refresh example 4 — exclude added

```json
{"Error":0,"Function":"BurpGetSession","Data":{"art":{"uuid":"3f2b8c1e-9d4a-4b7e-8f21-6a0c5d9e1b37","name":"Synthetic ART"},"role":"editor","can_ingest":true,"scope_version":"3333333333333333333333333333333333333333333333333333333333333333","unchanged":false,"limits":{"max_records":100,"max_batch_bytes":1048576,"max_record_b64":262144},"assets":[{"asset_id":101,"asset":"app.example.com","protocol":"https","type":"web"}],"exclude":["/logout","/signout"]}}
```

#### Refresh example 5 — exclude removed

Same request. The reply has a new `scope_version` and `"exclude":[]`. The Assets table and Exclude list both update.

#### Refresh example 6 — assets and excludes both changed

```json
{"Error":0,"Function":"BurpGetSession","Data":{"art":{"uuid":"3f2b8c1e-9d4a-4b7e-8f21-6a0c5d9e1b37","name":"Synthetic ART"},"role":"editor","can_ingest":true,"scope_version":"4444444444444444444444444444444444444444444444444444444444444444","unchanged":false,"limits":{"max_records":100,"max_batch_bytes":1048576,"max_record_b64":262144},"assets":[{"asset_id":303,"asset":"*.example.com","protocol":"","type":"web"}],"exclude":["/logout","/admin"]}}
```

#### Refresh example 7 — IP range asset with an empty protocol

```json
{"asset_id":404,"asset":"10.0.0.0/24","protocol":"","type":"network"}
```

This row is inside the refreshed `assets` array. An IP range matches only IP-literal URLs. The request itself is still the refresh body from refresh example 2.

#### Refresh example 8 — access revoked during refresh

```json
{"Error":4,"Function":"BurpGetSession","Data":"Access Denied"}
```

The extension logs out, clears the asset and exclude lists, and stops capture.

#### Refresh example 9 — network error or other failure

A timeout, HTTP 5xx, or a non-access application error does not replace the lists. The extension keeps the last assets and excludes and tries again on the next 60-second refresh.

#### Refresh example 10 — cooldown during refresh

```json
{"Error":9,"Function":"BurpGetSession","Data":{"retry_after":600}}
```

Refresh does not log out for `Error: 9`. The current assets and excludes stay in use until a later refresh succeeds.

#### Refresh example 11 — viewer refresh

Same refresh request as refresh example 1. A viewer still receives assets and excludes. Upload stays off because `can_ingest` is false.

#### Refresh example 12 — logout during an in-flight refresh

The refresh request was already sent. Logout sends no request. If the refresh reply arrives later, the extension discards it and does not restore the old assets or excludes.

---

## 2. `POST /BurpUploadTraffic`

Body fields: `client_token`, `uuid`, and `batch`. `batch` is a JSON string, not a nested object. The decoded batch has `schema_version` 1, a `batch_id`, and 1 to 100 records. The extension sends at most 512 KiB per batch and at most one batch per second, with a burst of 2.

Each record contains `capture_id`, `source`, `method`, `url`, `status_code`, `request_b64`, `response_b64`, `request_truncated`, `response_truncated`, and `captured_at`. Sources are `PROXY`, `REPEATER`, and `SCANNER`. A WebSocket message uses method `WEBSOCKET` and an `https` upgrade URL. Cookie and Authorization headers are already removed from the stored bytes. Sensitive query values are already `REDACTED`.

Decoded record bytes used below:

| Name | Base64 |
| --- | --- |
| GET `/api/users` | `R0VUIC9hcGkvdXNlcnMgSFRUUC8xLjENCkhvc3Q6IGFwcC5leGFtcGxlLmNvbQ0KQWNjZXB0OiBhcHBsaWNhdGlvbi9qc29uDQoNCg==` |
| 200 JSON | `SFRUUC8xLjEgMjAwIE9LDQpDb250ZW50LVR5cGU6IGFwcGxpY2F0aW9uL2pzb24NCg0KeyJpZCI6MX0=` |
| POST `/login` `user=alice` | `UE9TVCAvbG9naW4gSFRUUC8xLjENCkhvc3Q6IGFwcC5leGFtcGxlLmNvbQ0KQ29udGVudC1UeXBlOiBhcHBsaWNhdGlvbi94LXd3dy1mb3JtLXVybGVuY29kZWQNCg0KdXNlcj1hbGljZQ==` |
| 401 JSON | `SFRUUC8xLjEgNDAxIFVuYXV0aG9yaXplZA0KQ29udGVudC1UeXBlOiBhcHBsaWNhdGlvbi9qc29uDQoNCnsiZXJyb3IiOiJkZW5pZWQifQ==` |
| GET `/search?q=test` | `R0VUIC9zZWFyY2g/cT10ZXN0IEhUVFAvMS4xDQpIb3N0OiBhcHAuZXhhbXBsZS5jb20NCg0K` |
| 404 | `SFRUUC8xLjEgNDA0IE5vdCBGb3VuZA0KDQptaXNzaW5n` |
| WebSocket client ping | `V0VCU09DS0VUIC9zb2NrZXQgSFRUUC8xLjENCkhvc3Q6IGFwcC5leGFtcGxlLmNvbQ0KWC1GYXplLVdzLURpcmVjdGlvbjogY2xpZW50X3RvX3NlcnZlcg0KWC1GYXplLVdzLUZyYW1lOiB0ZXh0DQoNCnsib3AiOiJwaW5nIn0=` |
| WebSocket server pong | `V0VCU09DS0VUIC9zb2NrZXQgSFRUUC8xLjENCkhvc3Q6IGFwcC5leGFtcGxlLmNvbQ0KWC1GYXplLVdzLURpcmVjdGlvbjogc2VydmVyX3RvX2NsaWVudA0KWC1GYXplLVdzLUZyYW1lOiB0ZXh0DQoNCnsib3AiOiJwb25nIn0=` |
| GET `/cb?token=REDACTED` | `R0VUIC9jYj90b2tlbj1SRURBQ1RFRCBIVFRQLzEuMQ0KSG9zdDogYXBwLmV4YW1wbGUuY29tDQoNCg==` |

### Example 1 — Proxy GET with a response

```json
{"batch":"{\"schema_version\":1,\"batch_id\":\"batch-0001-aaaa\",\"records\":[{\"capture_id\":\"cap-0001-aaaa\",\"source\":\"PROXY\",\"method\":\"GET\",\"url\":\"https://app.example.com/api/users\",\"status_code\":200,\"request_b64\":\"R0VUIC9hcGkvdXNlcnMgSFRUUC8xLjENCkhvc3Q6IGFwcC5leGFtcGxlLmNvbQ0KQWNjZXB0OiBhcHBsaWNhdGlvbi9qc29uDQoNCg==\",\"response_b64\":\"SFRUUC8xLjEgMjAwIE9LDQpDb250ZW50LVR5cGU6IGFwcGxpY2F0aW9uL2pzb24NCg0KeyJpZCI6MX0=\",\"request_truncated\":false,\"response_truncated\":false,\"captured_at\":\"2026-12-20T12:00:00Z\"}]}","client_token":"demotoken1","uuid":"3f2b8c1e-9d4a-4b7e-8f21-6a0c5d9e1b37"}
```

```json
{"Error":0,"Function":"BurpUploadTraffic","Data":{"records":[{"capture_id":"cap-0001-aaaa","status":"accepted"}]}}
```

### Example 2 — Repeater POST form

Decoded record:

```json
{"capture_id":"cap-0002-bbbb","source":"REPEATER","method":"POST","url":"https://app.example.com/login","status_code":401,"request_b64":"UE9TVCAvbG9naW4gSFRUUC8xLjENCkhvc3Q6IGFwcC5leGFtcGxlLmNvbQ0KQ29udGVudC1UeXBlOiBhcHBsaWNhdGlvbi94LXd3dy1mb3JtLXVybGVuY29kZWQNCg0KdXNlcj1hbGljZQ==","response_b64":"SFRUUC8xLjEgNDAxIFVuYXV0aG9yaXplZA0KQ29udGVudC1UeXBlOiBhcHBsaWNhdGlvbi9qc29uDQoNCnsiZXJyb3IiOiJkZW5pZWQifQ==","request_truncated":false,"response_truncated":false,"captured_at":"2026-12-20T12:00:01Z"}
```

### Example 3 — Scanner request that returned 404

```json
{"capture_id":"cap-0003-cccc","source":"SCANNER","method":"GET","url":"https://app.example.com/search?q=test","status_code":404,"request_b64":"R0VUIC9zZWFyY2g/cT10ZXN0IEhUVFAvMS4xDQpIb3N0OiBhcHAuZXhhbXBsZS5jb20NCg0K","response_b64":"SFRUUC8xLjEgNDA0IE5vdCBGb3VuZA0KDQptaXNzaW5n","request_truncated":false,"response_truncated":false,"captured_at":"2026-12-20T12:00:02Z"}
```

### Example 4 — request with no response

`status_code` is `0`, `response_b64` is empty, and both truncation flags are false. This is sent when the response never arrives before the pairing timeout.

```json
{"capture_id":"cap-0004-dddd","source":"PROXY","method":"GET","url":"https://app.example.com/api/users","status_code":0,"request_b64":"R0VUIC9hcGkvdXNlcnMgSFRUUC8xLjENCkhvc3Q6IGFwcC5leGFtcGxlLmNvbQ0KQWNjZXB0OiBhcHBsaWNhdGlvbi9qc29uDQoNCg==","response_b64":"","request_truncated":false,"response_truncated":false,"captured_at":"2026-12-20T12:00:03Z"}
```

### Example 5 — truncated response

Same GET as example 1, with `"response_truncated": true` because the body was cut at 64 KiB.

### Example 6 — WebSocket client message

```json
{"capture_id":"cap-0006-ffff","source":"PROXY","method":"WEBSOCKET","url":"https://app.example.com/socket","status_code":0,"request_b64":"V0VCU09DS0VUIC9zb2NrZXQgSFRUUC8xLjENCkhvc3Q6IGFwcC5leGFtcGxlLmNvbQ0KWC1GYXplLVdzLURpcmVjdGlvbjogY2xpZW50X3RvX3NlcnZlcg0KWC1GYXplLVdzLUZyYW1lOiB0ZXh0DQoNCnsib3AiOiJwaW5nIn0=","response_b64":"","request_truncated":false,"response_truncated":false,"captured_at":"2026-12-20T12:00:04Z"}
```

### Example 7 — WebSocket server message

Same URL and method as example 6. The request head contains `X-Faze-Ws-Direction: server_to_client` and the payload `{"op":"pong"}`.

### Example 8 — sensitive query value already redacted

```json
{"capture_id":"cap-0008-hhhh","source":"PROXY","method":"GET","url":"https://app.example.com/cb?token=REDACTED","status_code":200,"request_b64":"R0VUIC9jYj90b2tlbj1SRURBQ1RFRCBIVFRQLzEuMQ0KSG9zdDogYXBwLmV4YW1wbGUuY29tDQoNCg==","response_b64":"SFRUUC8xLjEgMjAwIE9LDQpDb250ZW50LVR5cGU6IGFwcGxpY2F0aW9uL2pzb24NCg0KeyJpZCI6MX0=","request_truncated":false,"response_truncated":false,"captured_at":"2026-12-20T12:00:05Z"}
```

### Example 9 — two records in one batch

One decoded batch with the Proxy GET from example 1 and the Repeater POST from example 2. The reply can accept one and reject the other:

```json
{"Error":0,"Function":"BurpUploadTraffic","Data":{"records":[{"capture_id":"cap-0001-aaaa","status":"accepted"},{"capture_id":"cap-0002-bbbb","status":"rejected","reason":"out_of_scope"}]}}
```

### Example 10 — same capture re-sent in a new batch

The record keeps `capture_id` `cap-0001-aaaa`. The new request uses a new `batch_id`, for example `batch-0002-bbbb`. If the stored bytes match, the status is `duplicate`.

### Example 11 — host asset on a non-default port

```json
{"capture_id":"cap-0011-kkkk","source":"PROXY","method":"GET","url":"https://app.example.com:8443/api/users","status_code":200,"request_b64":"R0VUIC9hcGkvdXNlcnMgSFRUUC8xLjENCkhvc3Q6IGFwcC5leGFtcGxlLmNvbQ0KQWNjZXB0OiBhcHBsaWNhdGlvbi9qc29uDQoNCg==","response_b64":"SFRUUC8xLjEgMjAwIE9LDQpDb250ZW50LVR5cGU6IGFwcGxpY2F0aW9uL2pzb24NCg0KeyJpZCI6MX0=","request_truncated":false,"response_truncated":false,"captured_at":"2026-12-20T12:00:06Z"}
```

### Example 12 — upload rate limit

```json
{"Error":9,"Function":"BurpUploadTraffic","Data":{"retry_after":60}}
```

The extension puts the same records back and waits for `retry_after`, capped at 5 minutes.

Other upload replies the client handles:

- `Error: 4`: access lost, capture stops, the user must log in again.
- record `retryable` with `storage_unavailable` or `index_unavailable`: send the same `capture_id` again, up to 5 attempts.
- record `rejected` with `excluded`, `invalid_url`, `invalid_record`, `too_large`, `source_not_allowed`, or `conflict`: do not retry that record.

---

## 3. `POST /BurpGetBatchStatus`

Sent only after a retryable upload failure. Body: `client_token`, `uuid`, `batch_id`. If `known` is true, the client uses the returned record statuses and does not upload that batch again. If `known` is false, it re-sends `BurpUploadTraffic` with the same `batch_id` and the same records.

### Example 1 — batch already stored

```json
{"batch_id":"batch-0001-aaaa","client_token":"demotoken1","uuid":"3f2b8c1e-9d4a-4b7e-8f21-6a0c5d9e1b37"}
```

```json
{"Error":0,"Function":"BurpGetBatchStatus","Data":{"known":true,"records":[{"capture_id":"cap-0001-aaaa","status":"accepted"}]}}
```

### Example 2 — batch not stored

```json
{"Error":0,"Function":"BurpGetBatchStatus","Data":{"known":false,"records":[]}}
```

The client then repeats `BurpUploadTraffic` for `batch-0001-aaaa`.

### Example 3 — mixed record statuses

```json
{"Error":0,"Function":"BurpGetBatchStatus","Data":{"known":true,"records":[{"capture_id":"cap-0001-aaaa","status":"accepted"},{"capture_id":"cap-0002-bbbb","status":"duplicate"},{"capture_id":"cap-0003-cccc","status":"rejected","reason":"excluded"}]}}
```

### Example 4 — record still retryable

```json
{"Error":0,"Function":"BurpGetBatchStatus","Data":{"known":true,"records":[{"capture_id":"cap-0001-aaaa","status":"retryable","reason":"storage_unavailable"}]}}
```

### Example 5 — index unavailable

Same shape as example 4, with `"reason":"index_unavailable"`.

### Example 6 — conflict on a reused capture id

```json
{"Error":0,"Function":"BurpGetBatchStatus","Data":{"known":true,"records":[{"capture_id":"cap-0001-aaaa","status":"rejected","reason":"conflict"}]}}
```

### Example 7 — out of scope after a scope change

```json
{"Error":0,"Function":"BurpGetBatchStatus","Data":{"known":true,"records":[{"capture_id":"cap-0009-iiii","status":"rejected","reason":"out_of_scope"}]}}
```

### Example 8 — access revoked between upload and status check

```json
{"Error":4,"Function":"BurpGetBatchStatus","Data":"Access Denied"}
```

### Example 9 — status check itself is rate limited

```json
{"Error":9,"Function":"BurpGetBatchStatus","Data":{"retry_after":5}}
```

This happens while another request still holds the batch lock.

### Example 10 — malformed `known`

```json
{"Error":0,"Function":"BurpGetBatchStatus","Data":{"known":"yes"}}
```

The client treats a non-boolean `known` as not usable and re-sends the upload.

### Example 11 — second batch id

```json
{"batch_id":"batch-0002-bbbb","client_token":"demotoken1","uuid":"3f2b8c1e-9d4a-4b7e-8f21-6a0c5d9e1b37"}
```

### Example 12 — viewer credential

A viewer can call session, but upload and status for ingest require Editor. The server returns `Error: 4` for a viewer upload or status call that is not allowed to ingest. The extension does not start the upload worker for a viewer.

---

## 4. GitHub update requests

These calls send no FAZE API key, client token, or ART UUID.

Common headers:

- `Accept: application/vnd.github+json, application/octet-stream`
- `User-Agent: FAZE-Burp-Extension/1.0.0`
- `X-GitHub-Api-Version: 2022-11-28`

### Example 1 — latest release check

```http
GET /repos/faze-security/Faze-BurpSuite-Extension/releases/latest HTTP/1.1
Host: api.github.com
Accept: application/vnd.github+json, application/octet-stream
User-Agent: FAZE-Burp-Extension/1.0.0
X-GitHub-Api-Version: 2022-11-28
```

### Example 2 — no release published

The same GET returns HTTP 404. The FAZE tab shows that no release is published.

### Example 3 — newer release

HTTP 200. `tag_name` is a version newer than the loaded JAR, and `assets` contains `faze-burp-extension-<version>.jar` and `faze-burp-extension-<version>.jar.sha256`.

### Example 4 — loaded version is already current

HTTP 200 with `tag_name` `v1.0.0` while the loaded JAR is `1.0.0`. No download is offered.

### Example 5 — GitHub rate limit

HTTP 403 or 429. The tab says GitHub refused the update check.

### Example 6 — download the checksum

```http
GET /faze-security/Faze-BurpSuite-Extension/releases/download/v1.0.1/faze-burp-extension-1.0.1.jar.sha256 HTTP/1.1
Host: github.com
```

### Example 7 — download the JAR

```http
GET /faze-security/Faze-BurpSuite-Extension/releases/download/v1.0.1/faze-burp-extension-1.0.1.jar HTTP/1.1
Host: github.com
```

### Example 8 — tag without the `v` prefix

```http
GET /faze-security/Faze-BurpSuite-Extension/releases/download/1.0.1/faze-burp-extension-1.0.1.jar HTTP/1.1
Host: github.com
```

The client accepts this only when the release tag parses as `1.0.1`.

### Example 9 — redirect to the current asset host

GitHub may answer the download with HTTP 302 and a `Location` on `release-assets.githubusercontent.com`. The client follows that redirect only over HTTPS.

### Example 10 — redirect to the older asset host

The same download may redirect to `objects.githubusercontent.com`. Any other redirect host is refused.

### Example 11 — checksum does not match

The JAR is downloaded, the SHA-256 differs from the published file, and the extension does not keep the JAR.

### Example 12 — release is missing the checksum asset

The latest-release JSON has the JAR and no `.sha256` asset. The client does not offer the download.

The saved file is the production JAR. The running extension is not replaced. The user loads the saved JAR in Burp.
