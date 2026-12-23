# Security model

## Credentials

- The ART integration credential is **API key + client token + ART UUID**. All three are required; none alone grants access.
- The API key is sent only in the `apikey` header. The client token and UUID go in the JSON body.
- In the extension, credentials live only in memory (`Credentials`, `toString()` is redacted). They are never written to Burp preferences, the project file, logs or disk. Only the base URL and theme are persisted.
- Logout, access loss (`Error: 4` during refresh or upload) and extension unload drop the transport and credentials, abort in-flight calls, stop capture, and clear the queue and pairing store.
- Each login and logout starts a new session generation. Every captured record is tagged with the generation it was captured in; records from an earlier session are dropped and never uploaded with the next session's credentials, and a refresh or login that finishes after a logout cannot bring the old session back.

## Anti-enumeration

- Every credential failure returns the same `Error: 4 "Access Denied"`, whether the value is malformed, wrong, unknown, in another tenant, or the user is not a member. The extension shows one message: "Access denied. Check the API key, client token and ART UUID."
- The client token is compared with `hmac.compare_digest`.
- The server counts failures per API-key user. While there are 10 or more failures in the last 10 minutes, every call returns `Error: 9` with `retry_after: 600` (the client waits until the window clears, capped at 15 minutes). This is evaluated **before** credentials, so a correct guess during cooldown is not revealed.
- The extension adds its own login backoff (5 s, 15 s, then 60 s) and honours the server cooldown.
- **Residual risk:** existing ART UUIDs created by migration `0019` were backfilled with MySQL `LOWER(UUID())`, which is time-based (v1) and partially predictable. Guessing a UUID still requires a valid API key, the tenant client token and ART membership, and is rate-limited; regenerating those UUIDs as v4 is recommended as a separate change.

## Authorisation

- Tenant and user come from the API key, never from the request.
- `require_art_member` for session and status, `require_art_editor` for upload. Viewers get a read-only session.
- The numeric ART id and asset tokens are never returned to the client.

## Scope and traffic

- Only Proxy, Repeater and Scanner are captured. Intruder and every other tool are ignored before the URL, method or any bytes are read.
- The handler always continues the request and response unchanged. It cannot block, modify, replay or re-send traffic.
- HTTP response headers and bodies are never read or uploaded; only the status code is.
- Scope rules are in Finder-host `burp_capture/README.md` ("Scope rules") and locked by `contracts/scope_vectors.json`. A host asset covers its registrable domain and every name under it, on every port and on http, https, ws and wss. The public suffix itself is not a match root, so `a.attackit.co.il` does not cover `victim.co.il`. Label boundaries still apply (`example.com` never covers `badexample.com` or `example.com.evil.test`). Ranges are IPv4 only, capped at a /16 so a typo like `0.0.0.0/0` cannot put everything in scope, and match IP-literal URLs only (no DNS resolution). `code`/`skills` assets, unknown schemes, port 0, mid-label `*`, userinfo tricks (`https://app@evil/`) and non-canonical IPs (`010.0.0.5`) never match. Tabs and line breaks are stripped from URLs, `.`/`..` segments are resolved before path checks, and a path with an encoded `/` or `\` never matches a path-scoped asset. The server re-matches every URL and ignores any client asset id.
- Exclude patterns are glob (Python `fnmatch` rules, implemented without regex on the Java side) or substring only, checked against both the raw URL and the normalised path; no client-supplied regex is evaluated.
- Requests to the FAZE API host and port this extension is using are not captured, so a proxied login or upload cannot store `client_token` or `uuid` again. Other ports on that host stay in scope when an asset matches.
- Header lines are split on CRLF, LF and a bare CR, on both sides. A `Cookie` or `Authorization` value cannot hide behind another header by using a bare CR.
- Sensitive headers are removed on both sides: the fixed set `authorization`, `proxy-authorization`, `cookie`, `cookie2`, `set-cookie`, `set-cookie2`, `x-api-key`, `apikey`, `x-auth-token`, `x-access-token`, `x-csrf-token`, `x-xsrf-token`, `x-amz-security-token`, `x-goog-api-key`, `private-token`, `x-vault-token`, plus any header whose name ends in `token`, `secret`, `password`, `passwd`, `pwd`, `api-key`/`api_key`/`apikey`, `session`/`session-id`, `signature` or `credential(s)`. Folded (obs-fold) continuation lines are dropped so a secret cannot hide in one.
- Query values of parameters with those sensitive names are replaced with `REDACTED` in the record URL and the request line, on both sides. Both implementations are checked against the same `contracts/scope_vectors.json`.
- Bodies are kept (truncated at 64 KiB) and may still contain secrets; the About tab says so.
- Asset names, URLs and server messages are shown with Swing HTML rendering disabled.

## Transport

- HTTPS only; plain HTTP only to `localhost`/`127.0.0.1`/`[::1]`.
- Redirects are never followed, so the API key cannot be forwarded to another host.
- Normal JVM TLS validation; no trust-all code.
- Responses are read with a 4 MiB cap (the connection is cut as soon as it is exceeded) and a 20 s total deadline.
- An HTTP 4xx without a Gateway envelope (wrong URL, a proxy refusing the call) is not retried; 408, 429 and 5xx are.
- The extension checks for a newer version with no FAZE credential. Production reads the latest release at `https://api.github.com/repos/faze-security/Faze-BurpSuite-Extension/releases/latest`; staging and dev read `VERSION` on their own branch at `https://api.github.com/repos/faze-security/Faze-BurpSuite-Extension/contents/VERSION?ref=<branch>`. Only `ref=master`, `ref=staging`, and `ref=dev` are allowed. A production download starts only after the user confirms. The JAR URL must be the matching production file on that GitHub repository, and redirects may land only on `github.com`, `objects.githubusercontent.com`, or `release-assets.githubusercontent.com`. The file is kept only when it matches the release `.sha256` and is at most 16 MiB. The running JAR is not overwritten. Those update requests are not captured. Staging and dev builds report the branch version and do not download a JAR.
- Server-provided limits are clamped (1 to 100 records, 16 to 512 KiB per batch) and server-provided waits are capped (15 minutes for login, 5 minutes for upload).

## Storage and retention

- Captures are encrypted with the existing `uploads_file(..., burp=True)` path in the tenant bucket.
- S3 lifecycle: `burp_capture/` expires after 30 days (noncurrent versions after 1 day). Rows are purged after 30 days, for every tenant. Deleting an ART deletes its S3 prefix and rows, and sweeps again 10 minutes later to catch uploads that were already in flight.

## Resource limits

| Where | Limit |
| --- | --- |
| Extension memory | 16 MiB global budget; queue 512 records / 8 MiB; pairing 256 entries / 2 MiB / 60 s |
| Extension upload | 1 batch/s sustained, burst 2; ≤100 records, ≤512 KiB per batch |
| Server | 1 MiB request, 100 records, 256 KiB per record, 8 KiB URL; 60 requests or 30 MiB (measured request size) per user per minute; 4 min ingest deadline |
| Forms bridge | 500 objects per asset per day (off by default) |


## Review fixes (latest)

Redaction now also covers URL userinfo, the values of Referer/Location/Content-Location, JSON/form-style secrets in WebSocket text, and blank-line smuggling in CRLF messages (bare-LF 

 inside a CRLF head no longer ends the headers). WebSocket binary and over-64 KiB frames are never uploaded (metadata only), and the frame copy is bounded before allocation. The extension clears API key, client token and ART UUID from the form after login and on unload. A dropped (queue-refused) pair is no longer remembered as a duplicate. The local test server's stored-data viewer requires this run's key.
