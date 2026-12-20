# Test report

Date: 2026-12-20 (after the full code-review fix pass). All data is synthetic; no live credentials or traffic were used.

## Extension (this repo)

`.\gradlew.bat clean build` with Temurin 21.0.13, `-Xlint:all -Werror`: **BUILD SUCCESSFUL, 197 tests, 0 failures, 0 skipped**.

| Suite | Tests | Covers |
| --- | --- | --- |
| `ScopeMatcherVectorsTest` | 72 | 68 golden match vectors shared with Finder-host (both schemes and any port, explicit port strict, subdomains on label boundaries, `*.host` excludes apex, most-specific asset wins, IPv4 CIDR / dash ranges capped at /16, IP-literal only, `code`/`skills` never match, dot segments, encoded slashes, port 0, tabs/newlines, fnmatch globs, exclude on normalised path), assets that never parse, lenient URL parsing |
| `RedactionVectorsTest` | 13 | Golden `redact_message` (obs-fold, header-name pattern, request-line query) and `redact_query` vectors shared with Finder-host, each also checked for idempotence |
| `GlobTest` | 5 | `fnmatch` parity: `*`, `?`, classes, negation, unclosed `[`, regex metacharacters literal, no exponential backtracking |
| `CaptureCoreTest` | 22 | Pairing, redaction, every non-captured tool (Intruder included) ignored without reading URL or bytes, scope and exclude, capture-off, expiry releases memory, query secrets redacted in the record URL, bad method / overlong URL dropped, records from an earlier session not queued, queue overflow logged, identical request and response queued only once |
| `BatchUploaderTest` | 19 | Upload schema with `batch` sent as a JSON string, per-record statuses, malformed responses stay retryable, non-boolean `known`, access loss logs out only the current session, `retry_after` capped, non-retryable 4xx rejected without retry, stale-generation records never sent, sliced pause that stops on logout, unexpected exception requeues, batch-status check, same `batch_id` on re-send, give-up after 5 attempts, backoff cap, token bucket |
| `FazeApiClientTest` | 12 | Local HTTP mock: `apikey` header only, no redirects, 4xx without envelope not retryable, 408/429/5xx retryable, envelope on 4xx parsed, 4 MiB response cap, malformed `Error` field, odd `message`/`retry_after` shapes |
| `SessionManagerTest` | 12 | Session fixture, viewer read-only, identical deny message with backoff, server cooldown and its cap, network vs rejected-URL messages, other errors do not back off, logout during login wins, refresh racing logout does not resurrect the session, new login closes the old transport, limits clamped, string `can_ingest` fails closed |
| `BoundsTest` | 8 | Pairing store and queue limits, oversized pending does not evict others, `offer`/`requeueFront` report losses, batch wire limit, requeue order |
| `RedactionPolicyTest` | 4 | Header removal, Set-Cookie, body truncation with binary data, bare LF |
| `HttpCaptureHandlerTest` | 3 | Bounded copy: small messages whole, body cut one byte after the cap, negative body offset |
| `ExtensionLifecycleTest` | 3 | `initialize()` on a stub Montoya API registers the unload hook first, then handler and tab; unload stops every `faze-*` thread; a failing UI is logged and unload still cleans up; periodic tasks survive exceptions; no credential in preferences |

Artifact: `build/libs/faze-burp-extension-1.0.0.jar` (Gson bundled, Montoya not bundled), SHA-256 `138528f3c6b6bd6ee051eaab94fea46c3e33a8026529d0e00118898939748a3c` (also in `build/libs/faze-burp-extension-1.0.0.jar.sha256`).

## Backend (Finder-host `feature/burp-capture`)

`pytest burp_capture/tests scripts/test_art_api_permissions.py art_projects schema`: **422 passed** (`burp_capture/tests` alone: 187).

`burp_capture/tests` covers uniform deny for every credential failure with the same number of lookups, cooldown before credential check with `retry_after` 600, roles, session privacy (no `art_id`, no asset tokens), `unchanged` and invalid `if_scope_version`, a real Gateway form round trip of `batch` through `MultiDict`, oversized batch strings, record and batch validation, query redaction, dot-segment rejection, idempotency and conflict including a concurrent insert race, S3 and DB failure → retryable, ingest deadline, quota from measured size, per-batch lock, status merge, deterministic object key and day, Forms bridge after save and `Host` mismatch, batch status, ART deletion with re-sweep, 30-day purge, lifecycle rule and per-region backfill. `burp_capture/tests/scope_vectors.json` is byte-identical to `contracts/scope_vectors.json` (SHA-256 `0D30672B…D154`).

Wider run: the base branch already has 14 failing tests in `tests/` (Windows/bash dependent) plus the import-order failure in `test_aws_manager_s3_crypto.py`; this branch adds no new failures.

## Not done (blocked)

| Item | Why |
| --- | --- |
| Load the JAR in a real Burp GUI, check theme switching and unload | Needs a person at the Burp UI; covered only by the stub lifecycle test |
| Staging end-to-end (disposable ART, real upload, S3 object, Forms bridge) | Needs approval, a staging deploy of the branch and staging credentials |
| Migration `0020` against a real MySQL | Only checked by reading and by the fake DB layer; needs a disposable database |
| Lifecycle backfill on real buckets | Needs approval; staging first |
| Lint (ruff/flake8) on Finder-host | Not installed in the venv |
