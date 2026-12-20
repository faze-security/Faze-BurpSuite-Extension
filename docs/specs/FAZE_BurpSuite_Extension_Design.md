# FAZE Burp Suite Extension — production design and implementation specification

**Status:** Revised V1 lightweight hybrid architecture; proposed design, not a compiled or installed extension.  
**Target:** Native Java 21 / Montoya Burp extension as a thin client, with the existing Python 3 FAZE API as the authoritative backend.  
**Architecture decision:** No Jython, Python 2, standalone local Python server, or separate customer-installed runtime. The user installs one JAR; FAZE continues to implement its business logic in Python.  
**Key rule:** Capture only traffic authorized for the selected ART. Never change the assessed application's traffic and never generate new target traffic merely to collect it.

## 1. Requirements and decisions

Build a new repository named `Faze-BurpSuite-Extension`, independent of FAZE Finder runtime. Use Java 21, the PortSwigger Montoya API, Maven or Gradle, and a native Swing suite tab honoring Burp's look and feel. Pin verified build dependencies and build a single installable JAR; Montoya is provided by Burp at runtime.

Use the existing FAZE Python 3 Gateway/API and ART services as the server. The extension authenticates to FAZE, selects and verifies an ART UUID, retrieves its authorized assets and explicit scope rules, and sends scoped capture batches to FAZE. FAZE assigns/validates captured traffic against the corresponding ART asset and owns all durable S3 storage, authoritative analysis, Forms generation, and AI jobs. Do not duplicate existing FAZE core logic in Java; implement only local enforcement and transport needed to prevent out-of-scope collection, keep Burp responsive and give immediate UI feedback.

Mandatory:
- Proxy and Repeater request/response collection; Scanner collection automatically throttled and identifiable. Intruder is always excluded; other/unknown tools are excluded in V1.
- Passive interception only. Never block, modify, replay, or resend the assessed application's HTTP messages.
- One Start/Stop Capture toggle, automatic synchronization, rolling recent traffic log with view search, request/response detail viewers.
- Asset-to-HTTP-origin matching, domain breakdown, cross-domain API discovery and explicit association workflow.
- Reliable bounded asynchronous delivery, idempotency, server-side quotas, resilient offline behavior, visible dropped/truncated counters.
- Isolation of credentials, tenants, ARTs and assets; predictable uninstall/unload; no credentials in logs.
- Modern native UI, usable in light and dark Burp themes.

Two inputs remain unknown: actual FAZE API endpoints/auth semantics and the user's intended exact three-part domain grouping. This specification proposes an adapter contract plus both public-suffix-aware hostname decomposition and an asset/host/endpoint hierarchy. Validate with the real FAZE code before implementation.

## 2. Architecture

```text
CLIENT — one installable JAR (Java 21 / Montoya / Swing)
Burp HTTP handler (Montoya)
   -> source-tool gate (Intruder always denied)
   -> capture state gate
   -> destination exclusion (FAZE management plane)
   -> immutable ART scope snapshot
   -> bounded request/response pairing
   -> local privacy gate, minimal metadata and transport fingerprint
   -> bounded local memory-only capture queue
   -> batch encoder (request and response bytes + metadata)
   -> dedicated bounded upload worker (HTTPS)
=========== versioned HTTPS API contract ===========
SERVER — existing FAZE API and ART backend (Python 3)
   -> FAZE auth + ART authorization + bounded batch ingress
   -> durable intake and idempotent commit
        -> private S3 object(s)
        -> ART/asset/endpoint metadata index
        -> asynchronous Python processing worker
             -> authoritative domain + endpoint analysis
             -> security-aware deduplication + FAZE Forms
             -> authorized WebAI access / existing ART jobs
```

### Responsibility split (mandatory)

| Responsibility | Native Java client | Existing FAZE Python backend |
| --- | --- | --- |
| Burp callbacks, tool exclusion, request/response pairing, pass-through | Owns | No Burp dependency |
| UI and local capture/log controls | Owns | Provides status/metadata through API |
| Auth and ART access | Calls existing interface, masks secrets | Authoritative verification, revocation, tenant/ART permissions |
| Asset scope | Local fail-closed cached enforcement before copying | Authoritative rule generation and per-record revalidation |
| Domain display | Minimal hostname/PSL grouping for immediate UX; use shared rule fixtures | Authoritative PSL-aware asset/domain relationships, normalization and endpoint catalog |
| External APIs | Minimal unapproved origin candidates, explicit approval UI | Authoritative asset registration/association and scope approval |
| Privacy | Enforce safe pre-retention and pre-upload policy | Revalidate data policy, retention and access; additional redaction as required |
| Queue, transport batching, retry, rate limiter | Owns bounded local behavior | Enforces global budgets and durable intake |
| Deduplication | Stable capture/batch IDs, bounded transport dedup only | Durable idempotency, content variants and semantic endpoint/form grouping |
| S3 and indexes | Never accesses directly | Owns private artifacts, metadata index, lifecycle and authorization |
| FAZE Forms, API discovery and WebAI | No core implementation; shows safe status | Existing Python pipeline and permission-controlled artifact consumption |

The client-side scope guard is deliberate defense in depth, not a competing source of truth. Define a versioned, deterministic scope-policy format and shared conformance fixtures consumed by both JUnit and pytest. For cross-layer differences, the client must default to no collection; the server must reject unauthorized records. Use the existing FAZE repository's supported Python version, packaging, validation, authentication middleware, job queue, boto/AWS SDK integration, storage and test conventions. Do not force FastAPI, Flask, MongoDB, MySQL, new AWS resources, or schema migrations merely because they are plausible; inspect the real code. Do not change ECS runtime, CI/CD, tenant schema, or other processes without a reviewed requirement. Implement additive, isolated feature integration and feature flags where appropriate.

Why Java only at the client: PortSwigger's documented Python support uses Jython and the legacy Extender API; current Jython supports Python 2, while Montoya is the recommended modern extension API. A local Python sidecar would introduce another deployment, IPC and lifecycle surface with no need in this architecture. The backend is ordinary supported Python 3, not Jython.

Use no S3 secret/access key in Burp. The backend authenticates each call and derives tenant ownership and the S3 key prefix from authenticated claims, never from an arbitrary client-supplied tenant or object key.

## 3. Authentication and lifecycle

Configuration fields: FAZE HTTPS API base URL, API key (if required), token (if required), ART UUID. Support the exact FAZE authentication scheme, including expiration, refresh or exchange only when the real API documents it. Do not invent an OAuth login flow. Do not ask users to paste credentials into issue reports or chat. Credentials are entered in memory for the current connection; no remember-login option in V1.

1. Connect (on a background worker), verify TLS and auth, validate that the ART exists and caller has permission to read its asset list and ingest traffic.
2. Fetch paginated assets, normalize a scope snapshot and store its version. A snapshot must be explicit about schemes, ports, paths, exact names, wildcard rules, exclusions, and association approval. Handle zero assets, stale permission and stale snapshot.
3. Display ART name/UUID (mask as appropriate), asset count, scope version, permission status and last refresh time.
4. Start capture only when an authorized snapshot exists; default OFF on installation, after logout, and after ART change.
5. Refresh asset metadata using conditional fetch/ETag or equivalent and a bounded interval (e.g., 5 minutes), not once per captured request.
6. Revalidate authorization server-side on every ingest; changed authorization invalidates affected queued items. Never route old items into a new ART. Changing configuration must isolate or explicitly discard old queues; never silently repoint the queue.
7. Stop prevents new capture but finishes already accepted pairs within their bounded timeout and drains still-authorized queued uploads; visible pending/drained status. Disconnect stops capture and uploads and purges session credentials from memory as far as Java permits. No separate routine upload control.
8. Prefer ephemeral session tokens with narrow ART-specific scope. Credentials in memory only in V1; future credential persistence requires separate review and OS credential store. Never store raw values in Burp project settings, plaintext Preferences, raw diagnostic dumps, or the captured-traffic dataset.

## 4. Montoya implementation

Implement `BurpExtension.initialize(MontoyaApi api)`. Register a single `HttpHandler` through `api.http().registerHttpHandler(...)`, and suite tab via Montoya UI API. Use `HttpRequestToBeSent.toolSource()`, `HttpResponseReceived.toolSource()`, and `initiatingRequest()`. Check exact API revision before using any methods. Return unchanged continue actions for request and response, preserving annotations. Do not register separate proxy handlers for the same capture pipeline unless there is a documented non-overlapping purpose.

Capture the on-wire representation provided by Burp, not an invented reconstruction; Burp's representation can be normalized and is not necessarily identical to TLS/HTTP2 wire frames. Preserve binary bytes where allowed, header order and duplicate headers if available, method, URL destination and HTTP version, and mark truncation or sanitization.

Map tools based on their reported source. No heuristic URL-based Intruder detection. Exclude Intruder before allocating payload buffers. Other tools use a fixed allowlist; unknown tool types are denied. Do not expose source controls in V1.

Pair by a stable Burp event identifier where the installed Montoya API provides one; verify behavior for repeated/concurrent sends. Never pair solely by method/URL/hash, since simultaneous identical requests are separate events. Maintain bounded pending map and timeout; publish request-only status if no response appears. Late responses update the same capture idempotently or become explicitly marked unmatched, never silently associated with another request. Response-only callbacks after enabling capture must not retroactively leak earlier out-of-scope messages. Retain a per-request policy and scope snapshot; apply stricter current authorization on upload.

Callback work must be minimal and non-blocking: source/scope checks, bounded byte copies, non-blocking queue offer, counters. No FAZE API call, disk write, compression, DNS lookup, large parsing, or blocking UI call in callback. Background workers handle processing. Use bounded queues, bounded pending-map count/bytes, bounded per-record size and timeouts; no unbounded tasks or thread creation. Errors fail open for application traffic and fail closed for data upload.

WebSockets, streaming/SSE, HTTP trailers, gRPC binary messages and Burp callbacks for dropped requests should be evaluated separately; HTTP response capture alone does not promise full frame/stream coverage. Do not capture WebSocket messages by default until a separate authorized design is implemented.

## 5. Asset and hostname scope engine

### Normalization

- Destination identity = effective HTTP service scheme + canonical host + port, separate from request-target URL and Host/authority header. Prefer Burp's actual service destination for authorization. Treat mismatched Host or absolute-form authority as a conflict; do not use untrusted headers to expand scope.
- Normalize IDNA ASCII, lower case, terminal DNS dot, valid/default ports, IPv4/IPv6 literals and exact URL path constraints. Reject invalid/ambiguous authority, userinfo and unsupported schemes.
- Do not merge HTTP/HTTPS, unusual ports, or path-scoped assets unless the policy explicitly says so.
- Use a maintained Public Suffix List (including private suffixes where appropriate) to compute registrable domain, public suffix, and subdomain labels. Handle IPs and single-label/internal hosts distinctly. Public suffix analysis is categorization only, never an authorization rule.
- No naïve endsWith matching: exact host equals exact host; explicitly authorized wildcard for example.com matches a boundary such as api.example.com, not badexample.com, example.com.evil.test or the bare apex unless stated. Define whether a wildcard covers a single label or multiple labels.
- Treat DNS CNAMEs, same IPs, shared certificates, redirects, Referrer and browser Origin as discovery context only. They cannot establish authorization.
- Resolve overlapping assets by deterministic most-specific match (exact scheme/host/port/path before broad wildcard) or flag overlap if ownership is ambiguous. No duplicate storage per matching asset unless the backend defines separate required associations. Always obey exclusions.

### Required views

Domain breakdown (manager.google.com):
- subdomain: manager
- registrable domain: google.com (registrable label: google)
- public suffix: com

For api.dev.company.co.uk: subdomain api.dev, registrable domain company.co.uk, public suffix co.uk. For public/private hosting suffixes and IP literals, show a suitable special classification. Do not assume exactly three labels.

Asset hierarchy for traffic:
```text
ART
  -> Asset: google.com
     -> Origin: https://manager.google.com:443
        -> Endpoint: GET /api/users
        -> Endpoint: POST /api/users
```

Keep the exact captured URI (sanitized where needed) separately from endpoint grouping. Backend Python performs authoritative normalization and three-part analytics; the Java client uses shared test vectors for immediate domain browsing and cached scope enforcement, never a different production authorization policy. Different method, query parameter names/multiplicity, body schema, content type, authentication context and request/response variants may represent distinct FAZE Forms. Parameterizing /users/123 into /users/{id} is tentative analysis, never a replacement for evidence. Preserve path encoding, protocol, and unusual parameter syntax.

### Cross-domain case

Assume the approved ART includes https://attakick.com. Its frontend calls the illustrative API https://api.example.net/v1/profile. The host is not automatically authorized simply because the page initiated the request.

- Explicitly approved api.example.net asset or rule: capture and assign to the backend API asset; relate it to the frontend asset in a dependency graph.
- Not approved: collect only a minimal candidate origin and a count locally if discovery is enabled by policy; exclude request/response bodies, headers, cookies and full URL/query from local retention and upload. Show "Pending approval" in discovered origins.
- Analyst requests scope approval through the real FAZE workflow; FAZE validates authorized target scope and returns a new asset/snapshot. Future traffic can then be captured. Do not silently widen scope or retroactively obtain deleted contents.
- Third-party analytics, CDNs, OAuth providers, telemetry and unrelated browser destinations stay excluded without separate authorization. A cross-origin relationship is not permission.
- An optional FAZE-side dependency relationship can be created only after the explicit authorization workflow, and is not equivalent to granting capture or scan permissions.
- If the frontend and API have different registrable domains, they can belong to the same ART but must remain distinct assets/origins. Do not use their shared IP or Referer as ownership proof.

## 6. Proposed capture record schema (not an existing FAZE contract)

A record contains:
- schema_version, capture_id (UUID), capture_session_id, sequence, client_version, captured_at, ART UUID, scope_version, matched asset ID
- actual tool source, effective scheme/host/port, presented Host when relevant (sanitized), method, sanitized URI and raw path if permitted, HTTP version, content type
- request bytes (base64 when binary), response bytes if present, response status, elapsed time if reliably available, request/response lengths, payload encoding, body hashes, redaction/truncation flags
- correlation state: pending, complete, no_response, truncated, unmatched, dropped (cumulative reason counters)
- optional frontend asset/dependency ID only when positively associated; auth-context pseudonymous alias, never raw FAZE token
- replay eligibility = explicit downstream policy; passive collection itself does not authorize replay or scanning

Illustrative envelope:
```json
{
  "schema_version": 1,
  "batch_id": "immutable-generated-uuid",
  "art_uuid": "<verified ART UUID>",
  "scope_version": "verified-scope-version",
  "records": [
    {
      "capture_id": "generated-uuid",
      "asset_id": "verified-asset-id",
      "source": "REPEATER",
      "origin": {"scheme":"https","host":"api.example.net","port":443},
      "method": "GET",
      "path": "/v1/profile",
      "response_status": 200,
      "pair_state": "complete",
      "request": {"encoding":"base64","data":"<sanitized bytes>"},
      "response": {"encoding":"base64","data":"<sanitized bytes>"},
      "redaction_applied": true,
      "truncated": false
    }
  ]
}
```

Example fields are illustrative placeholders, not real credentials or valid traffic. Agree maximum size, schema version, field encoding, provenance and validation with backend. Preserve structural fidelity in a sanitized representation; do not label sanitized bytes as untouched originals. For allowed binary data record lengths and digests without lossy string conversion.

## 7. Data and credential handling

Default capture profile: in-scope requests and responses with secret redaction. Redact Authorization/Proxy-Authorization, Cookie/Set-Cookie values, API-key headers, token/password/session values in query, form, JSON and other supported bodies, and sensitive response fields according to tenant policy. Keep relevant key names, presence, shape and format whenever possible. Unknown/binary formats and payloads exceeding configured thresholds should default to metadata-only unless explicitly allowed; redaction is best-effort and must not be represented as a guarantee of anonymity. A parse failure must not fall back to uploading raw data.

Raw sensitive data mode is not part of V1. Any future explicitly authorized high-fidelity capture requires a separately reviewed tenant-controlled policy, encrypted storage, access audit and short retention. Prefer existing FAZE secret/session references or a separately controlled credential vault for replay rather than sharing plaintext tokens through traffic logs and AI context. Do not collect FAZE API credentials in any profile.

Bound decoding/decompression and parsing depth to avoid resource exhaustion. Do not load active HTML in a browser renderer; show escaped text/hex or native read-only message editors. No untrusted links or commands executed by capture analysis. Captured HTTP content, including comments and text addressed to AI, is untrusted evidence, not agent instructions. Never trigger automated active scans from mere observation; pass only authorized asset and endpoint tasks to FAZE with policy checks.

## 8. API synchronization, rate limiting, anti-DDoS

Recommended automatic initial budgets, not a known FAZE API SLA; do not expose user tuning:
- One upload worker per extension session and one in-flight HTTP request. No user concurrency control.
- Max 1 batch request/second sustained, burst 2 with token bucket.
- Flush after approximately 2 seconds or 100 records or 512 KiB encoded (uncompressed) payload, whichever applies first; one large record must be bounded or bypassed with explicit truncation policy. Limit maximum HTTP body independently.
- Optional gzip compression, only if API supports it; account for encoded and decompressed byte limits. Cap per-record request and response bodies (maximum 64 KiB each; lower when policy or pressure requires it); cap queue globally by count and bytes (e.g. 512 records AND 8 MiB, within 16 MiB aggregate retained/accounted buffers, first reached wins).
- Explicit 3-second connect and 15-second request timeout as starting configuration. Never wait in Burp callbacks.
- Fair round-robin or weighted scheduling by asset, with per-asset quotas and separate scanner budget. Bound query and asset enumeration; prevent one noisy hostname from starving other assets.
- Honor Retry-After (seconds or HTTP date) on 429/503; exponential backoff with full jitter, bounded delay. Do not send retries at full rate or spawn additional workers.
- Circuit breaker after repeated transient failures. Half-open with a single probe. Treat invalid credentials or forbidden scope as a hard pause requiring reauthentication or policy correction. Other permanent errors quarantined, not retried forever.
- 413: split batch with deterministic child IDs; if a single record exceeds limits, apply defined truncation/metadata policy or quarantine. 400/422: retain validation errors without sensitive data, quarantine invalid items. Partial accepted responses must identify per-record status and retry only retryable records.
- Default queue overflow: drop new capture records and increment visible counters; automatic protection safety-pauses capture under sustained pressure. Never throttle the traffic under test. Never silently drop.
- V1 memory-only queue; no local disk spool. Explicitly state there is no durable offline mode. An encrypted spool is future separate reviewed work, not a current feature.
- Reconnect with jitter; do not replay stale/unauthorized items; avoid concurrent session floods when many testers reconnect.
- All upload responses are bounded in size, interpreted strictly, and rendered safely. Disable redirects; explicitly configure TLS validation and any user-approved network proxy. Own API HTTP client separate from Burp to avoid capture recursion. Also explicitly exclude management source/destinations configured for FAZE, including known upload hosts, independently of general asset rules.

Backend protections are mandatory; client limits alone are insufficient:
- Authenticated per-tenant, per-ART, per-user/session, concurrent-request and byte budgets.
- Enforce content length, decompressed bytes, record count, per-record size, schema limits, timeouts and fair ingestion. Do not rely on client-provided IDs/ownership.
- Verify scope per record and asset membership including current policy, not just batch ART UUID.
- Idempotency per tenant/ART/batch ID and capture ID; commit hash mismatches under reused IDs are conflicts. ACK only after durable intake/commit; defined partial ACK semantics. At-least-once transport, effectively once storage through deduplication.
- Separate ingestion from Forms processing with a bounded durable queue and backpressure. Do not launch one AI call, task or S3 PUT per capturing event.
- Use circuit breakers and concurrency limits to protect S3, database, ART queue and AI pipelines. Monitor quotas, requests, bytes, queue age, error rates and rejected items.

### Deduplication

Separate transport idempotency (minimal Java delivery logic plus authoritative Python verification) from Python-side content and semantic deduplication.
- Stable capture IDs survive retries; new retries do not produce new IDs.
- Exact duplicate content may be represented by a counter, time range, source and distinct response/header variants; preserve distinct manually edited Repeater requests when meaningful.
- Hash the permitted representation (and include origin, method, relevant auth-context pseudonym, content type, pertinent header/body shape and response variant). Avoid comparing secrets using raw unsalted low-entropy hashes; use keyed HMAC or omit.
- Semantic endpoint grouping must not merge security-relevant variations: different authorization contexts, duplicate parameters, ordering, encoded paths, methods, types, differing response statuses, or distinct payloads. Keep original allowed captures or samples as defined by policy; do not eliminate evidence merely because the URL matches.
- Static resource classification is automatic; JS and CSS may contain API discovery information, but limit data size. Images/fonts/media may default to metadata-only. Do not automatically discard API JSON/XML, form requests, GraphQL or preflight without policy.

## 9. Existing FAZE Python API backend contract and S3

Proposed API paths only; replace with actual FAZE Gateway/ART contracts:
- `POST /v1/auth/session` — only if actual FAZE requires an exchange; otherwise use its existing authenticated flow.
- `GET /v1/art/{art_uuid}` — verify identity and permissions.
- `GET /v1/art/{art_uuid}/assets?cursor=...` — authorized assets, scope version, explicit matching rules.
- `POST /v1/art/{art_uuid}/traffic/batches` — bounded idempotent batch submission.
- `GET /v1/art/{art_uuid}/traffic/batches/{batch_id}` — reconcile uncertain commit (if supported).
- Optional actual scope-approval/dependency endpoint for authorized analyst or backend only.

Implement the backend in the actual FAZE Python API/Gateway codebase, with the narrowest compatible additive endpoints only if equivalent endpoints are absent. Share a versioned OpenAPI/JSON Schema contract and cross-language fixtures; test Java serialization against Python validation. Backend returns HTTP status, accepted/duplicate/rejected/retryable record IDs, confirmation of durable receipt, retry guidance, current policy version. Expose compatible client capability negotiation (capture schema version, max request/batch and decoded byte limits, accepted compression, scope version, quotas, permitted data profile and optional ACK status capabilities). Unknown mandatory schema or capabilities fail closed; never silently downgrade authorization. No endpoint should accept arbitrary destination URLs for backend fetches.

Storage pattern (illustrative): server-controlled private S3 keys derived from verified IDs, e.g. `tenants/<tenant-id>/arts/<art_uuid>/assets/<asset-id>/traffic/YYYY/MM/DD/<batch-id>.jsonl.gz`. Never accept a client-selected bucket/path. Batch by authorized asset or maintain an index resolving items to immutable batch objects, not a separate S3 object per HTTP event. S3 IAM least privilege, encryption at rest (KMS per policy), block public access, retention lifecycle, access auditing, deletion by ART/tenant and data-classification policy. Use metadata database for query/index and S3 for payload artifacts; avoid repeatedly listing/downloading bulk S3 content. Preserve integrity digest and immutable IDs; reconcile accepted batch writes and DB indexing after crashes.

The extension never directly calls S3 and never receives broad S3 credentials. The backend performs durable bounded ingestion via existing FAZE internal components, respecting ART and tenant separation. S3 or index outages must propagate retryable result; never return a misleading recorded success.

## 10. Forms generation and AI usage

Durable ingest -> existing/as-needed bounded Python deterministic schema/extraction worker -> normalized endpoint catalog -> parameter and request-shape discovery -> candidate FAZE Forms -> deduplicated downstream work. Reuse existing FAZE Forms schema; do not invent production structure or independently create a new parallel forms system without reviewing existing code. Preserve sample provenance, confidence, source tool, last seen time, auth context alias, response codes, and asset. Generated forms should retain multiple meaningful variants. Do not treat a sanitized replay request as guaranteed executable; use authorized session references when needed.

WebAI can access filtered endpoint metadata, approved sanitized examples, artifact references, and relevant response snippets through the existing authorization layer. Do not send entire raw captures to all AI agents. Limit context, filter secrets, keep access audit. Any active replay or scanning is separate ART-authorized action, not automatic consequence of capture. Enforce allowlist and rate limits again at scan execution.

## 11. Native UI/UX

One top-level "FAZE" suite tab, modern clean Swing layout using Burp theme, typography, consistent spacing, accessible contrast, keyboard navigation and meaningful status. Avoid forcing Burp's global look-and-feel.

Single connected dashboard with a compact FAZE header (ART, connection, theme menu) and one primary Capture ON/OFF control. When logged out, show the simple connection form. Show small rolling status counters and concise safety notices. Two compact views in the same tab: Traffic (recent rolling metadata table + read-only selected request/response preview + simple search/view filters) and Assets (authorized scope and pending external-origin candidates). Do not create a separate Settings or Sync tab; upload management, limits and policy are automatic. Optional Copy diagnostics in the small menu must be sanitized. Capture Off prevents new capture and safely drains queued authorized records; Disconnect stops capture and uploads. No manipulation of Burp's Proxy intercept state. Update Swing on EDT at most 2 Hz, no individual event UI tasks. No full-payload row cache; evict older display-only metadata independently from confirmed S3 storage. Details of the authoritative simple UI and memory budgets are below.

State labels: Disconnected, Connecting, Ready, Capturing, Reduced detail, Safety paused, Capture off/syncing, Auth expired, Scope stale. Show actionable message and counts for ignored, truncated or dropped data.

### Appearance: Light / Dark / System and FAZE brand

Mandatory persistent appearance selector with three explicit values: **Light**, **Dark**, **System**. Place it in the FAZE tab header (sun, moon, monitor icons plus text, accessible menu) in the header menu. The user's reference design is FAZE's own theme selector. Preserve a visually consistent FAZE brand while keeping the extension native and adapted to Burp, not a pixel-perfect clone of the web UI.

- **Light:** use the official FAZE light appearance tokens.
- **Dark:** use the official FAZE dark appearance tokens.
- **System (default):** follow the OS appearance when reliably exposed by supported platform APIs; when unavailable in the embedded Java environment, follow Burp's active theme via the documented Montoya UI `currentTheme()` API as a clearly reported fallback. If that is unavailable, use the host-compatible default and indicate the resolved fallback. Do not falsely claim cross-platform OS detection if not supported. Reevaluate on supported appearance change notifications or a bounded, low-frequency background check while System is selected, and on extension activation. Do not repeatedly run shell commands or require permissions. Explicit Light/Dark override the detected appearance inside the FAZE tab only.
- Apply changes immediately to all FAZE-owned panels using the EDT, without restart, reload, reauthentication, losing active capture, clearing selections/filters/scroll state or changing upload queue. Persist only the enum (non-sensitive preference) using a supported per-user/per-extension preference mechanism; default to System on invalid or missing values. No FAZE API traffic is required for appearance changes.
- Use a centralized immutable `FazeTheme` / `ThemeManager` / `ThemePreference` (LIGHT, DARK, SYSTEM) with semantic tokens for backgrounds, cards, navbar, menu, primary/secondary text, accent, selection, border, focus, hover, disabled, success/warning/error, code and table colors. No repeated literal color values throughout component code.
- First inspect the existing authorized FAZE frontend design source (CSS variables, Tailwind/theme config, design token JSON, logos, typography/icons) and reuse exact approved tokens, including both official palettes if available. Document their repository source/version. Do not fetch private design assets from unauthorized services. The supplied screenshots now show both Light and Dark configurations, theme selector and dialogs. Use them as visual and color references, not as proof of exact design-source tokens.
- Do not change Burp's global LookAndFeel, UIManager global color defaults, other extensions or Burp settings. Use local component properties/renderers and documented Montoya UI helpers. `applyThemeToComponent(Component)` may be used where compatible; apply FAZE-specific overrides only to owned components. Native Burp message editors may retain Burp's current theme; document that limitation rather than modifying their internals or the whole Burp UI.
- Ensure 4.5:1 contrast for normal body text, 3:1 for actionable non-text/focus indicators and large text where applicable; verify computed combinations in both modes. Avoid relying on color alone for statuses; add icons/text. Preserve readable HTTP request/response syntax, table row selection, sort/filter fields, tooltip, popover, focus, disabled and hover states. Use FAZE blue for primary actions; gradients/subtle violet are optional secondary accents, never behind text if readability is reduced. Do not reproduce the unrelated web layout verbatim.

#### FAZE visual reference palette — Light and Dark

The five provided FAZE screenshots (theme menu, dark configuration dashboard and modal, light configuration dashboard and modal) establish the observed visual system. Color values marked "sampled" were measured from flat image regions; compressed WebP pixels are approximate, not exact source tokens. Prefer the authorized frontend's actual semantic design tokens after repository inspection. Treat the neutral blue/slate configuration dashboard as the **primary** visual reference for the Burp extension, and the earlier violet-tinted screen as an optional secondary/product-area accent, not the primary action color. Do not copy any screenshot's live ART data, addresses, usernames, proprietary chat content, or credentials into fixtures, documentation or the release; refer only to visual style. Use synthetic data for UI screenshots and tests.

| Semantic token | Dark fallback | Light fallback |
| --- | --- | --- |
| App canvas / top header | `#222B43` (sampled) | Canvas `#FAFCFE`, header `#FFFFFF` (sampled) |
| Sidebar / rail | `#1B2337` (sampled) | `#FFFFFF` (sampled) |
| Card / modal / elevated surface | `#263249` (sampled) | `#FFFFFF` (sampled) |
| Secondary canvas / inset | `#202A40` (sampled) | `#F9FBFC` (sampled) |
| Selected navigation / hover | `#293551` (sampled) | `#EFF3FF` (sampled) |
| Menu selected / hover | `#2E384E` (sampled) | `#EDF3FC` (sampled) |
| Primary blue brand / progress | `#3D83F6` (sampled) | `#0756EA` (sampled) |
| Accessible blue primary button fill + label | `#245ECC` + `#FFFFFF` (proposed), or sampled `#3D83F6` + `#0B1830` | `#0756EA` + `#FFFFFF` |
| Blue icon tile | `#28395C` (sampled) | `#E7EEFC` (sampled) |
| Green status tile | `#254851` (sampled) | `#DDEDE8` (sampled) |
| Green status text | `#70E0B4` (proposed) | `#0B7251` (proposed) |
| Warning panel | `#3B3B47` (sampled) | `#F8EDE8` (sampled) |
| Warning text | `#FFD080` (proposed) | `#9B4710` (proposed) |
| Error/destructive panel + text | `#472B37` + `#FCA7B1` (proposed) | `#FCECEF` + `#9C2940` (proposed) |
| Primary text | `#F4F7FB` (proposed) | `#1C2440` (proposed) |
| Secondary text | `#A9B6C9` (proposed) | `#4D5D78` (proposed) |
| Accessible blue text/focus on neutral surfaces | `#75A6FF` (proposed) | `#0756EA` (sampled) |
| Interactive border | `#8791A8` (proposed) | `#66738A` (proposed) |
| Optional secondary violet surfaces / glow (earlier screenshot) | `#1D1131`, `#1C112B`, `#332B5C` (sampled) | Muted optional violet only if verified against existing FAZE tokens |

Use the familiar blue primary action/progress + green healthy/connected + amber attention + red destructive/error semantics across both themes. Do not make the whole extension purple: the earlier purple area is an optional secondary accent only. Preserve a distinction between primary, secondary, destructive, disabled and loading button states. Low-contrast sampled disabled button fills (`#315B9F`/`#8C404E` in dark and `#82AAF3`/`#E19CA1` in light) are visual references for genuinely disabled controls, not active-state action colors. Use a separate accessible actively clickable fill if needed; white text over the dark sampled `#3D83F6` has only ~3.64:1 contrast, so use the accessible pairing above or official compliant tokens. The screenshot's dim overlay is not a background theme color.

#### Native Swing component style and visual acceptance

Translate FAZE's existing first-party UI design into the extension's own Burp-appropriate layout; do not embed the web app or replicate the entire web dashboard. No irrelevant sidebar entries, chat transcript, decorative metrics, placeholder copy or AI chat panel. Preserve the compact connected view, Traffic and Assets, and support narrow Burp workspaces.

- **Header:** compact FAZE wordmark (use authorized approved logo asset if available, with appropriate Light/Dark variant; otherwise use text "FAZE"), ART selector/identifier, real connection and capture/upload status, three-mode appearance selector at right. Small, consistent outline icons; tooltip and accessible text for icon-only controls.
- **Navigation:** active module/tab has a softly tinted rounded selection background and blue label or active indicator; inactive modules have neutral text. Use horizontal tab strip or collapsible compact navigation depending on Burp space. Match outline-icon and label alignment, not the screenshot's unrelated modules.
- **Dashboard and configuration:** visually group connection, asset scope and synchronization controls into rounded cards on neutral canvas, with fine borders, restrained elevation, meaningful headings, clear labels and small status chips. Accent icon tiles are blue/green according to actual state. A progress bar represents real measured work (e.g., acknowledged versus queued batch) with a textual status, never decorative fake progress.
- **Traffic inspection:** full-width dense readable sortable traffic table, with filter/search bar, subtle row borders, contextual color pills, and selection/focus distinction; split pane with read-only Request and Response editors. Collapsible details and resizable panes help when Burp window is narrow. Use host/editor monospace font; avoid styling raw HTTP as web HTML.
- **Connection and assets:** one compact login form with labeled inputs, visible focus, validation and consistent alignment. Use a compact asset summary/list and simple read-only scope status; do not create a configuration center. Asset tree/filter information should emphasize root domain, subdomain/origin, endpoint, authorization and pending approval.
- **Dialogs:** use restrained modal with rounded/fine-border elevated surface, clear title/intent, no unnecessary nested tabs, concise form labels, separators between distinct operations, visible close/cancel, focus restoration, Escape/back behavior where safe, right-aligned primary and secondary actions. Destructive operation (disconnect and discard remaining records) require explicit confirmation and show an amber warning panel or red action when appropriate. Never allow an enabled-looking action that is inert; disabled/loading states must reflect actual validation or processing.
- **Typography and spacing:** adopt official FAZE fonts/icons only if available and licensed for distribution; otherwise use Burp's supported native display fonts, a clean sans-serif for UI and native monospace for traffic. Proposed scaled equivalents: body text based on Burp’s current display font, section headings 1.1–1.2× body size and compact page title 1.3–1.4× body size, consistent 4/8/12/16/24 spacing rhythm, 8–12px corner radii, 1px subtle borders, and comfortable control heights. Honor host font size, DPI and high-DPI scaling; do not hard-code tiny sizes. Avoid excessive gradients or glow. Use semantic tokens for every state.
- **Review:** render actual Burp extension screenshots using synthetic test data in both modes at compact and expanded widths, including connection/login, dashboard, populated traffic and request/response inspection, assets and pending approval, sync status/backoff, theme menu, disconnect confirmation. Compare visual language against the supplied dark/light configuration and modal references. Check clipped text, contrast, alignment, empty/loading/error states, keyboard focus, disabled controls and consistency; fix before release. Do not include the supplied live screenshot contents or private reference assets in the release bundle.


### V1 product simplification and Burp resource protection (mandatory)

This revision supersedes the earlier proposed multi-category Settings center, capture presets, user-configurable filters, technical tuning screens, optional disk spool, and separate sync controls. The tester must not configure queue capacity, retry policy, source budgets, data profiles, inclusion/exclusion rules, proxy settings or downstream AI options to use the product. The FAZE API supplies verified scope and policy; safe fixed client defaults and negotiated stricter server limits govern collection. Do not add configuration UI merely because an internal capability exists.

#### Simple user experience

1. Launch the FAZE tab. If not connected, show only a compact login form: approved FAZE API URL (preconfigured when known), masked API key/token as required by the actual FAZE API, ART UUID, and **Connect**. Show validation errors and connection state; use background I/O. Once connected, fetch authorized assets automatically. Never auto-start on login or restart.
2. Connected view: FAZE header, selected ART, connection/scope status, one large **Capture OFF / Capture ON** (Start / Stop) toggle, and a small set of counters (captured, synced/accepted, queued, limited/dropped). On means continuously capture allowed HTTP and synchronize automatically. Off means no new captures; already accepted pairs and authorized queued records may finish syncing under bounded timeout/limits, visibly show “Capture off · syncing N” until drained. A user can Disconnect to stop both capture and uploads; confirm disposition of remaining queue, never migrate it across ART/account.
3. Keep a compact rolling **Traffic** table and read-only request/response inspector, plus a concise **Assets** view with authorized scope and pending external-origin candidates. One search/filter for viewing recent entries only; no second user-configured capture-policy system. Optional authorized request-scope approval through actual FAZE API may be shown if needed. Older rows/bodies age out of the local view; FAZE stores accepted artifacts. Do not download the entire historical ART dataset to populate Burp.
4. In the small header menu provide only Light/Dark/System appearance and Disconnect/change ART; optional Copy diagnostics (sanitized counters / versions / state, no HTTP bodies or secrets). Do not require a Settings page, independent Sync page, configuration wizard, permissions screen or advanced panel. No routine manual flush, pause/resume upload, source switches, capture profiles, timeout/size inputs, database/S3 controls, import/export settings or queue knobs in V1. Expose counted limitations and actionable error/reconnect states, not technical tuning options. All buttons must actually work.
5. Default capture allowed Proxy/Repeater/Scanner (Scanner has a smaller fair budget), all meaningful methods/statuses, approved ART scope, safe redaction; Intruder, FAZE management traffic and unknown tools excluded before any payload access. Asset refresh, upload, backoff, privacy, scope validation, duplicate detection and resource protection happen automatically. Backend owns storage and Forms/WebAI processing; no UI option to auto-run scans, expand scope or weaken authorization. The only user-controlled capture state is ON/OFF (safety can auto-pause); theme and view search are independent.

#### Lightweight architecture and measurable memory protection

Burp already has its own project history, editors, scanners and Java heap usage. Do not keep a second full traffic history inside the extension. Long-term payloads and analysis belong in FAZE API/S3, not in Burp RAM. PortSwigger's performance guidance notes extensions can add resource usage and temporary projects consume more memory; its Montoya HTTP messages provide temporary-file copies for long-term retention, but those are not a blanket memory/safety guarantee. Do not create unredacted temp-file copies or perform disk I/O inside HTTP callbacks. V1 uses an ephemeral bounded memory queue, no local disk spool. A durable encrypted spool is future work only, requiring explicit separate design/review; never accidentally persist captured data through Burp project settings or temp files.

**Initial engineering budgets** (not benchmarked limits on total Burp heap; stricter server limits always win):

| Resource | Automatic initial limit |
| --- | --- |
| Combined extension-owned retained payload/accounted buffers | 16 MiB total across pending, processing, queue, in-flight batch encoding, decompression/redaction workspace and rendered message previews; reserve before allocation, count copies and release exactly once. Includes a 4 MiB working-buffer reserve, not separate additive unlimited caches. |
| Upload queue | <=512 records AND <=8 MiB payload, first limit wins; part of global budget, not additional memory. |
| Pending request/response pairing | <=256 entries AND <=2 MiB captured payload, TTL initially 60 seconds; evict oldest safely with explicit request-only/omitted flags or drop counters. |
| Maximum sample sizes | <=64 KiB request body, <=64 KiB response body, plus bounded header/URL metadata (e.g., <=8 KiB headers each, <=4 KiB URI); all within global budget. If entire header/message cannot be read safely without large allocation, metadata only. |
| Traffic log | Ring buffer <=500 metadata rows, no retained full Burp message objects; bounded strings and aggregate counters. Eviction is local view-only; not equivalent to losing confirmed backend storage. Selected/recent sanitized detail preview is bounded within <=512 KiB total and global budget; if evicted show "Preview unavailable; archived in FAZE" only if accepted. |
| Background workers | One bounded capture processing worker and one upload worker, small bounded executor(s), plus lightweight time-based scheduler if necessary; no thread per request, no unbounded executor or pending Future list. |
| Uploader | One in-flight request, no second simultaneous batch; <=100 records AND <=512 KiB total encoded uncompressed envelope, flush about every 2 seconds, sustained <=1 API call/s burst <=2; gzip streaming only if negotiated and bounded. |
| Swing update cadence | Coalesce counters/table updates <=2 Hz; no per-event EDT tasks, no live chart repaint on every request; stop visual updates when tab hidden and refresh snapshot on activation. UI must remain responsive. |
| Accounted metadata caps | All graph/tree, scope, distinct-origin, dedup and metrics structures bounded by counts AND estimated allocated bytes with documented limits; no full historical endpoint tree in Java, use paginated/lazy backend results if available and only when opened. |

16 MiB is a buffer-accounting design target, **not** a guaranteed Java heap/RSS figure (objects, temporary allocations, Burp internals and JVM overhead differ). Measure actual allocation/retained heap and callback latency in real Burp. Do not claim a memory reduction or fixed RAM consumption before benchmarks.

- Fast path capture gate must run before copying bodies, headers, hashing, string conversion or creating task objects; disabled or Intruder events return unchanged with essentially no allocation beyond safe counters. Do not retain Montoya request/response/event objects, references to initiatingRequest, listeners capturing payloads, unbounded List/Map, ByteArray wrappers with full backing arrays, raw strings or editor documents for each event. Copy only an independently owned bounded slice if safe. Inspect actual supported Montoya APIs and allocation semantics; ByteArray subArray/full toByteArray may copy. Never call full-message conversion/bodyToString/getBytes or full serialization before admission/size checks if it can materialize an oversized message. Content-Length alone is untrusted and not adequate. If safe bounded extraction cannot be demonstrated for a large/unknown message, retain minimal permitted metadata only. Test huge and chunked messages and unknown lengths. Never hold a large Burp-owned message in an asynchronous closure just to defer copying.
- Reserve bytes atomically/non-blockingly before creating owned data, queue admission or encoding; bound metadata length, parse input, serialized expansion/base64, compressed/decompressed limits and in-flight response buffers. Minimize duplicate buffers, stream/bound serialization, release acknowledged payload as soon as possible; avoid caching both raw, redacted, decoded, base64 and gzipped copies. Keep secrets out of logs; if sanitization cannot complete safely, discard body and retain allowed metadata. Temporary raw working buffers must be bounded and discarded immediately, not shown, persisted or exported.
- Capture callback performs cheap state/source/scope checks, non-blocking budget reservation and bounded copy/offer only. No synchronous file writes, compression, parsing, FAZE calls, blocking locks, network/DNS, blocking UI updates, sleep, wait or retries. Full/contended queue returns immediately and increments reason counter. Do not delay, modify, drop, resend or block original Burp traffic; failure open for target traffic, closed for captured data.
- All expensive analysis (endpoint/schema extraction, duplicate grouping, Forms generation, long-term retention, reporting) runs in the existing Python FAZE backend; use lightweight local guards and privacy checks only. Avoid embedded browser/WebView, repeated backend polling, local AI, heavy local DB, duplicate JS runtime or background crawler. Use only necessary pinned dependencies and compact Swing.
- Implement automatic pressure controller with measured, hysteretic thresholds: first prefer manual Proxy/Repeater samples over Scanner, reduce body detail or switch to permitted metadata-only when buffer/queue high-water (e.g. 75%) or sustained JVM heap pressure (for example used/max >=85% for 3 consecutive low-frequency samples, when max known). JVM heap is shared with Burp, so use conservative trends together with local accounting, not exact attribution. Near hard quota never allocate; drop new captures with counters. For persistent queue saturation/API outage or severe shared heap pressure (e.g. >=92% sustained), automatically safety-pause new capture and release eligible local previews/pending data within policy, display concise “Capture paused to protect Burp” with reason, and allow user Start when safe. Resume normal detail only after sustained recovery (e.g. lower queue threshold and heap <=75%) and adequate scope; safety-pause requires deliberate user restart. Avoid oscillation, repeated alerts and pointless reconnect loops. Bounded already accepted data may drain in background; auth revocation blocks uploads as usual.
- Monitor local accounted budget, queue occupancy/age, capture pressure mode (normal / reduced detail / safety paused), ignored/truncated/dropped counts, JVM heap sample if supported and worker count in sanitized Copy diagnostics. No polling per request, memory inspector UI, background heap dumps, forcing garbage collection, custom JVM flags, changes to Burp memory allocation or global settings. Do not attempt to fix Burp's native memory behavior. Product UI displays only concise state warnings (e.g. limited detail, N dropped), not heap graph.

#### Memory and responsiveness acceptance criteria

Compare identical authorized local traffic with extension disabled vs enabled (and with the extension loaded but capture OFF). Use actual supported Burp runtime with representative project and heap settings, document baseline versions and size. Unit stress harness alone does not prove real Burp behavior. Use VM/JFR/heap profilers in disposable test environment only, no production heap dump or secret-bearing evidence.

- Under steady small HTTP traffic, high-throughput Scanner bursts, simultaneous identical/failed Repeater requests, 1/10/100 MiB synthetic bodies, unknown/chunked length, large headers, API timeouts, 429/503/slow API and complete offline: accepted sample metadata and bytes stay within accounting caps, no unbounded task, pending-map, table, tree, cache, string or thread growth. Burp requests continue unchanged and interface responsive. Stop capture must release pending/preview data as expected and return to idle low resource use.
- Instrument byte reservation/release, queue/log/pending high-water, peak heap/RSS, GC counts/pause, allocation rate, p50/p95/p99 callback duration and end-to-end Burp request latency compared with disabled control. Initial targets to verify (not guaranteed): p95 early-excluded/disabled <1 ms, accepted small-sample callback p95 <2 ms, and incremental retained Java heap after queue drain <=24 MiB compared to equivalent baseline. Accounted buffers always <=16 MiB; explicitly report actual peak overhead outside buffers and tune before ship. Host/JVM-specific noise, test setup and failures must be identified.
- Run a long steady soak (at least 60 min feasible), sustained outage (15–30 min), repeated bursts and at least 20 start/stop/login/logout/unload/reload cycles. Verify stable retained heap trend after drain (no monotonically growing retained objects), listener/thread count returns to expected baseline on unload, no deadlock, OOM, blocked EDT, queued HTTP callback or persistent local sensitive artifacts. If an upper load overwhelms the test host itself, record capacity and confirm graceful extension shedding under it; don't declare unmeasured targets passed.
- Verify UI user can connect and start in just two actions after credentials/ART entered, capture status toggles immediately, off state remains nonblocking while safe queue drains, disconnect stops uploads/isolates pending, theme switch preserves active state, diagnostics safe. No mandatory Settings visit, no technical tuning UI, and no optional advanced controls creeping back into first version.

## 12. Suggested repository layout

```text
Faze-BurpSuite-Extension/
  build.gradle.kts (or pom.xml)
  settings.gradle.kts
  README.md
  src/main/java/com/faze/burp/
    FazeBurpExtension.java
    capture/HttpCaptureHandler.java
    capture/PairingStore.java
    capture/MemoryBudget.java
    capture/PressureController.java
    capture/CaptureEnvelope.java
    capture/TrafficPolicy.java
    scope/AssetSnapshot.java
    scope/ScopeMatcher.java
    scope/DomainParser.java
    scope/DiscoveryTracker.java
    auth/FazeAuthService.java
    api/FazeApiClient.java
    api/FazeApiContract.java
    sync/CaptureQueue.java
    sync/BatchUploader.java
    sync/RetryPolicy.java
    sync/TransportIdempotency.java
    privacy/RedactionPolicy.java
    ui/FazePanel.java
    ui/TrafficTableModel.java
    ui/AssetTreePanel.java
    ui/ConnectionPanel.java
    ui/theme/FazeTheme.java
    ui/theme/ThemeManager.java
    ui/theme/ThemePreference.java
    settings/FazePreferences.java
    settings/AutomaticPolicyService.java
    settings/EffectiveCapturePolicy.java
    settings/PolicyValidator.java
  src/test/java/com/faze/burp/
  docs/API_CONTRACT.md
  docs/SECURITY.md
  docs/OPERATIONS.md
  contracts/                 # versioned schema and shared fixtures
  tests/e2e/                 # local authorized integration harness (Python 3)
  scripts/                   # build/run tests; Windows + Linux documentation
```

Python backend work belongs in the existing FAZE API / ART repositories, not a customer-installed companion service. Proposed logical modules (locate actual paths and use existing service patterns):

```text
existing-faze-python-backend/
  <existing gateway routes>/traffic_ingest
  <existing auth + asset policy>/scope_validation
  <existing ART service>/capture_index
  <existing storage adapter>/traffic_artifact_storage
  <existing jobs>/traffic_processing
  <existing Forms service>/captured_form_adapter
  <existing WebAI integration>/authorized_artifacts
  <existing pytest suite>/test_burp_ingest_*
  <existing integration suite>/test_burp_pipeline_*
```


Names are proposals, adapt to existing FAZE conventions. Keep platform adapters and pure domain logic separate; no API dependencies in scope matching or deduplication tests. Ship reproducible build, dependency verification, release artifacts and checksum, and clear supported Burp versions. No bundled tokens or customer capture data. CI must test, lint, scan dependencies and stop on failures.

## 13. Acceptance tests and load tests

Use local mock servers and explicitly authorized test applications, not live third-party sites. Test actual Burp runtime separately from unit tests. Test the Java client with JUnit and the Python backend with pytest using the existing project environment and fixtures. Run shared JSON golden-vector contract and scope tests in both languages; integration tests should exercise actual Python backend routes in an isolated test instance, not a mock presented as production proof. Use local S3-compatible fixture or provider test bucket as permitted, clearly distinguishing local emulation from real AWS validation. Confirm durable receipt, then S3 read-back and hash verification, ART index visibility, Forms generation, and authorized WebAI artifact use without initiating unauthorized active scans.

| Area | Required result |
| --- | --- |
| Proxy/Repeater | Correct request-response pairing across concurrent, duplicate and failed requests; response missing status visible |
| Intruder | Zero captured requests, responses, payload copies, or queued upload entries for Intruder |
| Passive behavior | Byte-equivalent Burp-provided messages and annotations continue; no blocking/deadlock on API failure |
| Scope | exact, wildcard boundary, apex, IDNA, public/private suffix, IP, paths, ports, mismatched Host, redirect, CNAME, overlap, exclusion, stale permissions |
| External API | Candidate metadata only before approval; data assigned to approved distinct asset after scope refresh |
| ART switching | Records never delivered under wrong ART, wrong asset, wrong tenant or replaced credentials |
| Security | no FAZE token in log, queue, persisted settings, outbound capture payload, UI export or exception; TLS validation; redirect denied |
| Redaction | cookies, authorization, query, JSON, form, malformed payload, unknown media, compressed body, binary; explicit omitted/truncated states |
| API unavailable | zero original-traffic blocking, bounded callback time/memory, queue fills predictably, counters visible |
| Rate limits | maximum request and byte budget stays within configured limits during a simulated burst and retries |
| Upload | 429 Retry-After, 503 jitter, 401/403 halt, 413 splitting, partial ACK, lost ACK, duplicate ID conflict |
| Persistence | memory-only V1, no disk-backed captures, no plaintext secrets; short-lived queues clear on disconnect/unload with visible unsent count; no false offline durability |
| UI | login, ART view, one ON/OFF toggle, automatic queue drain, traffic view search, native editor safety, simple connected and disconnected screen |
| Theme selection | Light/Dark/System menu persisted in the header, instant switch without capture/queue/ART or view-state reset, per-extension enum persistence, invalid setting falls back to System |
| System appearance | supported OS changes followed when System selected; documented Burp-theme fallback/unavailable detector; manual override unaffected by OS/Burp changes; no global look-and-feel changes |
| Brand and accessibility | official FAZE token provenance or documented sampled fallback, contrast checks, all tabs and dialogs, tables, logs, filters, focus, status icons, 100–200% scaling and screenshot checks in both modes; Burp other tabs/extension themes unaffected |
| FAZE visual review | synthetic-data screenshots in both palettes at narrow and wide sizes; consistent navy/slate/white surfaces, blue primary actions, green/amber/red status semantics, cards, tabs, table split panes, accessible dialogs; no confidential live screenshot content, unrelated navigation or AI chat copied |
| Simple preferences | validated theme/state, no secrets or unnecessary config persistence, no user technical tuning exposed; unsupported backend behavior explicit |
| Automatic policy | server scope limits and fixed hard exclusions; no user settings can widen authorization, disable TLS/privacy or bypass quotas; revalidate queue on tightened policy |
| Simple workflows | connection test/no target requests, ART/account changes isolate queue, ON/OFF and disconnect behave as specified, upload automatic, diagnostics sanitized |
| Resource protection | aggregate <=16 MiB accounted buffers; <=512/8 MiB queue, <=256/2 MiB pending, <=500 log metadata rows, one upload, large unknown messages metadata only; stress, outage, soak and real Burp baseline benchmarks |
| Resource limit | 100, 1,000, and 10,000 synthetic requests/s (or host capacity), varying sizes, no unbounded queue/pending map/thread growth; report actual metrics and compare enabled vs disabled Burp |
| FAZE ingest | per-record scope, tenant quotas, durable ACK, private S3 object, idempotent metadata/Forms job and correct asset mapping |
| Unload | registered handlers released, shutdown nonblocking, timers/workers stopped, clear status of unsent data |
| Cross-language contract | Java-produced envelopes accepted by Python schema and ACKs parsed by Java; invalid version/length/hash/status rejected safely |
| Client/server policy parity | Shared fixtures produce identical canonical membership decisions; mismatched/stale policies deny, backend always revalidates |
| Backend ingest isolation | two tenants, two ARTs, overlapping asset IDs, forged route/envelope IDs, stale membership, quota fairness and replay of captured IDs |
| Durable pipeline | crash after durable object before index or after index before ACK; restart reconciles without duplicate Forms or S3 objects |
| Python regression | existing gateway, ART, auth/permission, Forms, storage and job tests remain passing; no unrelated service reconfiguration |
| Installation | install only JAR on supported Burp Java runtime without Python/Jython/sidecar; supported Windows and Linux environments tested or marked blocked |

Measure callback p50/p95/p99, dropped counts, queue high-water mark, heap/RSS and processing lag, upload requests/s, compressed/uncompressed bytes/s, CPU, accepted/retried/deduplicated counts. Define performance target based on representative Burp environment (initial desired p95 under 1 ms for early-excluded small requests; verify, do not claim before measurement). Compare extension off vs on and prove API outage never stalls the application traffic.

## 14. Implementation order and gates

Gate A — read repository instructions (including relevant MDC/AGENTS files), locate real FAZE Gateway/ART auth, asset, Forms and storage interfaces; document exact API contracts and authorization model. If missing, use a clearly marked mock adapter and do not claim real integration.

Gate B — Java/Montoya extension scaffold, native panel, passive capture, tool exclusions, request/response pairing and local tests. Confirm real Burp loading.

Gate C — scope resolver and cross-domain workflow, privacy and sanitization tests. Prove excluded traffic never enters ingestion.

Gate D — API adapter, scope snapshot, queue, bounded batching/backoff/idempotency, mock load and failure injection tests. Validate against a disposable authorized FAZE test ART with supplied real API contract.

Gate E — Python FAZE API backend implementation: authoritative validation, durable ingress/S3 metadata linkage, Forms generation, existing WebAI consumption path and server quotas. End-to-end test authorization, known capture integrity, duplicate handling, and isolation across two test tenants/ARTs.

Gate F — accessibility, operational UI, unload behavior, Java and Python regression and contract tests, dependency audit, final JAR checksum, release notes, and known limitations. No production readiness claim until real integration and acceptance tests pass.

## 15. Decisions still needed from FAZE owner

1. Actual Gateway endpoint, auth header/token format, expiry/refresh strategy, ART/asset API response and ownership rules.
2. Existing FAZE Forms schema and ingest pipeline; preferred S3 object organization and persistence ACK semantics.
3. Confirm automatic Scanner budget with measured Burp load; Proxy and Repeater prioritized; other tools excluded.
4. Exact scope wildcard semantics, external domain approval workflow, and whether an authorized asset may have more than one origin/path.
5. Tenant policy for sensitive authenticated captures, encryption/key management, retention, and access by WebAI and other agents.
6. Supported Burp versions and platform, expected volume/concurrent testers, rate SLA, max batch size and server byte quotas.
7. Whether "three parts" means hostname decomposition, main-domain/subdomain/endpoint tree, or both. This design supports both.

## References

- PortSwigger Montoya API HTTP handler package: https://portswigger.github.io/burp-extensions-montoya-api/javadoc/burp/api/montoya/http/handler/package-summary.html
- HttpResponseReceived: https://portswigger.github.io/burp-extensions-montoya-api/javadoc/burp/api/montoya/http/handler/HttpResponseReceived.html
- ToolType: https://portswigger.github.io/burp-extensions-montoya-api/javadoc/burp/api/montoya/core/ToolType.html
- PortSwigger extension setup and Java version: https://portswigger.net/burp/documentation/desktop/extend-burp/extensions/creating/set-up/manual-setup
- Burp JAR loading: https://portswigger.net/burp/documentation/desktop/extend-burp/extensions/creating/loading-in-burp
- PortSwigger legacy Python and Java environment: https://portswigger.net/burp/documentation/desktop/settings/extensions
- PortSwigger legacy API recommendation: https://portswigger.net/burp/documentation/desktop/extend-burp/extensions/creating/extender-api-examples-legacy
- Jython Python version support: https://www.jython.org/
- Burp performance guidance: https://portswigger.net/burp/documentation/desktop/troubleshooting/performance
- Montoya HTTP response temporary-file and byte API: https://portswigger.github.io/burp-extensions-montoya-api/javadoc/burp/api/montoya/http/message/responses/HttpResponse.html
- Montoya UI theme and message editor API: https://portswigger.github.io/burp-extensions-montoya-api/javadoc/burp/api/montoya/ui/UserInterface.html

---

## Cursor implementation handoff

Implement the new independent Faze-BurpSuite-Extension repository as a single native Java 21/Montoya JAR according to this specification and implement backend changes in the existing Python 3 FAZE API / ART repositories, with no local Python sidecar or Jython dependency. The standalone full Cursor prompt accompanies this design. First read all applicable MDC/AGENTS instructions and inspect the current FAZE Gateway, ART, Forms, authentication and S3 integration code. Do not invent existing endpoints. Document gaps and use a mock adapter only when required. Work in phases, implement unit/integration tests and real Burp runtime acceptance tests using owned test fixtures. Do not change existing FAZE service behavior without explicit approval. Separate client and server work and identify any migration required. Preserve tenant and asset authorization, pass traffic through unchanged, permanently exclude Intruder, prevent FAZE upload recursion, and enforce bounded queue/backpressure both client and server. Verify every acceptance test, persist sanitized test evidence, report incomplete coverage and blockers honestly, and produce an installable JAR only after compilation and runtime validation. Do not send live credentials or traffic to an unverified API.
