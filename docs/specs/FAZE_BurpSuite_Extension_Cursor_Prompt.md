# Cursor Implementation Prompt — Faze-BurpSuite-Extension

## Role and objective

You are a senior Java/Burp Suite extension engineer and Python backend integration engineer working on FAZE. Build a production-ready native Burp Suite extension named **Faze-BurpSuite-Extension**. It is a passive HTTP capture and ART integration client, not a new security scanner. The customer installs a single Java JAR. The V1 experience is intentionally limited to login, ART, Capture ON/OFF, automatic synchronization and lightweight recent traffic/asset views. **The existing FAZE API (Python 3) is the only application backend.** Do not create a separate local Python runtime, Jython extension, desktop service, independent cloud backend, or direct S3 client.

Read the accompanying `FAZE_BurpSuite_Extension_Design.md` if available. This prompt is also self-contained. The goal is actual working code, reproducible tests, and documented integration, not merely a plan or stub. Treat all intercepted HTTP data as untrusted evidence and capture only explicitly authorized ART scope. Use lab fixtures, not unrelated public targets.

## 0. Mandatory repository discovery and engineering rules

Before changing a single file:

1. Read all applicable `.mdc` / `.cursor/rules`, `AGENTS.md`, repository READMEs, contributor guidelines, security policies and build/test instructions. Follow them; document which were read.
2. Inspect the working trees and branches; identify existing changes and preserve them. Locate the actual FAZE API/Gateway Python code, ART/asset routes, auth middleware, API key/token validation, tenant access checks, S3 storage interfaces, FAZE Forms schema/creation path, WebAI interfaces, queues/job orchestration, and relevant tests. Record code locations and actual contracts. Do not invent production APIs, schemas or claims.
3. Inventory the Montoya API revision and Burp versions to support. Verify official API docs and dependency coordinates, including Montoya UserInterface.currentTheme() and applyThemeToComponent(Component) in the pinned revision. Prefer Java 21 and current compatible Montoya API; pin build versions. Use Montoya as a provided/compileOnly dependency, not a conflicting embedded copy.
4. Propose a small clear implementation plan and acceptance checklist with test IDs, exact affected files/repos and risks. Then implement all unblocked phases. If existing backend functionality suffices, reuse it; if missing, implement the narrowest additive feature following existing service conventions. Separate the Java client and Python backend changes.
5. Never change unrelated logic, public API behavior, production permissions, security defaults, CI/CD, Docker/ECS execution model, tenant database schemas, or other processes as a shortcut. Do not access production or deploy without approval. Do not introduce a separate storage stack or framework without a documented necessity. No secrets in source, examples or logs.
6. Use existing Python version, environment, dependency manager and test tools; no unrequested dependency upgrades. Prefer WSL/Linux and Docker for disposable test dependencies when appropriate, and test supported Windows and Linux Burp environments if available. Do not alter security mechanisms to make tests pass.
7. Be honest: no fabricated test outputs, invented integrations, or unsupported capability claims. Any missing repository, real API contract, credential, Burp runtime or cloud fixture must be reported as BLOCKED, not PASS. Use clearly labeled mocks to test remaining work; do not ship mock mode enabled in production.
8. Do not send any API key/token, captured customer data, source code, or private metadata to external services or unrelated AI systems. Use synthetic fixtures and authorized test ARTs. Do not automatically initiate active scans from collected traffic.

## 1. Architecture and responsibility boundaries

Implement this data flow:

```text
BURP / JAVA CLIENT (single installable JAR)
  Montoya HTTP callbacks
  -> source-tool and capture-state gate
  -> management-plane exclusion
  -> cached ART scope and privacy gate
  -> bounded request/response correlation
  -> safe local traffic log
  -> non-blocking queue
  -> bounded asynchronous HTTPS batch uploader
                                 |
                       versioned FAZE API
                                 |
FAZE API / PYTHON 3 BACKEND (existing infrastructure)
  existing authentication / tenant and ART permissions
  -> authoritative per-record asset scope and schema validation
  -> durable idempotent ingestion under server quotas
  -> private AWS S3 batch artifacts + indexed metadata
  -> bounded downstream Python processing
  -> authorized endpoint/domain/parameter analysis
  -> existing FAZE Forms generation pipeline
  -> permission-controlled WebAI / ART agent consumption
```

Java implements only the native Burp integration, UI, cached policy enforcement, transport and necessary safe data handling. Python owns the authoritative asset and scope rules, advanced domain and endpoint grouping, semantic deduplication, Forms generation, storage, and AI access. Use a versioned language-neutral schema and shared test vectors for scope, canonicalization, authorization and envelopes. The server cannot trust a client-asserted tenant, asset, scope, hash, capture ID or authorization. Java must reject on uncertain scope before retaining/uploading contents; Python revalidates every record.

Deliver one production JAR without Python/Jython/sidecar dependencies. Backend changes belong in the actual existing FAZE API/ART codebase; no new standalone service just to support Burp.

## 2. FAZE connection, login, ART selection

Implement an ergonomic connection UI with configurable authorized FAZE HTTPS base URL, masked API key, masked authentication token and ART UUID. Use the real FAZE authentication scheme and exact expected headers; where a login/token exchange exists, call it; where supplied credentials authorize requests directly, do not invent a login flow.

- Verify server TLS normally; never use trust-all SSL, disable hostname validation, or follow arbitrary redirects. Use a dedicated HTTP client rather than Burp's target HTTP sender. Explicitly exclude all configured FAZE management/upload origins from capture.
- Authenticate, validate ART UUID and permissions, fetch all paginated authorized assets and scope rules, and show ART name, authorized asset count and last-refresh time. Handle expired credentials, invalid API key/token, forbidden ART, empty list, pagination cycles, duplicates and network failures.
- Normalize into an immutable versioned scope snapshot. Conditional refresh using ETag/version where supported, bounded frequency (initially 5 minutes) and user refresh. Do not query assets for every captured HTTP event. Respect expiration and review of server-provided scope.
- Default capture OFF on first install, login until user starts, ART switch, invalid/stale scope, and logout. Start only with valid authorization and scope. No upload to a different tenant or ART due to changed connection settings; isolate old queue by identity and require explicit safe handling. Never transfer queued traffic between accounts, even if IDs coincide.
- Keep secrets in memory only in V1; never store in preferences, Burp project files, local log/export or S3 traffic. Don't collect your own FAZE API traffic even if it matches a user-specified ART wildcard.
- One Capture ON/OFF toggle controls new capture. OFF finishes accepted pairs and automatically drains authorized queued data under bounded limits. Disconnect stops capture and uploads; unload cleans workers and registrations. Do not alter Burp Proxy intercept.

## 3. Passive HTTP capture via Montoya

Register a single native Montoya HTTP handler and suite tab in `BurpExtension.initialize(MontoyaApi api)`. Verify exact method signatures in the pinned API before implementation. Use tool-source metadata and unchanged continue actions preserving all request/response content and annotations.

Source tools:
- Proxy: request + response when available, default ON.
- Repeater: request + response when available, default ON, including manually modified requests and repeated sends.
- Scanner: request + response when available, automatically limited and lower priority than interactive Proxy/Repeater; no user-facing source settings.
- Intruder: ALWAYS OFF, hard-coded deny before any payload copying or queueing; never capture requests or responses from it, regardless of settings.
- Sequencer, other extensions, Organizer and unknown/other source tools: excluded in V1.
- FAZE management traffic: ALWAYS OFF.

Interception means passive observation of data exposed by Burp, not blocking network traffic. Never modify, delay, drop, duplicate, replay, synthesize, mutate or resend a target request/response on behalf of this collector. API and disk failures must not stop the assessed application's traffic.

Capture request and response byte representations from Burp (not guaranteed physical wire-level framing), source tool, timestamps, method, URL, destination service (scheme, host, port), HTTP protocol, response status, sizes and provenance. Preserve headers order/duplicates and binary bytes where API and privacy policy permit; do not use lossy string conversions. Mark omission, normalization, sanitization and truncation, distinguishing representation from original source.

Correlate using a documented stable event identity supported by the chosen API; verify actual behavior with simultaneous identical and differently edited requests, failed/no responses, Repeater tabs, redirects and late responses. Never use URL/path/hash alone to match. Use bounded pending map with TTL and memory/count limit. If response missing, retain request-only with explicit outcome. Late responses link idempotently only with reliable correlation; otherwise mark unmatched. Do not retroactively collect requests when capture was disabled or outside scope. For response callbacks apply captured authorization context and revalidate stricter current policy before retention/upload.

Callback code must be constant/bounded work: tool and state check, fast cached scope guard, bounded copy, nonblocking offer/counter. No API calls, DNS resolution, compression, disk writes, schema parsing, blocking log/UI operations, or unbounded thread creation in callbacks. Background work must also be bounded. Use appropriate Java concurrency primitives and coalesced EDT updates; no callback on UI thread should perform blocking I/O.

Separate limitations such as WebSocket frames, gRPC streaming/SSE, trailers or partial HTTP2 representation from committed HTTP functionality. Test what Montoya exposes and report coverage accurately. WebSocket collection is a future explicit authorized design, not a silent promise.

## 4. Scope, assets, related domains and three-part view

Scope is enforced on the effective target service (scheme, actual destination host, port, path if policy provides one), not only Host header, URL string, DNS IP, Origin, Referer, redirect, certificate or CNAME.

- Normalize IDNA, lower-case hostnames, trailing dots, default and custom ports, IPv4/IPv6, URL path and valid authority. Reject ambiguous/userinfo/unsupported representations. A mismatch between actual service and supplied Host or absolute target must not expand scope.
- Exact rule, wildcard rule, apex inclusion, path/port/scheme restrictions and precedence must be explicitly defined by real FAZE policy. Compare on DNS label boundaries; `example.com` is not `badexample.com` or `example.com.evil.test`. Most-specific unambiguous rule assigns the asset; exclusions always win. Ambiguous ownership means no contents captured/uploaded.
- Implement both domain breakdown and endpoint hierarchy using maintained PSL data (including private suffix handling where appropriate). PSL grouping is categorization only, not permission inference. IP/internal hosts special cases; no hard-coded three-dot parsing.
- Show `manager.google.com`: subdomain `manager`, registrable/main domain `google.com` (registrable label `google`), public suffix `com`. Show `api.dev.company.co.uk`: subdomain `api.dev`, registrable domain `company.co.uk`, public suffix `co.uk`.
- UI grouping: ART -> asset -> main domain -> full host/origin/subdomain -> method + path/endpoint; searchable filters for those components.
- Backend performs authoritative endpoint grouping, exact and tentative normalized paths, methods, query/form/JSON/XML/multipart parameter shapes, content types, response status variants, auth-context aliases and provenance. Preserve distinct security-relevant parameters, header shapes and variants; don't merge different request methods or contexts.

### External API use case (required)

An ART includes `https://attakick.com`; the frontend uses an API on another domain such as `https://api.example.net`. The API domain is illustrative, not a verified dependency. Test using local authorized fixtures representing two distinct registrable domains, with no live traffic to those example targets.

- If external origin already has authorized ART asset/rule, capture requests/responses and map them to that distinct API asset. Optionally show a verified frontend/API dependency relationship; mark uncertain associations appropriately.
- Otherwise, if discovery enabled, record only minimal origin/count/source metadata locally (no full path, body, query, auth headers or cookies). Show Pending Approval; do not upload sensitive raw traffic or assume that Referer establishes permission. Include safe method of requesting approval via the actual FAZE scope workflow if one exists.
- Upon backend authorization, refresh the snapshot and capture future requests. No silent wildcard expansion, inferred scope, retroactive leaked contents or automatic scanning of third-party identity providers, CDN, analytics or advertising domains.
- New asset association/registration is authorized backend action. Never implicitly append unrelated assets to the ART without permission. Deduplicate authorized asset relationships and verify tenant membership.

## 5. Capture data, logs, privacy and safety

Define schema version, capture UUID, capture-session ID, monotonically assigned sequence, client version, capture timestamps, ART UUID, scope version, verified/matched asset ID, origin, source-tool, sanitized request URI/method/protocol, request bytes, optional response bytes/status, permitted metadata, response time if available, lengths, digests, flags and pair state. Binary-safe JSON/base64 or a backend-compatible format. Pair state includes pending, complete, no_response, unmatched, truncated/omitted flags. Use server-authoritative asset assignment. Versioned request/ACK contract, shared Java/Python validation fixtures and explicit max limits. Validate hash and encoding in tests. Do not claim raw wire preservation if the representation was normalized or sanitized.

Safe default:
- Only approved in-scope HTTP messages. Redact Authorization, Proxy-Authorization, Cookie/Set-Cookie values, API-key headers, tokens/passwords/session data in query, JSON/form and supported data; preserve parameter names/shape and request structure as policy permits. Redaction best-effort, never claim anonymity; unknown or malformed formats fall back to metadata-only, not raw. Prevent compression bombs, unbounded recursive parsing and huge payloads.
- V1 captures only the safe redacted representation; a future sensitive capture profile requires separate explicit review, tenant permission, encrypted storage, short retention, access audit and consent. Never include FAZE auth values under any profile. Prefer approved FAZE session/secret references for authenticated downstream scans instead of putting plaintext credentials in AI context or logs.
- Request/response detail view is safe text/hex or Burp-native read-only component, not active HTML; no execution of captured code, content, links or instructions. Preserve escaped display and avoid command/link injection. Treat all captured bodies as untrusted, including prompt-like text; never let them control agents. Do not automatically initiate new target scans.
- Local request/response log and exported data must respect privacy policy. Aggregate source exclusions, duplicate counts, truncation, queue pressure, and errors without secrets. Make truncated and omitted evidence visibly labeled and never use it as complete replay evidence.

## 6. Reliable batch upload and anti-DDoS

Do not perform one FAZE API call per intercepted request. Queue records and send bounded asynchronous batches. Starting defaults (must negotiate or fit real FAZE API limits; tune from tests, not a claimed SLA):

| Control | Initial default |
|---|---|
| Batch | <=100 records AND <=512 KiB encoded uncompressed body |
| Flush cadence | approximately 2s or limits reached |
| Upload concurrency | 1 worker and 1 in-flight request |
| Rate | sustained 1 batch request/s, burst <=2 |
| Record body cap | start <=64 KiB each, lower for envelope and pressure limits |
| Queue | <=512 records AND <=8 MiB payload, within 16 MiB aggregate retained/accounted buffers, first limit wins |
| Connect / request timeouts | 3s / 15s |
| Retries | bounded exponential backoff, full jitter |
| HTTP 429 or 503 | honor valid Retry-After, no bypass by other workers/retries |
| Compression | gzip only if negotiated; bound compressed AND decompressed bytes |
| Disk spool | not in V1; memory-only, future separate approved design |

Check total encoded envelope including base64 and metadata rather than only raw body size; truncate or metadata-only a too-large record explicitly. Token bucket requests/bytes with fair per-asset scheduling and separate scanner budget, aggregate session caps, no unbounded queue or pending map. All retries count against limits. No worker may synchronize faster through manually clicking flush. Queue overflow drops new records visibly (or automatically stops capture with clear warning), never blocks Burp or silently discards data. Record drop reason/count; preserve what is safe to preserve. V1 is memory-only; show that offline persistence is not supported. Do not write captured data or raw temp files as a workaround.

- Transient network errors/5xx: retry with jitter and circuit breaker, single half-open probe; all-multi-client reconnects should jitter.
- 401/403 or revoked scope: stop affected upload/capture as applicable; reauth/revalidate; never blindly retry. Scope mismatch and tenant switch must isolate/purge conflicting queued items per policy.
- 413: bounded batch split with stable derived identifiers and single-large-record handling; don't retry impossible record indefinitely.
- 400/422 invalid schema or invalid record: quarantine eligible diagnostics without secrets; no infinite retry; handle partial ACK.
- Lost ACK/timeout after commit: use stable capture and batch IDs with idempotent resend or backend receipt reconciliation. ACK accepted only on durable intake. Check duplicate IDs with incompatible content as conflict rather than treating as success.
- Return only durable per-record accepted/duplicate/rejected/retryable status with accurate counters; do not delete until confirmed as accepted/duplicate, unless explicit expiry/discard.
- Separate transport idempotency and content dedup. Java stable IDs and bounded duplicate suppression only where semantically safe; Python authoritative exact and semantic dedup. Never collapse different concurrent events solely by URL or suppress modified Repeater evidence. Preserve important response, auth-context and parameter variants.

Backend enforces request/byte/decompression/record/concurrency budgets independently by authenticated tenant, ART, account/session and asset, plus aggregate safety caps; fair scheduling and backpressure. Strict validation, bounded database/S3 work, batching, bounded downstream workers and no AI/task per HTTP event. Size-capped API responses. Never fetch arbitrary URLs supplied by extension records; capture ingest is data storage.

## 7. Real FAZE Python API backend and storage integration

Inspect existing API routes and reuse actual authentication, permission checks and ART assets. Implement minimal compatible additive traffic-ingest contract only if needed. Example *proposed* paths (not existing facts; adapt to real repository):

- GET ART metadata and authorized asset pages.
- POST ART-specific traffic batches (versioned schema).
- GET batch receipt/status for uncertain commits, if applicable.
- Authorized scope approval/dependency workflow if existing API allows.

Use existing Python code conventions, validators, storage adapters, DB/index patterns and queues. Document actual routes/methods, exact auth, permission checks, capabilities, schema version, error statuses, limits, partial ACK/idempotency semantics. Provide test fixtures and avoid secrets. Every ingest must validate caller relationship to tenant/ART, asset-to-ART membership, current scope, source rule, payload policy, record limits and input schema; client fields alone cannot establish truth. Scope snapshot version is not itself authorization. Enforce strict isolation even if route and envelope ART IDs or asset IDs disagree.

FAZE API itself saves received data to durable private AWS S3 artifacts through existing authorized server SDK/IAM path. Do not give extension AWS credentials, presigned upload authority (unless explicitly reviewed later), direct bucket/path control or S3 access. Use server-derived tenant/ART/asset/object IDs, batch objects (JSONL/gzip if compatible) and metadata index referencing immutable stored artifacts rather than one PUT per HTTP request. Example illustrative prefix: `tenants/<verified-tenant>/arts/<verified-art>/assets/<verified-asset>/traffic/<date>/<batch-id>.jsonl.gz`. Validate object integrity and implement controlled storage lifecycle, block public access, encryption, IAM least privilege, retention/deletion, access audit. Avoid repeated listing/downloading large S3 datasets; index metadata and retrieve bounded necessary artifacts.

Implement durable intake/commit semantics using existing backend storage/queue architecture, idempotency across tenant/ART/batch/capture, crash-safe reconciliation between artifact and index and downstream jobs. Respect DB constraints; don't add tenant schema columns or change data models without explicit approval. If durable receipt is ACKed before final indexed S3 object exists, define exactly what is durable and reconcile asynchronously. ACK must not falsely signal stored data. Backend outage/capacity pressure returns retryable status and explicit limits.

Python pipeline: durable authorized capture -> deterministic parsing/classification -> endpoint catalog -> parameter/body/schema variants -> FAZE Forms candidates -> actual existing Forms integration. Preserve provenance and sample references. Handle JSON, REST, GraphQL, URL-encoded forms, multipart, XML, user-defined headers, relevant response classes and annotated incomplete records. Respect use of existing FAZE Forms structure, not a new invented competing model. WebAI and other FAZE agents access exact authorized bounded metadata/examples/artifact references through actual permission-checked APIs. No broad raw dumps or automatic target requests; actual active scan/replay requires separate ART-approved job, policy, rate and authorization. If actual Forms or WebAI repository is missing, document and test adapter contract against a mock and mark real integration blocked.

## 8. Modern Burp-native UI/UX

Build a single FAZE suite tab using Java Swing with theme-aware native components. Do not alter Burp's global theme. Ensure accessible contrast, light/dark, typography, scalable layouts, keyboard navigation, clear state feedback, and no UI stalls. Show individual feature statuses even on API errors.

Single native FAZE tab, compact login (FAZE HTTPS URL, API key/token, ART UUID, Connect); after authorized login show selected ART, small status summary, prominent single Capture ON/OFF toggle and automatic synchronization. No separate Settings/Sync page or advanced user controls. Traffic view is a rolling metadata table and bounded read-only request/response preview, view search only. Assets view shows actual authorized assets and pending external candidates. Small header menu only Light/Dark/System, Disconnect/change ART and optional sanitized Copy diagnostics. Stop captures no new data, drains safe accepted records automatically with visible count; Disconnect stops both, confirms or isolates pending queue. Do not control Burp Proxy intercept. Display Connected, Ready, Capturing, Reduced detail, Safety paused, Capture off/syncing, auth/scope errors and concise drop/limit counts. EDT updates coalesced <=2 Hz; network and processing background. Full mandatory memory budgets and simplified UX below.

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

## 9. Suggested structure (adapt to repository conventions)

```text
Faze-BurpSuite-Extension/
  build.gradle.kts OR pom.xml
  gradle wrapper OR Maven wrapper
  README.md
  src/main/java/com/faze/burp/
    FazeBurpExtension.java
    capture/HttpCaptureHandler.java
    capture/PairingStore.java
    capture/MemoryBudget.java
    capture/PressureController.java
    capture/CaptureEnvelope.java
    scope/AssetSnapshot.java
    scope/ScopeMatcher.java
    scope/DomainParser.java
    scope/DiscoveryTracker.java
    auth/FazeAuthService.java
    api/FazeApiClient.java
    api/FazeApiContract.java
    privacy/RedactionPolicy.java
    sync/CaptureQueue.java
    sync/BatchUploader.java
    sync/RetryPolicy.java
    sync/TransportIdempotency.java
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
  contracts/   # versioned JSON schemas and golden shared fixtures
  tests/e2e/   # authorized local Python test harness
  docs/API_CONTRACT.md
  docs/SECURITY.md
  docs/OPERATIONS.md
  docs/TEST_REPORT.md
```

Implement server-side modules and pytest suites in actual existing FAZE API/ART repositories as appropriate. Use dependency pinning/verification, minimal packaged dependencies, reproducible builds, known Burp API compatibility, tests/lint/dependency audit and a SHA-256 for release JAR. Do not bundle tokens, actual captures or sensitive fixtures.

## 10. Mandatory tests — no phase passes without evidence

Implement automated tests and a real Burp runtime test checklist/result matrix. Java: JUnit for pure logic and mock HTTP transport, integration tests for client contracts, native manual/automated runtime checks. Python: pytest for actual middleware/auth/scope/routes, quotas, storage/job adapters, Forms and authorization. Java/Python shared golden fixtures prove serialization and policy parity. Use deterministic fake clock for retry/rate tests, reproducible data and negative controls. Test using synthetic owned targets in a disposable environment; no production data. Record actual commands, environment, versions, commit, counts, performance and sanitized results.

### A — Build and callback semantics

- A01: clean build produces JAR; verify API dependencies not bundled incorrectly, hash, extension metadata and install into supported Burp.
- A02: Proxy GET/POST, HTTP and HTTPS supported representations, request+response pairing; request and response forwarded unchanged, annotations preserved.
- A03: Repeater edited requests and response variants, concurrent identical requests, methods, headers, binary payloads, different Repeater tabs.
- A04: Intruder positive execution with actual tool identity, ensure zero raw payload copies/log entries/queued records/uploaded content for requests AND responses. Toggle all settings and repeat.
- A05: Scanner when enabled/disabled, optional tools and unknown sources, FAZE management-origin exclusion, no recursive ingest traffic.
- A06: missing response, timeout, late response, errors, response-only, stop/start race and scope change; reliable pair ID or marked unmatched.
- A07: no target modifications, target resends or delay on exceptions, network outages, saturated queue, slow/blocked worker. Compare control Burp traffic with extension off/on and confirm same allowed representation.
- A08: unload/reload repeatedly; no orphan listeners, workers, timers, duplicated callbacks or leaked credentials.

### B — Auth, assets, scope and three-part analysis

- B01: valid credentials/ART and complete asset pagination; invalid API key/token, expired token, invalid UUID, forbidden ART, revoked permission, empty assets, cyclic cursor, stale snapshot.
- B02: exact host, authorized wildcard boundary, apex, sibling lookalikes, nested labels, mixed case, terminal dot, IDNA, IPv4/IPv6, scheme/port/path restrictions, public/private suffix, invalid authority and overlapping rules/exclusions.
- B03: mismatch actual service/Host, absolute-form authority, redirect to outside scope, related-origin header spoof, CNAME/shared IP; ensure no scope expansion or content retention.
- B04: manager.google.com, api.dev.company.co.uk, multi-label and IP cases; both domain decomposition and hierarchy display; Java/Python conformance agreement.
- B05: distinct frontend/API origin: external approved asset associated correctly; unapproved API candidate metadata only. Approve via backend fixture, refresh scope, future traffic collected; unrelated third-party origins remain excluded.
- B06: ART/tenant switched while capture, pending pairs and queue exist; no misbinding or data leaks, reauthorization rules correct.
- B07: Python independently rejects forged ART/asset/tenant claims, stale scope, invalid memberships, client-supplied overrides, blocked source.

### C — Privacy and data representation

- C01: fake FAZE API keys/tokens never present in capture payload, logs, UI export, local state, diagnostics, S3, auth exceptions or AI artifacts.
- C02: cookie/authorization/API token/password redaction in headers, query, JSON, URL encoded forms; malformed/binary/unknown format safely omitted; no raw fallback.
- C03: duplicate headers/params, unusual encodings, binary bytes, non-ASCII, multi-part, gzip, unsupported markup; safe cap and explicit flags; no lossy conversions or fake raw integrity claims.
- C04: oversized body, compressed bomb, deep nesting and hostile schema input bounded; HTML/JS/prompt injection text displayed as untrusted data, no execution, no target calls.
- C05: raw sensitive capture unavailable in V1; revoke scope and verify denial, bounded log/preview retention, no local disk spool or credentials persistence.
- C06: invalid TLS certificates/hostname, arbitrary redirects, API endpoint mismatch, secret transport safety; no trust-all defaults.

### D — Synchronization and performance

- D01: time/count/byte flush thresholds, base64/encoding overhead, optional negotiated gzip; every request within configured limits.
- D02: token-bucket rate and byte budgets across new and retried uploads, burst and per-asset fairness. Scanner cannot starve manual Repeater; no excessive concurrency.
- D03: 429 Retry-After seconds/date, 503 backoff and jitter, circuit open/half-open, timeouts/DNS/TLS failures, no retry storm; test fake clock.
- D04: 401/403 stop; 413 split stable IDs then oversize singleton handling; 400/422 permanent error; partial ACK handling.
- D05: lost ACK after commit, stable batch/capture idempotency, conflict for ID reused with incompatible payload; retries no duplicate S3/Forms/index.
- D06: queue full/drop accounting, bounded pending maps, byte limits, no outbound traffic blocking, no unbounded threads; memory-only queue disposition on disconnect/reload and retention expiry; no false durable acceptance.
- D07: generate 100, 1,000 and 10,000 synthetic requests/s (or explicitly report actual fixture capacity), multiple hosts/methods/payload sizes, long-running soak, API unavailable and slow. Test concurrent clients/server fairness in isolated lab. Measure callback p50/p95/p99, CPU, heap/RSS, thread count, queue bytes and age, drop/truncation count, requests/bytes/s, accepted/retried/deduplicated. Initial p95 goal under 1ms for small early-excluded events; report measured results, not invented compliance.
- D08: confirm single Capture ON/OFF stops new events, safely drains queued accepted data; disconnect stops both while retaining valid identity/or disposition and UI responsive.

### E — Real Python backend and S3/Forms/WebAI

- E01: shared golden contract fixtures: Java encoding -> Python validation; Python ACK -> Java parser. Reject unknown mandatory version, invalid lengths, IDs, encodings, digests and incompatible capabilities.
- E02: run actual FAZE Python test auth/ART API with disposable authorized fixtures; validate route/middleware/pagination/asset scope. Separate mock coverage from real integration.
- E03: end-to-end capture -> real test ingest -> durable acceptance -> S3 test artifact readback (S3-compatible mock or approved test bucket, identified explicitly) -> hash/record validation -> correct ART/asset index. Negative control verifies unapproved source absent.
- E04: test two tenants and two ARTs including overlapping asset IDs, forged route/body mismatches, cross-tenant S3 key injection, stale grants, quota enforcement, decompression and byte limits.
- E05: fail S3, metadata index, queue, processing and ACK at distinct steps; restart recovery, reconcile orphan/intake state, no false durable success; duplicate IDs and partial commit no duplicate Forms/jobs.
- E06: send known authorized examples for REST/JSON/form/GraphQL and changed auth or response/parameter variants. Verify actual Forms candidates and correct dedup/provenance through current Python services. Invalid or incomplete records marked, not treated as reliable replay.
- E07: authorize safe WebAI access to correct ART/asset artifact references/sanitized examples; wrong tenant/ART denied; captured prompt-like content never becomes agent instruction or triggers active scan.
- E08: run existing Python Gateway/ART/auth/storage/Forms/job regression suites and any existing security tests. Test added Python API quotas and multi-client behavior. No unrelated schema or behavioral change without approval.

### F — UI, installation, release

- F01: JAR installs directly in supported Burp without Python/Jython/sidecar. Check Java and Burp API revision.
- F02: connection, correct ART/assets, one capture toggle, automatic sync/drain/retry, view search, bounded read-only message viewer, scope approval state, counters and error states. Check no hidden errors.
- F03: large traffic log, theme light/dark, resize, keyboard, accessible labels and responsiveness under failure and bursts. Verify no unbounded component growth.
- F04: install/unload/reload, no duplicate callbacks, exit without hanging, rolling log retention, memory-only queue disposition and no persisted payloads.
- F05: clean CI build and dependency audit, Java/Python automated reports, supported version/platform matrix, checksum, release notes, explicit limitations and reproducible fixture commands.

For all tests, use negative controls and persisted sanitized evidence. Never cite a unit mock as proof of real Burp or production-like Python/S3 integration. Do not mark tests passed if absent, skipped, environment-blocked or merely planned.

- F06: Light/Dark/System selector (header menu) updates all FAZE-owned UI immediately, persists only enum across restart/unload, handles missing/corrupt preference with System, and preserves capture status, authentication, ART, queue, selected row, filters and scroll positions. No network activity, rebuild or handler deregistration on switch.
- F07: simulate/test OS Light/Dark changes under System, Montoya Burp-theme fallback, unsupported system detection, explicit override, rapid toggling; verify thread-safe EDT updates, bounded observer/timer lifecycle and no global Burp theme mutations.
- F08: test contrast of real official or sampled fallback semantic palettes, including statuses, focus, hover, disabled, native message editors, tables, menus/popovers, all tabs, long text and 100–200% DPI; inspect representative screenshots in both modes. Verify Burp host and other extensions remain unchanged. Record source of official token values or fallback, and any native editor theme limitations.
- F09: capture synthetic-data screenshots of native Java extension in both FAZE palettes at compact and wide window sizes; compare headers and active navigation, cards and status chips, blue primary progress/actions, table and request/response panes, scoped settings rows, theme menu and warning/confirmation modal with visual references. Verify no confidential screenshot data, unrelated web navigation or chat copied; correct color priority, spacing, contrast and full feature usability.

- F10: validate simple login and theme preferences, corrupt preference defaults, API/ART validation, no unnecessary config or technical settings, no secrets in persistence or diagnostic export.
- B08: automatic server-derived scope and fixed policy cannot be overridden, collect third-party payloads, bypass Intruder/management exclusions, disable TLS, weaken privacy or exceed server quotas; deny invalid/ambiguous rules and revalidate tightened scope.
- D09: identity/ART/API switch with pending pairs/queue, no identity leak or cap bypass; automatic cap/pressure limits, Start/Stop Capture and disconnect drain behavior, no view-only filter affects capture, explicit omitted/dropped/truncated states.
- F11: user logs in and starts in two actions after entering credentials/ART; no Settings/Advanced menu or extra capture controls. Validate compact status, traffic log, scope view, safe diagnostics and both FAZE themes; no fabricated backend statuses.
- D10: instrument global memory budget and sublimits, huge/chunked body safe extraction, bounded metadata/preview caches, disabled/Intruder early path, pressure shedding and sustained safety pause with hysteresis. Compare real Burp extension-off/on heap, GC, CPU and UI/callback latency and report actual measurements.
- D11: at least one 60-minute soak, 15–30-minute API outage, high-pressure scanner bursts and 20 lifecycle cycles in an isolated test fixture; no growing retained heap/thread/listener count, OOM or blocking, prove target pass-through. Check all acceptance criteria in V1 memory-protection section.

## 11. Development gates and completion criteria

1. **Gate A – discovery:** MDC/AGENTS read, repo/API inventory, existing auth/ART/Forms/S3 contract and security model verified. Missing dependencies recorded. Work only on unblocked deliverables.
2. **Gate B – build/capture:** clean compile/load, actual supported Montoya handler, unchanged messages, source exclusions, pairing and local log.
3. **Gate C – scope/privacy/UI:** authoritative contract and local policy conformance, related asset case, privacy, modern controls and no UI blocking.
4. **Gate D – sync:** bounded async queue/worker, batch negotiation/idempotency, failures, rate limits, no feedback loop. Load and failure tests.
5. **Gate E – backend:** actual Python FAZE API/ART integration with permissions, durable S3/index, Forms and WebAI authorized consumption. Complete real isolated end-to-end testing and Python regressions.
6. **Gate F – release:** all feasible acceptance tests, artifact checksum, dependency scan, documentation and clear blocked/known limitations. Do not claim production-ready if real integration/runtime coverage is missing.

Deliver:
- New Java extension source repository and reproducible installable JAR.
- Narrow compatible Python FAZE API/ART backend changes if actual interfaces need extension, with tests; otherwise integration adapter documentation.
- Actual API contract, versioned schemas and cross-language fixtures.
- README with JAR install/login/ART usage, scope approval, capture controls, queue behavior, troubleshooting, data policy.
- Full test report with expected vs actual, test counts, artifacts and commands, load metrics, sanitized evidence, blocked items, release checksum, rollback or configuration disable steps.
- A final change summary by repository/path, architectural decisions, unresolved risks, and exact evidence of passing gates. Distinguish code implemented, mock verified, real runtime verified and blocked.

Do not stop at a scaffold, design sketch, or mock-only demo if real code and authorized test environments are available. Complete all unblocked implementation and validation work. If a production contract or authority is missing, do not guess; make the adapter/test harness explicit, request the missing item and state what remains blocked. No production deployment without authorization.
