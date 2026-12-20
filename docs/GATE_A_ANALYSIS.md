# Gate A analysis — Faze-BurpSuite-Extension

Date: 2026-12-20  
Status: discovery complete. No extension code yet. No production-readiness claim.

## 1. What was read

### Specs (copied into this repo)

- `docs/specs/FAZE_BurpSuite_Extension_Design.md`
- `docs/specs/FAZE_BurpSuite_Extension_Cursor_Prompt.md`

### Finder-host (Gateway) instructions

- `README.md`
- `.cursor/rules/core.mdc`
- `.cursor/rules/architecture.mdc`
- `art_projects/README.md`
- `art_assets/README.md`
- `api_key/README.md` (stale on some auth details; code is source of truth)
- `client_api/README.md` (stale on `pwd`; code is source of truth)
- `interception/README.md` (storage description does not match S3 implementation)
- `files/README.md`

### Code inspected

- `client_api/auth.py`, `client_api/client_api.py`, `client_api/routes.py`
- `art_assets/api.py`, `art_projects/api.py`, `art_projects/module.py`
- `interception/api.py`, `interception/module.py`, `interception/query.py`
- `aws_manager.uploads_file`
- `docs/cytrix_art_api_doc.json`
- `art_configurations/include_only/module.py`, `art_configurations/art_exclude/module.py`

### Other local FAZE trees (inventory, read-only)

- `refactory/Finder` — current scanner, Forms, interception consumer, WebAI
- `Finder` — older scanner
- `art-service` — ART dispatcher. Related-repos rule notes the scanning-engine container is a separate codebase

### Official Montoya docs (2026.7)

- HTTP handler package
- `HttpRequestToBeSent.messageId()` / `toolSource()`
- `HttpResponseReceived.messageId()` / `initiatingRequest()` / `toolSource()`
- `ToolType` enum
- `UserInterface.currentTheme()` and `applyThemeToComponent(Component)`

## 2. Architecture decision (unchanged)

Keep the design:

- Java 21 Montoya JAR in Burp
- Existing FAZE Python Gateway as backend
- No Jython, no local Python server, no direct S3 from the extension

The design's proposed REST paths (`/v1/art/...`) are **not** the real FAZE API. The adapter must speak the real function API.

## 3. Real FAZE backend map

| Concern | Location | Finding |
| --- | --- | --- |
| Public API | `Finder-host/client_api/` | `POST https://api.faze.security/<Function>`, header `apikey`, JSON body, `{Error, Function, Data}` |
| ART UUID | `art.uuid`, `art_projects/identity.py` | Public id. Numeric `art.id` stays internal |
| ART verify | `GetArtProjects` | UUID lookup returns name, exclude, asset count, status |
| Asset list | `GetAssets` / `GetArtAssets` | Paginated `limit`/`offset`. `GetArtAssets` needs UI switch + integration token |
| Asset scope | `assets.asset` + `assets.protocol` | Host/URL string. No scheme/port/path/wildcard object |
| ART exclude | `art.exclude` | JSON string list. Docs example is path strings |
| Include-only | `art_include_only.value` | JSON string list, per configuration/assets |
| `GetAssetsScope` | `art_assets` | Classification flags, not URL authorization |
| Legacy Burp upload | `Interception_UploadFile` | One pair, keyed by asset/scan token, S3 `interception/{token}/` |
| Forms | scanner Mongo + S3 `forms/{token}.json` | UI export. Place `661` = Burp interception |
| WebAI forms | `faze_forms.json` context export | Does not read the S3 UI forms document |
| S3 | `{db_token}.new` (+ regional scan-state buckets) | Client-side AES-256-GCM. Extension must never receive S3 keys |
| Traffic batch ingest | — | **NONE FOUND** |
| Dedicated ingest queue | — | **NONE FOUND**. Interception is consumed by a running scan loop |
| In-process `/api` rate limit | — | **NONE FOUND**. Flask-Limiter is commented out. Upstream nginx/Cloudflare mentioned in README |

## 4. Auth model the extension must implement

1. User enters FAZE API base URL (default `https://api.faze.security`), user API key, ART UUID.
2. If the product uses `GetArtAssets`, also collect the per-ART assets API integration token. That token is shown in the FAZE UI only after an Editor turns the integration on.
3. Call `GetArtProjects` with `art_uuid` to verify the ART and read name / exclude / asset count.
4. Page through assets. Prefer `GetAssets` with UUID `art_id` if the API key user is an ART member. Use `GetArtAssets` only when the integration token is supplied.
5. Keep secrets in memory only. Never log keys or tokens.
6. Do not invent OAuth. Do not use dashboard cookies.

`GetArtAssets` is the documented third-party assets API. `GetAssets` is the older member-scoped list. Both exist. The login UI must match whichever path the owner chooses.

## 5. Scope engine implications

Current ART assets do not carry explicit wildcard, port, or path authorization objects.

Safe V1 client rule until the owner defines policy:

- Treat each asset `asset` + `protocol` as an origin/host rule
- Apply `art.exclude` as exclusions (exact string match until semantics are confirmed)
- Apply include-only lists only when `GetConfigurations` actually returns them for that ART
- Fail closed on overlap, parse failure, Host/service mismatch, and unknown schemes
- Do not treat Referer, CNAME, shared IP, or redirects as authorization
- Cross-domain APIs stay pending-approval candidates until they are themselves ART assets

PSL grouping (`manager.google.com` → subdomain `manager`, registrable `google.com`, suffix `com`) is display-only.

## 6. Existing interception vs new design

The old Burp-style flow is:

```text
Burp/client
  -> Interception_UploadFile (one pair, asset/scan token)
  -> S3 interception/{token}/*.json
  -> running Finder scan
  -> Mongo forms (place 661)
  -> forms/{token}.json
```

The new design is ART-wide passive capture, batch upload, durable ACK, and backend analysis that does not depend on a scan already running.

Reusing `Interception_UploadFile` as the V1 transport would:

- require a token per asset, not an ART UUID
- upload one pair per HTTP call (the spec forbids one API call per request)
- ignore upload failure today
- feed a scan loop, including pause/unpause helpers the new product must not drive
- skip batch idempotency, quotas, and per-record ACK

Recommendation: keep the legacy path untouched. Add a new ART batch ingest function later. Until then, the Java uploader talks to a mock adapter.

## 7. Forms and WebAI

Do not invent a parallel Forms system.

- Runtime forms live in scanner Mongo
- UI reads S3 `forms/{token}.json` with `{info, forms}`
- Burp-derived forms today use `place == 661` / `found_from: "Burp"`
- WebAI reads exported `faze_forms.json`, not the S3 UI document
- KnowledgeAI does read S3 `forms/{scan_token}.json`

A new ingest pipeline must either feed this existing path or stay a separate artifact store. That choice needs owner approval. Gate E is blocked until then.

## 8. Montoya / Burp facts

Pinned candidate: `net.portswigger.burp.extensions:montoya-api:2026.7` as `compileOnly`.

Verified in 2026.7 javadoc:

- `HttpHandler` via `api.http().registerHttpHandler(...)`
- `HttpRequestToBeSent.messageId()` and `toolSource()`
- `HttpResponseReceived.messageId()` (same id as the request), `initiatingRequest()`, `toolSource()`
- Pairing can use `messageId`, not URL/hash
- `UserInterface.currentTheme()`, `applyThemeToComponent(Component)`, `registerSuiteTab`, native request/response editors
- `ToolType` includes `PROXY`, `REPEATER`, `SCANNER`, `INTRUDER`, plus `SEQUENCER`, `LOGGER`, `ORGANIZER`, `EXTENSIONS`, `BURP_AI`, and others. V1 allowlist is Proxy / Repeater / Scanner. Intruder is denied before payload copy. Unknown types denied.

Burp only loads extensions compiled with Java 21 or lower.

## 9. Local toolchain

| Item | Observed |
| --- | --- |
| System Java | Temurin JRE 17.0.18. `JAVA_HOME` points at that JRE. **No JDK 21** |
| Gradle / Maven | Not on PATH |
| Python | 3.12.7 (backend/tests later) |
| Burp install | `C:\Users\danie\AppData\Local\Programs\BurpSuiteCommunity` (`BurpSuite.exe`, `burpsuite.jar` dated 2026-10-22) |
| Burp bundled JRE | OpenJDK 26.0.2. Runtime only, not a compile JDK |
| Burp user data | `C:\Users\danie\AppData\Roaming\BurpSuite` (Community and Pro configs present) |
| Older installers | Downloads still has 2024.10.2 Community and Pro EXEs |
| FAZE frontend tokens | **NOT FOUND**. Dashboard frontend repo is not on this machine |
| FAZE logos | `Finder-host/files/faze_full_logo.png`, `faze_blue_icon.png`, plus Cytrix defaults. License/distribution for the JAR is unconfirmed |

Real Burp load tests are possible after a JDK 21 build. Memory/soak tests need a disposable project. Do not use production captures.

## 10. UI / theme

Official FAZE CSS/Tailwind tokens were not found locally. Use the design spec's sampled Light/Dark fallback palette, document that provenance, and keep 4.5:1 contrast. System mode should follow Burp `currentTheme()` when OS detection is unavailable. Do not change Burp's global LookAndFeel.

## 11. Spec vs reality gaps

| Spec assumption | Reality |
| --- | --- |
| REST `/v1/art/{uuid}` | Function API `POST /<Function>` |
| Auth token + optional session exchange | User `apikey` header. Optional second ART integration token |
| Explicit asset scope rules | Host/URL strings + exclude/include-only lists |
| Traffic batch ingest + ACK | Missing. Legacy single-pair interception upload exists |
| ETag / scope version | Not found |
| Official theme tokens | Not on this machine |
| Forms from Burp batches | Only via running-scan interception consumption |

## 12. Implementation gates

| Gate | State | Notes |
| --- | --- | --- |
| A Discovery | **Done, with blockers recorded** | Real ingest API missing. Frontend tokens missing. JDK 21 missing |
| B Java scaffold / passive capture | Unblocked for local work | Needs JDK 21 + Gradle. Mock API only |
| C Scope / privacy / UI | Unblocked for local work | Scope policy must fail closed on current asset strings |
| D Queue / upload | Unblocked against mock | Real upload blocked |
| E Python ingest / S3 / Forms / WebAI | **BLOCKED** | Needs approved additive Gateway endpoints and a test ART |
| F Release | **BLOCKED** | No JAR, no Burp runtime evidence, no real integration |

## 13. Decisions needed from the FAZE owner

1. Login contract: `GetAssets` with user API key only, or `GetArtAssets` with API key + ART integration token?
2. Approve additive Gateway functions for ART traffic batches, or require the extension to stay mock-only for upload?
3. Scope semantics for `assets.asset`, `art.exclude`, and include-only strings (wildcard, apex, path, port).
4. Whether new captures should enter the existing Forms pipeline (`place 661`) or a new artifact index.
5. Supported Burp edition/version. Local install is Community; Scanner behavior differs from Pro.
6. Permission to ship FAZE logo assets in the JAR.
7. JDK 21 install on this machine before Gate B compile.

## 14. What can start next without guessing

Unblocked local work, after JDK 21:

- Gradle Java 21 project, Montoya 2026.7 `compileOnly`
- Passive `HttpHandler`, Intruder deny, `messageId` pairing
- In-memory scope matcher over asset host/protocol strings
- Bounded queues, redaction, Swing FAZE tab with sampled theme tokens
- Mock FAZE adapter that speaks the real `{Error, Function, Data}` shape
- JUnit for scope, pairing, redaction, queue bounds

Blocked:

- Real `https://api.faze.security` upload of captures
- Gateway schema/endpoint changes
- Forms / WebAI end-to-end proof
- Production JAR claim
