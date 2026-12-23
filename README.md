# Faze-BurpSuite-Extension

Native Java 21 / Montoya Burp Suite extension. One installable JAR. The existing FAZE Python 3 Gateway is the only application backend; there is no Jython, Python 2, or local sidecar.

## Status

- **Extension:** built and unit-tested (`build/libs/faze-burp-extension-1.0.1.jar`). Not yet loaded in a real Burp instance or run against staging.
- **Backend:** the `BurpGetSession`, `BurpUploadTraffic` and `BurpGetBatchStatus` functions are implemented and tested on `Finder-host` branch `feature/burp-capture`, **uncommitted and not deployed**.

See [`docs/TEST_REPORT.md`](docs/TEST_REPORT.md) for what was verified and what is still blocked.

## What it does

- Log in with three values that together form the ART integration credential: **FAZE API key**, **client token** (the tenant token) and **ART UUID**. Any wrong value gives the same "Access denied" message. Credentials stay in memory and are dropped on logout or unload.
- Fetch the ART's assets and exclude list and match every request locally. A domain asset covers http and https, any port (unless the asset names one) and all its subdomains; `*.example.com` covers subdomains only; IPv4 CIDR or `a-b` ranges up to a /16 cover IP-literal URLs inside them. `code`/`skills` and non-HTTP assets never match. Exclusions always win.
- Capture starts automatically after an Editor logs in; one Capture ON/OFF switch stops and restarts it. Passive capture of Proxy, Repeater and Scanner only. **Intruder and every other tool are always ignored.**
- Proxy WebSocket messages (both directions) are captured too while the **Capture WebSocket** box is ticked (default on). Each message is uploaded as a `WEBSOCKET` record for the upgrade URL (`ws`/`wss` treated as `http`/`https`), with the direction in a header and the payload as the body, so the existing schema, scope, exclude and redaction rules apply unchanged. Messages are only observed, never intercepted, edited or dropped. Repeater/Scanner WebSocket messages are not covered by Burp's proxy hook.
- A request already captured in this login is not uploaded again when only query or body values change, the same rule Finder uses for forms (`?v=1` and `?v=2` are one request). A different path, method, or parameter name is kept.
- Only the request and the response status code are uploaded. HTTP response headers and bodies are never read; `response_b64` is always empty.
- Sensitive headers (Cookie, Authorization, API-key style headers, ...) are removed before anything is queued; the server removes them again.
- Bounded in-memory queue (no disk spool), batched upload with per-record acknowledgement and retries using the same ids.
- Traffic, Assets and About views. Light / Dark / System appearance.
- Viewers can log in, but capture stays disabled (Editor role required).
- The extension checks the `VERSION` file on startup and after each successful login. A production JAR reads `master`, a staging JAR reads `staging`, and a dev JAR reads `dev`. When a newer version exists, the top of the FAZE tab shows it with an update button; otherwise there is no button. Only the production JAR offers a download, and only when a GitHub release matches that version. Download asks first, checks the published SHA-256, and saves the production JAR beside the current one. The running extension is not replaced; load the new JAR in Burp.

The extension never blocks, modifies, replays or re-sends the assessed application's traffic.

## Build

Requires JDK 21 (Temurin 21 is installed at `C:\Program Files\Eclipse Adoptium\jdk-21.0.13.10002-hotspot`).

```powershell
$env:JAVA_HOME = "C:\Program Files\Eclipse Adoptium\jdk-21.0.13.10002-hotspot"
.\gradlew.bat build
```

Output: `build/libs/faze-burp-extension-1.0.1.jar` and its `.sha256`. Compilation uses `-Xlint:all -Werror`.

## Install in Burp

Burp → **Extensions** → **Installed** → **Add** → type **Java** → select the JAR. A **FAZE** tab appears. The production JAR always uses `https://api.faze.security` and shows no URL field, so users cannot redirect their credentials; any stored URL preference is ignored. Build staging with `.\gradlew.bat jar -Pchannel=staging` (`build/libs/faze-burp-extension-1.0.1-staging.jar`). That JAR stays locked to the official API and checks the `staging` branch. For local testing only, build `.\gradlew.bat jar -Pchannel=dev` (`build/libs/faze-burp-extension-1.0.1-dev.jar`), whose login form has an editable URL (plain `http` only for `localhost`/`127.0.0.1`) and which checks the `dev` branch. Never distribute the `-dev` JAR.

## Layout

| Path | Contents |
| --- | --- |
| `src/main/java/com/faze/burp/` | `scope` (URL matching), `privacy` (header removal), `capture` (handler, pairing, memory budget), `sync` (queue, uploader, retry), `api` (Gateway client), `auth` (session, backoff), `ui` |
| `contracts/` | Golden scope vectors and upload schema, shared byte-for-byte with Finder-host `burp_capture/tests/` |
| `docs/` | [API contract](docs/API_CONTRACT.md), [security](docs/SECURITY.md), [operations](docs/OPERATIONS.md), [test report](docs/TEST_REPORT.md), discovery notes and the original specs |
