# Faze-BurpSuite-Extension

Native Java 21 / Montoya Burp Suite extension. One installable JAR. The existing FAZE Python 3 Gateway is the only application backend; there is no Jython, Python 2, or local sidecar.

## Status

- **Extension:** released on [GitHub](https://github.com/faze-security/Faze-BurpSuite-Extension/releases).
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
- FAZE updates itself. It looks for a newer release at startup, after each login and every six hours, downloads it in the background and verifies its signature. The new version starts when Burp next opens, or at once with the **Restart FAZE to update** button at the top of the tab (this logs the user out). A version that cannot start is dropped and the previous one runs again. See [Releases and updates](#releases-and-updates).

The extension never blocks, modifies, replays or re-sends the assessed application's traffic.

## Build

Requires JDK 21 (Temurin 21 is installed at `C:\Program Files\Eclipse Adoptium\jdk-21.0.23.10002-hotspot`).

```powershell
$env:JAVA_HOME = "C:\Program Files\Eclipse Adoptium\jdk-21.0.23.10002-hotspot"
.\gradlew.bat build
```

Output: `build/libs/faze-burp-extension-<last tag>.jar` and its `.sha256`. Compilation uses `-Xlint:all -Werror`. A JAR built this way is a local build: it never updates itself, so it always runs the code you built.

## Install in Burp

Burp → **Extensions** → **Installed** → **Add** → type **Java** → select the JAR. A **FAZE** tab appears. This is needed once; later versions install themselves. The production JAR always uses `https://api.faze.security` and shows no URL field, so users cannot redirect their credentials; any stored URL preference is ignored. `.\gradlew.bat jar -Pchannel=staging` builds a staging JAR, which stays locked to the official API. `.\gradlew.bat jar -Pchannel=dev` builds a JAR for local testing only, whose login form has an editable URL (plain `http` only for `localhost`/`127.0.0.1`).

## Releases and updates

The git tag is the version; no file has to be edited.

| Tag | Commit must be on | Who gets it |
| --- | --- | --- |
| `v1.0.1` | `master` | every production install |
| `v1.0.1-staging.1` | `staging` | staging JARs from a release |
| `v1.0.1-dev.1` | `dev` | dev JARs from a release |

```powershell
git tag v1.0.1
git push origin v1.0.1
```

`.github/workflows/release.yml` builds, tests, signs and publishes it. A tag cannot be taken back once users have it: fix a bad release by publishing a higher version.

The JAR Burp loads contains a small loader (`FazeBurpExtension`, `loader/`) and one FAZE version (`FazeCore` and everything it uses). The loader starts the newest verified version from `~/.faze/burp-updates/<channel>/`, or its own when there is none. If a release needs a change in the loader itself, raise `loader` in `build.gradle.kts`; older installs then ask the user to install that JAR by hand.

The `VERSION` file is read only by builds made before automatic updates existed.

## Layout

| Path | Contents |
| --- | --- |
| `src/main/java/com/faze/burp/` | `loader` (starts the newest version), `update` (finds, verifies and stores versions), `scope` (URL matching), `privacy` (header removal), `capture` (handler, pairing, memory budget), `sync` (queue, uploader, retry), `api` (Gateway client), `auth` (session, backoff), `ui` |
| `contracts/` | Golden scope vectors and upload schema, shared byte-for-byte with Finder-host `burp_capture/tests/` |
| `docs/` | [API contract](docs/API_CONTRACT.md), [security](docs/SECURITY.md), [operations](docs/OPERATIONS.md), [test report](docs/TEST_REPORT.md), discovery notes and the original specs |
