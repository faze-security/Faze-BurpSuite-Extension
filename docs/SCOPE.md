# Scope per asset

Scope is the list of ART assets returned by `BurpGetSession`. The extension checks every captured URL against that list. Finder-host checks the same URL again on upload. The asset id sent by the extension is ignored.

A request is captured only when capture is on and at least one asset matches the URL. An ART exclude wins over every asset. Excludes belong to the ART, not to one asset. Removing an asset does not change the exclude list.

The Assets table and the scope used for new capture update on the next successful refresh, every 60 seconds while logged in. There is no Refresh button.

## What one plain host asset covers

A plain host asset covers its registrable domain and every name under that domain. The public suffix is not the match root.

For `attackit.co.il`, the public suffix is `co.il` and the registrable domain is `attackit.co.il`.

| Asset | Covers | Does not cover |
| --- | --- | --- |
| `attackit.co.il` | `attackit.co.il`, `b.attackit.co.il`, `www.attackit.co.il`, `x.b.attackit.co.il` | `other.co.il`, `victim.co.il`, `attackit.co.il.evil.test`, `evil-attackit.co.il` |
| `b.attackit.co.il` | the same names: `attackit.co.il`, `b.attackit.co.il`, `www.attackit.co.il`, `x.b.attackit.co.il` | the same names the apex asset does not cover |

`b.attackit.co.il` is not limited to that one hostname. Its registrable domain is also `attackit.co.il`, so it covers the apex and every sibling under `attackit.co.il`.

The same widening applies to `a.attackit.co.il:80`. A port or `http`/`https` written on the asset does not narrow capture. The match is http, https, ws and wss, on every port.

`*.attackit.co.il` is different. It covers names under `attackit.co.il` and does not cover the apex `attackit.co.il`. It does not widen to sibling sites.

An IP asset matches that IP only. An IPv4 range matches IP-literal URLs inside the range, up to a /16. Host names are not resolved.

`code` and `skills` assets, and assets whose protocol is not empty, `http`, or `https`, never match.

A path written on the asset, such as `attackit.co.il/api`, matches that path and paths under it. The host still widens to the registrable domain. A URL with an encoded `/` or `\` does not match a path-scoped asset.

## Two assets: `attackit.co.il` and `b.attackit.co.il`

Both assets cover the same site. When both are present, the more specific asset is the one recorded as the match:

| URL | Asset that wins |
| --- | --- |
| `https://attackit.co.il/` | `attackit.co.il` |
| `https://www.attackit.co.il/` | `attackit.co.il` |
| `https://b.attackit.co.il/` | `b.attackit.co.il` |
| `https://x.b.attackit.co.il/` | `b.attackit.co.il` |

The winning asset only chooses which asset the URL is attributed to. It does not decide whether the URL is in scope. The URL is in scope if either asset matches.

## Delete one of the two assets

Removing one asset does not shrink scope for this site. The asset that remains still covers the registrable domain `attackit.co.il` and every name under it.

| Assets left | `https://attackit.co.il/` | `https://b.attackit.co.il/` | `https://www.attackit.co.il/` |
| --- | --- | --- | --- |
| both | in scope | in scope | in scope |
| only `attackit.co.il` | in scope, matched by `attackit.co.il` | in scope, matched by `attackit.co.il` | in scope, matched by `attackit.co.il` |
| only `b.attackit.co.il` | in scope, matched by `b.attackit.co.il` | in scope, matched by `b.attackit.co.il` | in scope, matched by `b.attackit.co.il` |
| neither | out of scope | out of scope | out of scope |

After one asset is deleted:

- New requests to `attackit.co.il`, `b.attackit.co.il`, and other names under `attackit.co.il` stay in scope.
- Requests already captured do not need to be deleted. The remaining asset still covers those URLs, so an upload that is still in the queue is accepted.
- Records already stored on the server stay stored. Removing an asset does not delete captured requests. Stored capture expires after 30 days. Deleting the ART deletes that ART's stored capture.
- The Traffic table in the extension is not cleared by an asset refresh. It is cleared on logout, access loss, and extension unload.
- The only scope change is which remaining asset the URL is attributed to.

Scope for this site shrinks only when the last plain-host asset whose registrable domain is `attackit.co.il` is removed. Then new requests to that site are out of scope. A request already stored is still not deleted. A request still waiting to upload is rejected by the server as `out_of_scope` if no remaining asset covers it.

## When a delete does remove coverage

Delete coverage only when no remaining asset covers the URL.

- The ART has only `shop.example.com`, and that asset is deleted. `shop.example.com` and names under `example.com` leave scope, unless another asset still covers `example.com`.
- The ART has `attackit.co.il` and `other.co.il`. Deleting `other.co.il` leaves `attackit.co.il` unchanged, and takes `other.co.il` out of scope.
- The ART has `*.attackit.co.il` only. That asset never covered `https://attackit.co.il/`. Deleting it takes the subdomains out of scope and does not change the apex, which was already out of scope.

## Refresh

Login returns the full asset list. Every 60 seconds the extension calls `POST /BurpGetSession` with the current `scope_version`.

- `unchanged: true`: the asset list stays as it is.
- `unchanged: false`: the new asset list replaces the old one. Capture of the next request uses the new list.
- A failed refresh keeps the last asset list.
- `Error: 4` logs out and clears the asset list, the queue, and the local Traffic table.
