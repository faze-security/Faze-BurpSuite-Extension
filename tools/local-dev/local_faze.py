"""Local, offline FAZE stand-in for trying the Burp extension end to end.

Runs two loopback-only servers:

* FAZE API (default http://127.0.0.1:8090): the real Finder-host `burp_capture` code
  (`BurpGetSession`, `BurpUploadTraffic`, `BurpGetBatchStatus`) behind a tiny Gateway
  emulation. Database, S3 and locks are replaced by in-memory stores, so nothing leaves this
  machine. Open http://127.0.0.1:8090/_local/ to see what was stored.
* Demo target (default http://127.0.0.1:8081): a synthetic web app to browse through Burp.

Credentials are generated per run and printed at start-up. All data is synthetic.

    python tools/local-dev/local_faze.py --finder-host ..\\Finder-host
"""

import argparse
import base64
import hashlib
import html
import json
import os
import secrets
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

# Same offline stubs as burp_capture/tests/conftest.py, forced so no real value is picked up.
# Even if something unpatched tried AWS, it would only get unusable credentials.
for _k, _v in {
    "SERVER_HOST": "staging1",
    "PC_LOCAL": "1",
    "UNITTEST": "1",
    "AWS_KEY": "AKIAFAKE",
    "AWS_SECRET": "fakesecret",
    "AWS_ACCESS_KEY_ID": "local-dev-not-a-key",
    "AWS_SECRET_ACCESS_KEY": "local-dev-not-a-secret",
    "AWS_SESSION_TOKEN": "",
    "AWS_EC2_METADATA_DISABLED": "true",
    "BURP_CAPTURE_FORMS_BRIDGE": "",
}.items():
    os.environ[_k] = _v

OK, ERR, ACCESS_ERR, EXIST_ERR = 0, 1, 4, 3


class Store:
    """In-memory tenant DB + S3 + locks. One tenant, one user, one ART."""

    def __init__(self, client_token, art_uuid, role, target_port):
        self.lock_ = threading.RLock()
        self.client_token = client_token
        self.art = {"id": 8, "uuid": art_uuid, "name": "Local demo ART",
                    "exclude": json.dumps(["/logout", "*.png"])}
        self.role = role
        self.assets = [
            {"id": 101, "asset": "localhost", "protocol": "http", "type": "web", "token": "tok-local-demo"},
            {"id": 102, "asset": "127.0.0.0/30", "protocol": "", "type": "infra", "token": "tok-net"},
            {"id": 103, "asset": "*.wildcard.example", "protocol": "https", "type": "web", "token": "tok-wild"},
            {"id": 104, "asset": "github.com/acme/app", "protocol": "", "type": "code", "token": "tok-code"},
        ]
        self.auth_failures = []
        self.usage = []
        self.records = {}
        self.batches = {}
        self.objects = {}
        self.locks = {}
        self.calls = []

    # --- functions patched into burp_capture.module -------------------------------------
    def live_token_by_db_token(self, db):
        return OK, self.client_token

    def query_get_art_by_uuid(self, db, art_uuid):
        return (OK, dict(self.art)) if art_uuid == self.art["uuid"] else (EXIST_ERR, "Not exist")

    def require_art_member(self, db, user_id, art_id):
        return OK, ""

    def require_art_editor(self, db, user_id, art_id):
        return (OK, "") if self.role == "editor" else (ACCESS_ERR, "Access Denied")

    def query_count_auth_failures(self, db, user_id, window):
        with self.lock_:
            cutoff = time.time() - window
            return OK, sum(1 for t in self.auth_failures if t >= cutoff)

    def query_insert_auth_failure(self, db, user_id):
        with self.lock_:
            self.auth_failures.append(time.time())
        return OK, ""

    def query_get_scope_assets(self, db, art_id):
        return OK, [dict(a) for a in self.assets]

    def query_recent_upload_usage(self, db, user_id, window):
        with self.lock_:
            cutoff = time.time() - window
            rows = [s for t, s in self.usage if t >= cutoff]
            return OK, (len(rows), sum(rows))

    def query_record_upload_usage(self, db, user_id, size):
        with self.lock_:
            self.usage.append((time.time(), int(size)))
        return OK, ""

    def query_get_record_hashes(self, db, art_id, ids):
        with self.lock_:
            return OK, {i: self.records[i]["sha256"] for i in ids if i in self.records}

    def query_save_records(self, db, art_id, batch_id, rows):
        collided = {}
        with self.lock_:
            for r in rows:
                if r["capture_id"] in self.records:
                    collided[r["capture_id"]] = self.records[r["capture_id"]]["sha256"]
                else:
                    self.records[r["capture_id"]] = dict(r, batch_id=batch_id, created=time.strftime("%H:%M:%S"))
        return OK, collided

    def query_save_batch_statuses(self, db, art_id, user_id, batch_id, statuses):
        with self.lock_:
            merged = json.loads(self.batches.get(batch_id, {}).get("statuses", "{}"))
            merged.update(statuses)
            self.batches[batch_id] = {"statuses": json.dumps(merged), "updated": time.strftime("%H:%M:%S")}
        return OK, ""

    def query_get_batch(self, db, art_id, batch_id):
        with self.lock_:
            return (OK, dict(self.batches[batch_id])) if batch_id in self.batches else (EXIST_ERR, "Not exist")

    def query_mark_bridged(self, db, art_id, bridged):
        return OK, ""

    def query_existing_bridge_keys(self, db, token, keys):
        return OK, set()

    def query_count_bridged_today(self, db, token):
        return OK, 0

    def query_delete_art_burp_capture(self, db, art_id):
        return OK, ""

    def query_purge_expired(self, db, days):
        return OK, ""

    def uploads_file(self, db, name, data, burp=False):
        with self.lock_:
            self.objects[name] = data
        return True

    def delete_prefix_s3_data(self, db, prefix, label):
        return None

    def lock(self, db, name, ttl=60, timeout=5, **_):
        with self.lock_:
            now = time.time()
            if self.locks.get(name, 0) > now:
                return ERR
            self.locks[name] = now + ttl
            return OK

    def unlock(self, db, name, **_):
        with self.lock_:
            self.locks.pop(name, None)
        return True


PATCHED = [
    "live_token_by_db_token", "query_get_art_by_uuid", "require_art_member", "require_art_editor",
    "query_count_auth_failures", "query_insert_auth_failure", "query_get_scope_assets",
    "query_recent_upload_usage", "query_record_upload_usage", "query_get_record_hashes",
    "query_save_records", "query_save_batch_statuses", "query_get_batch", "query_mark_bridged",
    "query_existing_bridge_keys", "query_count_bridged_today", "query_delete_art_burp_capture",
    "query_purge_expired", "uploads_file", "delete_prefix_s3_data", "lock", "unlock",
]


def load_backend(finder_host, store):
    sys.path.insert(0, str(finder_host))
    import burp_capture.module as m  # noqa: E402  (needs sys.path first)

    for name in PATCHED:
        setattr(m, name, getattr(store, name))
    external = ("aws_manager", "burp_capture.query", "clients.query", "locks.module", "art_users.permissions")
    leftovers = [n for n, v in vars(m).items()
                 if callable(v) and getattr(v, "__module__", "") in external]
    if leftovers:
        raise SystemExit(f"refusing to start: unpatched backend functions {leftovers}")
    import burp_capture.api as api  # noqa: E402
    return api


def build_api_app(api, store, api_key):
    from flask import Flask, Response, request

    app = Flask("local-faze")
    app.config["MAX_CONTENT_LENGTH"] = int(1.5 * 1024 * 1024)
    handlers = {
        "BurpGetSession": api.api_burp_get_session,
        "BurpUploadTraffic": api.api_burp_upload_traffic,
        "BurpGetBatchStatus": api.api_burp_get_batch_status,
    }

    def envelope(code, fn, data):
        return Response(json.dumps({"Error": code, "Function": fn, "Data": data}), mimetype="application/json")

    @app.post("/<fn>")
    def gateway(fn):
        handler = handlers.get(fn)
        key = request.headers.get("apikey", "")
        ok_key = secrets.compare_digest(key.encode(), api_key.encode())
        store.calls.append((time.strftime("%H:%M:%S"), fn, "ok-key" if ok_key else "bad-key"))
        if handler is None:
            return envelope(ERR, fn, "Unknown function")
        if not ok_key:
            return envelope(ACCESS_ERR, fn, "Access Denied")
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return envelope(ERR, fn, "Invalid input")
        # Same flattening as the public Gateway (request.form = MultiDict(form_data)).
        data = {}
        for k, v in body.items():
            if isinstance(v, dict):
                v = next(iter(v), "")
            elif isinstance(v, list):
                v = v[0] if v else ""
            data[k] = v if isinstance(v, str) else json.dumps(v) if not isinstance(v, (int, float)) else str(v)
        data["user_id"] = "1"
        return handler("tenant_local_demo", data)

    @app.get("/_local/")
    def viewer():
        # Stored traffic is shown only to whoever knows this run's key (any local process can reach loopback).
        if not secrets.compare_digest(request.args.get("k", "").encode(), api_key.encode()):
            return Response("Forbidden: open the URL printed at start-up (it carries ?k=<api key>).", status=403)
        with store.lock_:
            records = list(store.records.values())[::-1]
            objects = dict(store.objects)
            batches = dict(store.batches)
            calls = store.calls[-30:][::-1]
            failures = len(store.auth_failures)
        stored = {}
        for body in objects.values():
            for line in body.splitlines():
                if line.strip():
                    rec = json.loads(line)
                    stored[rec["capture_id"]] = rec
        out = ["<!doctype html><meta charset=utf-8><meta http-equiv=refresh content=5>",
               "<title>Local FAZE</title><style>body{font:13px system-ui;margin:20px;background:#0f172a;color:#e2e8f0}"
               "pre{background:#1e293b;padding:8px;white-space:pre-wrap;word-break:break-all;max-height:260px;overflow:auto}"
               "td,th{padding:4px 8px;border-bottom:1px solid #334155;text-align:left;vertical-align:top}"
               "table{border-collapse:collapse}h2{margin-top:28px}details{margin:6px 0}</style>",
               f"<h1>Local FAZE (synthetic)</h1><p>{len(records)} records, {len(objects)} S3 objects, "
               f"{len(batches)} batches, {failures} auth failures. Auto-refresh 5 s.</p>",
               "<h2>Recent API calls</h2><table><tr><th>time</th><th>function</th><th>api key</th></tr>"]
        out += [f"<tr><td>{t}</td><td>{html.escape(f)}</td><td>{k}</td></tr>" for t, f, k in calls]
        out.append("</table><h2>Stored records (what FAZE keeps, after server-side redaction)</h2>")
        for r in records[:100]:
            rec = stored.get(r["capture_id"], {})
            req = base64.b64decode(rec.get("request_b64", "") or b"").decode("utf-8", "replace")
            resp = base64.b64decode(rec.get("response_b64", "") or b"").decode("utf-8", "replace")
            out.append(f"<details><summary>{r['created']} &nbsp; <b>{html.escape(rec.get('source', ''))}</b> "
                       f"{html.escape(rec.get('method', ''))} {html.escape(rec.get('url', ''))} &rarr; "
                       f"{html.escape(str(rec.get('status_code', '')))} &nbsp; <small>asset {r['asset_id']}, "
                       f"s3 {html.escape(r.get('s3_key') or '')}</small></summary>"
                       f"<pre>{html.escape(req)}</pre><pre>{html.escape(resp[:4000])}</pre></details>")
        out.append("<h2>Batches</h2><table><tr><th>batch</th><th>updated</th><th>statuses</th></tr>")
        for bid, b in list(batches.items())[::-1][:50]:
            counts = {}
            for s in json.loads(b["statuses"]).values():
                key = s["status"] + (":" + s["reason"] if s.get("reason") else "")
                counts[key] = counts.get(key, 0) + 1
            out.append(f"<tr><td>{html.escape(bid)}</td><td>{b['updated']}</td><td>{html.escape(str(counts))}</td></tr>")
        out.append("</table>")
        return Response("".join(out), mimetype="text/html")

    return app


class DemoTarget(BaseHTTPRequestHandler):
    """Synthetic app. Sets cookies and echoes tokens so redaction is visible."""

    server_version = "DemoTarget/1.0"

    def _send(self, code, body, ctype="text/html; charset=utf-8", extra=()):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/":
            self._send(200, "<h1>Demo target</h1><ul>"
                            "<li><a href='/api/users?id=1&token=demo-secret-token&page=2'>/api/users (token in query)</a></li>"
                            "<li><a href='/api/orders/7'>/api/orders/7</a></li>"
                            "<li><a href='/static/app.js'>/static/app.js</a></li>"
                            "<li><a href='/logo.png'>/logo.png (excluded *.png)</a></li>"
                            "<li><a href='/logout'>/logout (excluded)</a></li>"
                            "<li><form method=post action='/login'><input name=user value=alice>"
                            "<input name=password type=password value=hunter2><button>POST /login</button></form></li>"
                            "</ul>",
                       extra=[("Set-Cookie", "session=demo-session-cookie; HttpOnly")])
        elif path.startswith("/api/users"):
            self._send(200, json.dumps({"id": 1, "name": "Alice Example", "email": "alice@example.test"}),
                       "application/json", [("Set-Cookie", "session=rotated-demo-cookie")])
        elif path.startswith("/api/orders/"):
            self._send(200, json.dumps({"order": path.rsplit("/", 1)[-1], "total": 42.5}), "application/json")
        elif path == "/static/app.js":
            self._send(200, "console.log('demo');", "application/javascript")
        elif path == "/logout":
            self._send(200, "<p>Logged out (this request is excluded from capture)</p>")
        else:
            self._send(404, "<p>Not found</p>")

    def do_POST(self):
        length = min(int(self.headers.get("Content-Length") or 0), 65536)
        self.rfile.read(length)
        self._send(200, json.dumps({"ok": True, "user": "alice"}), "application/json",
                   [("Set-Cookie", "session=after-login-cookie")])

    def log_message(self, fmt, *args):
        pass


def main():
    repo = Path(__file__).resolve().parents[2]
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--finder-host", default=str(repo.parent / "Finder-host"))
    p.add_argument("--api-port", type=int, default=8090)
    p.add_argument("--target-port", type=int, default=8081)
    p.add_argument("--viewer", action="store_true", help="log in as an ART viewer (read-only)")
    args = p.parse_args()

    finder_host = Path(args.finder_host).resolve()
    if not (finder_host / "burp_capture" / "module.py").exists():
        raise SystemExit(f"burp_capture not found under {finder_host}")

    api_key = "local-" + secrets.token_urlsafe(18)
    client_token = "localdemo"
    art_uuid = str(uuid.uuid4())
    store = Store(client_token, art_uuid, "viewer" if args.viewer else "editor", args.target_port)
    api = load_backend(finder_host, store)
    app = build_api_app(api, store, api_key)

    port2 = args.target_port + 1
    listeners = [("127.0.0.1", args.target_port), ("127.0.0.1", port2), ("127.0.0.5", args.target_port)]
    for address in listeners:
        target = ThreadingHTTPServer(address, DemoTarget)
        threading.Thread(target=target.serve_forever, daemon=True).start()

    fingerprint = hashlib.sha256(api_key.encode()).hexdigest()[:8]
    print("=" * 72)
    print(" Local FAZE is running (offline, synthetic, loopback only)")
    print(f"   FAZE API URL : http://127.0.0.1:{args.api_port}")
    print(f"   API key      : {api_key}")
    print(f"   Client token : {client_token}")
    print(f"   ART UUID     : {art_uuid}")
    print(f"   Role         : {store.role}")
    print(f"   In scope     : http://localhost:{args.target_port}/    (asset 101, domain)")
    print(f"                  http://localhost:{port2}/    (asset 101, any port)")
    print(f"                  http://127.0.0.1:{args.target_port}/    (asset 102, CIDR 127.0.0.0/30)")
    print(f"   Out of scope : http://127.0.0.5:{args.target_port}/    (outside the CIDR)")
    print("   Never listed : asset 104 (type code)")
    print(f"   Stored data  : http://127.0.0.1:{args.api_port}/_local/?k={api_key}")
    print(f"   (throwaway credentials for this run only, key fingerprint {fingerprint})")
    print("=" * 72, flush=True)
    app.run(host="127.0.0.1", port=args.api_port, debug=False, use_reloader=False, threaded=True)


if __name__ == "__main__":
    main()
