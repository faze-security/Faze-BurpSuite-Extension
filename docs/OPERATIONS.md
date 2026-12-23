# Operations and rollout

Nothing here has been run against staging or production. Each step needs approval.

## Deploy order (Finder-host)

1. **Migration first:** `alembic upgrade head` applies `0020_create_burp_capture_tables` (four new tables: records, batches, auth failures, usage; idempotent, no changes to existing tables). Code that calls `BurpUploadTraffic` fails with `DB_ERR` if the tables are missing. If an earlier draft of `0020` was ever applied to a test database, downgrade and re-apply it: the id columns are now `ascii_bin` and the usage table is new.
2. Deploy the Gateway code from `feature/burp-capture`.
3. Optionally gate the pilot with `resurse_blocker` rows for `BurpGetSession`, `BurpUploadTraffic` and `BurpGetBatchStatus` so only selected tenants can call them.
4. Keep `BURP_CAPTURE_FORMS_BRIDGE` unset (off) until the scanner side is reviewed (see Known issues).

## Request size

The Gateway enforces a 1 MiB body for `BurpUploadTraffic`. Make sure nginx/ALB `client_max_body_size` is at least 1.5 MiB on the public API host, otherwise large batches fail before Flask sees them (the extension treats that as retryable and caps itself at 512 KiB).

## S3 lifecycle

- New buckets get the `Delete after 30 days burp_capture` rule automatically (`aws_manager.create_bucket_s3` / `select_aws_s3_bucket`).
- Existing buckets need the backfill script. **Staging first, approval required:**

  ```bash
  python scripts/add_burp_capture_lifecycle.py --dry-run
  python scripts/add_burp_capture_lifecycle.py --bucket <one-staging-bucket>
  python scripts/add_burp_capture_lifecycle.py
  ```

  The script is idempotent, keeps existing rules, uses `Filter` syntax when the bucket already does (S3 rejects mixing `Prefix` and `Filter`), and talks to each bucket through a client in that bucket's own region.

## Retention jobs

- Record and batch rows older than 30 days, and auth-failure and usage rows older than one day, are purged by the schema loop (`burp_capture_retention`). It runs in the all-tenants block next to `delete_old_scams` (once per 150 loop iterations), so tenants with no recent activity are purged too, and is guarded by a tenant lock.
- ART deletion starts a background thread that deletes `burp_capture/{art_id}/` (all versions) and the rows, waits 10 minutes (the batch-lock lifetime) and sweeps again for uploads that were in flight. A restart during the wait skips the second sweep; the 30-day rules remove those leftovers.

## Extension

- Minimum: Burp Suite with Montoya API 2026.7 and Java 21 runtime (current Burp bundles a newer JRE).
- First install: give the user the JAR from the latest [GitHub release](https://github.com/faze-security/Faze-BurpSuite-Extension/releases/latest). Installed copies update themselves. Builds made before the published 1.0.0, including the withdrawn 1.0.1 and 1.0.2, have to be replaced by hand once.
- Release: push a tag `v<version>` on `master`. `.github/workflows/release.yml` builds, signs and publishes it, and every production install downloads it within about six hours of Burp running. `v<version>-staging.<n>` and `v<version>-dev.<n>` release to the test channels only. To undo a release, publish a higher version with the fix.
- Signing key: Ed25519, private half in the Actions secret `FAZE_UPDATE_SIGNING_KEY`, public half in `SignedRelease.java`. Keep an offline copy. If it is lost, installed copies can no longer be updated and every user has to install a JAR with a new key by hand. If it leaks, do the same at once.
- The production JAR always uses `https://api.faze.security` and shows no URL field, and so does a staging JAR. Only a dev JAR lets the login form edit the URL; it is for local testing. Local builds (no tag) never update themselves.

## Monitoring

- `burp_capture_auth_failures` growth per user indicates guessing or a misconfigured client.
- `burp_capture_usage` shows upload volume per user over the last day.
- `burp_capture_batches` rows with retryable statuses indicate S3 or DB trouble.

## Known issues found during this work (not changed)

- Existing lifecycle rules in `aws_manager.py` use a leading `/` in `Prefix`, so they probably match nothing. Separate ticket.
- The scanner interception consumer lists only the first 1000 S3 objects, decodes requests as UTF-8 and copies all headers into Forms. The Forms bridge works around this (one object per request shape, UTF-8 only, daily cap) but the consumer should be fixed before enabling the bridge widely.
- `tests/test_aws_manager_s3_crypto.py` fails depending on import order; this happens on the base branch too and is unrelated.
