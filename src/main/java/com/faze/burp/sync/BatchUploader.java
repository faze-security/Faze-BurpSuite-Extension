package com.faze.burp.sync;

import com.faze.burp.api.ApiResponse;
import com.faze.burp.api.GatewayTransport;
import com.faze.burp.auth.SessionManager;
import com.faze.burp.capture.CaptureRecord;
import com.faze.burp.capture.ContentDeduper;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonPrimitive;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Single upload worker. Takes batches from the queue, paces them with a token bucket and keeps the
 * same {@code batch_id} across transport retries so the server can de-duplicate. Records that go
 * back to the queue are re-sent in a new batch; {@code capture_id} is what the server uses to
 * recognise them as duplicates. Only records the server acknowledged as accepted/duplicate/rejected
 * leave the pipeline; {@code retryable} ones go back.
 *
 * <p>Every batch belongs to one session generation. Records captured in an earlier session, or
 * still in flight when the user logged out or switched ART, are dropped instead of being uploaded
 * with the new credentials.
 */
public final class BatchUploader implements Runnable {

    public static final int SCHEMA_VERSION = 1;
    public static final long MAX_PAUSE_MILLIS = 300_000;
    static final long SLEEP_SLICE_MILLIS = 500;
    private static final int TRANSPORT_ATTEMPTS = 3;
    private static final long IDLE_POLL_MILLIS = 1_000;

    public interface Sleeper {
        void sleep(long millis) throws InterruptedException;
    }

    /** What the worker should do after one batch. */
    public record Outcome(List<CaptureRecord> retry, long pauseMillis, boolean accessLost) {
    }

    private final CaptureQueue queue;
    private final SessionManager sessions;
    private final TrafficLog log;
    private final RetryPolicy retry;
    private final TokenBucket bucket;
    private final Sleeper sleeper;
    private final ContentDeduper deduper;
    /** Only touched by the worker thread. Bounded because dropped records never report back. */
    private final Map<String, Integer> attempts = new LinkedHashMap<>(256, 0.75f, false) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, Integer> eldest) {
            return size() > 4096;
        }
    };
    private volatile boolean running = true;

    public BatchUploader(CaptureQueue queue, SessionManager sessions, TrafficLog log, RetryPolicy retry,
                         TokenBucket bucket, Sleeper sleeper) {
        this(queue, sessions, log, retry, bucket, sleeper, null);
    }

    public BatchUploader(CaptureQueue queue, SessionManager sessions, TrafficLog log, RetryPolicy retry,
                         TokenBucket bucket, Sleeper sleeper, ContentDeduper deduper) {
        this.queue = queue;
        this.sessions = sessions;
        this.log = log;
        this.retry = retry;
        this.bucket = bucket;
        this.sleeper = sleeper;
        this.deduper = deduper;
    }

    public void stop() {
        running = false;
    }

    @Override
    public void run() {
        while (running && !Thread.currentThread().isInterrupted()) {
            try {
                step();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            } catch (RuntimeException e) {
                try {
                    sleeper.sleep(IDLE_POLL_MILLIS);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    return;
                }
            }
        }
    }

    /** One iteration of the worker loop. Package-visible for tests. */
    void step() throws InterruptedException {
        SessionManager.Snapshot s = sessions.snapshot();
        if (s.transport() == null || s.session() == null || !s.canIngest()) {
            pause(IDLE_POLL_MILLIS, s.generation());
            return;
        }
        long wait = bucket.tryAcquire(System.nanoTime());
        if (wait > 0) {
            pause(Math.max(1, wait / 1_000_000), s.generation());
            return;
        }
        List<CaptureRecord> batch = currentOnly(
                queue.takeBatch(s.session().maxRecords(), s.session().maxBatchBytes(), IDLE_POLL_MILLIS),
                s.generation());
        if (batch.isEmpty()) {
            return;
        }
        Outcome outcome;
        try {
            outcome = process(batch, s.transport());
        } catch (RuntimeException e) {
            List<CaptureRecord> again = countAttempts(batch);
            for (CaptureRecord r : again) {
                mark(r, TrafficLog.Outcome.RETRYING, "internal error: " + e.getClass().getSimpleName());
            }
            outcome = new Outcome(again, retry.delayMillis(1), false);
        }
        if (outcome.accessLost()) {
            if (sessions.logoutIfCurrent(s.generation(), "Access was revoked. Log in again.")) {
                queue.clear();
            }
            return;
        }
        List<CaptureRecord> again = currentOnly(outcome.retry(), sessions.generation());
        for (CaptureRecord r : queue.requeueFront(again)) {
            if (deduper != null) {
                deduper.forget(r.generation(), r);
            }
            finish(r, TrafficLog.Outcome.DROPPED, "queue full");
        }
        pause(outcome.pauseMillis(), s.generation());
    }

    /** Sleeps in short slices so stop(), logout and re-login are noticed quickly. */
    private void pause(long millis, long generation) throws InterruptedException {
        long left = Math.min(Math.max(0, millis), MAX_PAUSE_MILLIS);
        while (left > 0 && running && sessions.generation() == generation) {
            long slice = Math.min(SLEEP_SLICE_MILLIS, left);
            sleeper.sleep(slice);
            left -= slice;
        }
    }

    private List<CaptureRecord> currentOnly(List<CaptureRecord> records, long generation) {
        List<CaptureRecord> keep = new ArrayList<>(records.size());
        for (CaptureRecord r : records) {
            if (r.generation() == generation) {
                keep.add(r);
            } else {
                attempts.remove(r.captureId());
            }
        }
        return keep;
    }

    /** One batch end to end. Package-visible for tests. */
    Outcome process(List<CaptureRecord> batch, GatewayTransport transport) throws InterruptedException {
        String batchId = UUID.randomUUID().toString();
        JsonObject body = new JsonObject();
        // The Gateway flattens nested form values, so the batch travels as a JSON string.
        body.addProperty("batch", toJson(batchId, batch).toString());
        for (int attempt = 0; attempt < TRANSPORT_ATTEMPTS; attempt++) {
            ApiResponse response;
            try {
                response = attempt == 0 ? transport.call("BurpUploadTraffic", body) : statusOrRetry(batchId, body, transport);
            } catch (GatewayTransport.TransportException e) {
                if (!e.retryable()) {
                    markAll(batch, TrafficLog.Outcome.REJECTED, "FAZE refused the upload: " + e.getMessage());
                    return new Outcome(List.of(), 0, false);
                }
                sleeper.sleep(retry.delayMillis(attempt));
                continue;
            }
            return handle(batch, response);
        }
        markAll(batch, TrafficLog.Outcome.RETRYING, "network");
        return new Outcome(countAttempts(batch), retry.delayMillis(TRANSPORT_ATTEMPTS), false);
    }

    /** After a failed send, ask whether the batch was committed before re-sending it. */
    private ApiResponse statusOrRetry(String batchId, JsonObject body, GatewayTransport transport)
            throws GatewayTransport.TransportException {
        JsonObject q = new JsonObject();
        q.addProperty("batch_id", batchId);
        ApiResponse status = transport.call("BurpGetBatchStatus", q);
        if (status.ok() && status.data().isJsonObject()
                && status.data().getAsJsonObject().get("known") instanceof JsonPrimitive known
                && known.isBoolean() && known.getAsBoolean()) {
            return status;
        }
        return transport.call("BurpUploadTraffic", body);
    }

    private Outcome handle(List<CaptureRecord> batch, ApiResponse response) {
        if (response.error() == ApiResponse.ACCESS_ERR) {
            markAll(batch, TrafficLog.Outcome.DROPPED, "access denied");
            return new Outcome(List.of(), 0, true);
        }
        if (response.error() == ApiResponse.LIMIT_ERR) {
            markAll(batch, TrafficLog.Outcome.RETRYING, "rate limited");
            return new Outcome(batch, Math.min(MAX_PAUSE_MILLIS, response.retryAfterSeconds(5) * 1000), false);
        }
        if (!response.ok()) {
            markAll(batch, TrafficLog.Outcome.REJECTED, "batch refused: " + response.message());
            return new Outcome(List.of(), 0, false);
        }
        Map<String, JsonObject> statuses = recordStatuses(response.data());
        List<CaptureRecord> again = new ArrayList<>();
        for (CaptureRecord r : batch) {
            JsonObject s = statuses.get(r.captureId());
            switch (text(s, "status")) {
                case "accepted" -> finish(r, TrafficLog.Outcome.ACCEPTED, "");
                case "duplicate" -> finish(r, TrafficLog.Outcome.DUPLICATE, "already stored");
                case "rejected" -> finish(r, TrafficLog.Outcome.REJECTED, text(s, "reason"));
                default -> again.add(r);
            }
        }
        List<CaptureRecord> retryable = countAttempts(again);
        for (CaptureRecord r : retryable) {
            mark(r, TrafficLog.Outcome.RETRYING, "server busy");
        }
        return new Outcome(retryable, retryable.isEmpty() ? 0 : retry.delayMillis(1), false);
    }

    /** Malformed entries are ignored, which leaves their records retryable. */
    private static Map<String, JsonObject> recordStatuses(JsonElement data) {
        Map<String, JsonObject> statuses = new HashMap<>();
        if (data.isJsonObject() && data.getAsJsonObject().get("records") instanceof JsonArray records) {
            for (JsonElement e : records) {
                if (e instanceof JsonObject s && s.get("capture_id") instanceof JsonPrimitive id) {
                    statuses.put(id.getAsString(), s);
                }
            }
        }
        return statuses;
    }

    private static String text(JsonObject o, String key) {
        return o != null && o.get(key) instanceof JsonPrimitive p ? p.getAsString() : "";
    }

    /** Drops records that already used all attempts. */
    private List<CaptureRecord> countAttempts(List<CaptureRecord> records) {
        List<CaptureRecord> keep = new ArrayList<>();
        for (CaptureRecord r : records) {
            int n = attempts.merge(r.captureId(), 1, Integer::sum);
            if (n >= RetryPolicy.MAX_RECORD_ATTEMPTS) {
                finish(r, TrafficLog.Outcome.DROPPED, "gave up after " + n + " attempts");
            } else {
                keep.add(r);
            }
        }
        return keep;
    }

    private void finish(CaptureRecord r, TrafficLog.Outcome outcome, String detail) {
        attempts.remove(r.captureId());
        mark(r, outcome, detail);
    }

    private void markAll(List<CaptureRecord> batch, TrafficLog.Outcome outcome, String detail) {
        for (CaptureRecord r : batch) {
            if (outcome != TrafficLog.Outcome.RETRYING) {
                attempts.remove(r.captureId());
            }
            mark(r, outcome, detail);
        }
    }

    private void mark(CaptureRecord r, TrafficLog.Outcome outcome, String detail) {
        log.add(new TrafficLog.Entry(Instant.now(), r.source(), r.method(), r.url(), r.statusCode(), outcome, detail));
    }

    static JsonObject toJson(String batchId, List<CaptureRecord> batch) {
        Base64.Encoder b64 = Base64.getEncoder();
        JsonArray records = new JsonArray();
        for (CaptureRecord r : batch) {
            JsonObject o = new JsonObject();
            o.addProperty("capture_id", r.captureId());
            o.addProperty("source", r.source());
            o.addProperty("method", r.method());
            o.addProperty("url", r.url());
            o.addProperty("status_code", r.statusCode());
            o.addProperty("request_b64", b64.encodeToString(r.request()));
            o.addProperty("response_b64", b64.encodeToString(r.response()));
            o.addProperty("request_truncated", r.requestTruncated());
            o.addProperty("response_truncated", r.responseTruncated());
            o.addProperty("captured_at", r.capturedAt().toString());
            records.add(o);
        }
        JsonObject batchJson = new JsonObject();
        batchJson.addProperty("schema_version", SCHEMA_VERSION);
        batchJson.addProperty("batch_id", batchId);
        batchJson.add("records", records);
        return batchJson;
    }
}
