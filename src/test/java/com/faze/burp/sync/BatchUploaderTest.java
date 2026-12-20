package com.faze.burp.sync;

import com.faze.burp.api.ApiResponse;
import com.faze.burp.api.GatewayTransport;
import com.faze.burp.auth.LoginBackoff;
import com.faze.burp.auth.SessionManager;
import com.faze.burp.capture.CaptureRecord;
import com.faze.burp.capture.MemoryBudget;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class BatchUploaderTest {

    /** Scripted transport: each call pops the next reply (an ApiResponse or a TransportException). */
    static final class Script implements GatewayTransport {
        final Deque<Object> replies = new ArrayDeque<>();
        final List<String> functions = new ArrayList<>();
        final List<JsonObject> bodies = new ArrayList<>();

        @Override
        public ApiResponse call(String function, JsonObject body) throws TransportException {
            functions.add(function);
            bodies.add(body);
            Object next = replies.removeFirst();
            if (next instanceof TransportException e) {
                throw e;
            }
            if (next instanceof RuntimeException e) {
                throw e;
            }
            return (ApiResponse) next;
        }
    }

    Script transport;
    TrafficLog log;
    BatchUploader uploader;
    List<Long> sleeps;
    CaptureQueue queue;
    SessionManager sessions;
    BatchUploader.Sleeper sleeper;

    @BeforeEach
    void setUp() {
        transport = new Script();
        log = new TrafficLog();
        sleeps = new ArrayList<>();
        sleeper = sleeps::add;
        queue = new CaptureQueue(new MemoryBudget(MemoryBudget.DEFAULT_LIMIT));
        sessions = new SessionManager(new LoginBackoff(Clock.systemUTC()));
        uploader = new BatchUploader(queue, sessions, log, new RetryPolicy(() -> 0.5),
                new TokenBucket(1000, 1000, System.nanoTime()), millis -> sleeper.sleep(millis));
    }

    static CaptureRecord rec(String id) {
        return rec(id, 0);
    }

    static CaptureRecord rec(String id, long generation) {
        return new CaptureRecord(id, "PROXY", "GET", "https://a.example.com/" + id, 200,
                "GET / HTTP/1.1\r\n\r\n".getBytes(), "HTTP/1.1 200 OK\r\n\r\n".getBytes(), false, false,
                Instant.parse("2026-12-20T12:00:00Z"), 1, "a.example.com", generation);
    }

    static JsonObject sentBatch(JsonObject body) {
        return JsonParser.parseString(body.get("batch").getAsString()).getAsJsonObject();
    }

    /** Logs in with the editor fixture; uploads afterwards are answered from {@link #transport}. */
    long connect() throws Exception {
        Path file = Path.of(System.getProperty("contracts.dir", "contracts"), "fixtures", "session_editor.json");
        JsonObject data = JsonParser.parseString(Files.readString(file, StandardCharsets.UTF_8))
                .getAsJsonObject().getAsJsonObject("Data");
        boolean[] loggedIn = {false};
        sessions.login((f, b) -> {
            if (!loggedIn[0]) {
                loggedIn[0] = true;
                return new ApiResponse(ApiResponse.OK, "BurpGetSession", data);
            }
            return transport.call(f, b);
        });
        assertTrue(sessions.canIngest());
        return sessions.generation();
    }

    @Test
    void batchTravelsAsJsonStringBecauseGatewayFlattensForms() throws Exception {
        transport.replies.add(ok("cap-a", "accepted"));
        uploader.process(List.of(rec("cap-a")), transport);
        assertTrue(transport.bodies.get(0).get("batch").isJsonPrimitive());
    }

    @Test
    void malformedResponsesLeaveRecordsRetryable() throws Exception {
        for (String data : List.of("{\"records\": 5}", "{\"records\": [1, null, {\"capture_id\": {}}]}",
                "{\"records\": [{\"capture_id\": \"a\", \"status\": {}}]}", "[]", "\"ok\"")) {
            transport.replies.add(new ApiResponse(ApiResponse.OK, "BurpUploadTraffic", JsonParser.parseString(data)));
            BatchUploader.Outcome out = uploader.process(List.of(rec("a" + data.hashCode())), transport);
            assertEquals(1, out.retry().size(), data);
        }
    }

    @Test
    void nonBooleanKnownIsTreatedAsUnknown() throws Exception {
        transport.replies.add(new GatewayTransport.TransportException("timeout"));
        transport.replies.add(new ApiResponse(ApiResponse.OK, "BurpGetBatchStatus", JsonParser.parseString("{\"known\": \"yes\"}")));
        transport.replies.add(ok("a", "accepted"));
        uploader.process(List.of(rec("a")), transport);
        assertEquals(List.of("BurpUploadTraffic", "BurpGetBatchStatus", "BurpUploadTraffic"), transport.functions);
    }

    @Test
    void hugeRetryAfterIsCapped() throws Exception {
        transport.replies.add(new ApiResponse(ApiResponse.LIMIT_ERR, "BurpUploadTraffic",
                JsonParser.parseString("{\"retry_after\": 9223372036854775807}")));
        BatchUploader.Outcome out = uploader.process(List.of(rec("a")), transport);
        assertEquals(BatchUploader.MAX_PAUSE_MILLIS, out.pauseMillis());
    }

    @Test
    void nonRetryableTransportErrorRejectsWithoutRetry() throws Exception {
        transport.replies.add(new GatewayTransport.TransportException("HTTP 404", false, null));
        BatchUploader.Outcome out = uploader.process(List.of(rec("a")), transport);
        assertTrue(out.retry().isEmpty());
        assertEquals(1, log.rejected());
        assertEquals(1, transport.functions.size());
        assertTrue(sleeps.isEmpty());
    }

    @Test
    void recordsFromAnotherSessionAreNeverUploaded() throws Exception {
        long gen = connect();
        queue.offer(rec("old", gen - 1));
        queue.offer(rec("new", gen));
        transport.replies.add(ok("new", "accepted"));
        uploader.step();
        assertEquals(1, transport.bodies.size());
        JsonArray sent = sentBatch(transport.bodies.get(0)).getAsJsonArray("records");
        assertEquals(1, sent.size());
        assertEquals("new", sent.get(0).getAsJsonObject().get("capture_id").getAsString());
    }

    @Test
    void accessLossLogsOutAndClearsOnlyTheCurrentSession() throws Exception {
        connect();
        queue.offer(rec("a", sessions.generation()));
        transport.replies.add(new ApiResponse(ApiResponse.ACCESS_ERR, "BurpUploadTraffic", JsonParser.parseString("\"Access Denied\"")));
        uploader.step();
        assertEquals(SessionManager.State.DISCONNECTED, sessions.status().state());
        assertEquals(0, queue.size());
    }

    @Test
    void retryPauseStopsWhenTheSessionChanges() throws Exception {
        connect();
        queue.offer(rec("a", sessions.generation()));
        transport.replies.add(new ApiResponse(ApiResponse.LIMIT_ERR, "BurpUploadTraffic",
                JsonParser.parseString("{\"retry_after\": 60}")));
        sleeper = millis -> {
            sleeps.add(millis);
            if (sleeps.size() == 2) {
                sessions.logout("bye");
            }
        };
        uploader.step();
        assertEquals(List.of(BatchUploader.SLEEP_SLICE_MILLIS, BatchUploader.SLEEP_SLICE_MILLIS), sleeps);
    }

    @Test
    void retryPauseIsSlicedAndRequeuesTheBatch() throws Exception {
        connect();
        queue.offer(rec("a", sessions.generation()));
        transport.replies.add(new ApiResponse(ApiResponse.LIMIT_ERR, "BurpUploadTraffic",
                JsonParser.parseString("{\"retry_after\": 2}")));
        uploader.step();
        assertEquals(4, sleeps.size());
        assertTrue(sleeps.stream().allMatch(s -> s <= BatchUploader.SLEEP_SLICE_MILLIS));
        assertEquals(1, queue.size());
    }

    @Test
    void unexpectedExceptionRequeuesTheBatch() throws Exception {
        connect();
        queue.offer(rec("a", sessions.generation()));
        transport.replies.add(new IllegalStateException("boom"));
        uploader.step();
        assertEquals(1, queue.size());
        assertEquals(SessionManager.State.CONNECTED, sessions.status().state());
    }

    static ApiResponse ok(String... idStatus) {
        JsonArray records = new JsonArray();
        for (int i = 0; i < idStatus.length; i += 2) {
            JsonObject r = new JsonObject();
            r.addProperty("capture_id", idStatus[i]);
            String[] parts = idStatus[i + 1].split(":");
            r.addProperty("status", parts[0]);
            if (parts.length > 1) {
                r.addProperty("reason", parts[1]);
            }
            records.add(r);
        }
        JsonObject data = new JsonObject();
        data.add("records", records);
        return new ApiResponse(ApiResponse.OK, "BurpUploadTraffic", data);
    }

    @Test
    void payloadMatchesUploadSchema() throws Exception {
        transport.replies.add(ok("cap-a", "accepted"));
        uploader.process(List.of(rec("cap-a")), transport);
        JsonObject batch = sentBatch(transport.bodies.get(0));
        assertEquals(1, batch.get("schema_version").getAsInt());
        assertTrue(batch.get("batch_id").getAsString().matches("[A-Za-z0-9_-]{8,64}"));
        JsonObject r = batch.getAsJsonArray("records").get(0).getAsJsonObject();
        for (String key : List.of("capture_id", "source", "method", "url", "status_code", "request_b64",
                "response_b64", "request_truncated", "response_truncated", "captured_at")) {
            assertTrue(r.has(key), key);
        }
        assertFalse(r.has("asset_id"), "the server derives the asset itself");
    }

    @Test
    void onlyRetryableRecordsComeBack() throws Exception {
        transport.replies.add(ok("a", "accepted", "b", "duplicate", "c", "rejected:out_of_scope", "d", "retryable"));
        BatchUploader.Outcome out = uploader.process(List.of(rec("a"), rec("b"), rec("c"), rec("d"), rec("e")), transport);
        assertEquals(List.of("d", "e"), out.retry().stream().map(CaptureRecord::captureId).toList());
        assertEquals(2, log.accepted());
        assertEquals(1, log.rejected());
        assertFalse(out.accessLost());
    }

    @Test
    void accessDeniedDropsBatchAndSignalsLogout() throws Exception {
        transport.replies.add(new ApiResponse(ApiResponse.ACCESS_ERR, "BurpUploadTraffic", JsonParser.parseString("\"Access Denied\"")));
        BatchUploader.Outcome out = uploader.process(List.of(rec("a")), transport);
        assertTrue(out.accessLost());
        assertTrue(out.retry().isEmpty());
    }

    @Test
    void rateLimitRequeuesAndHonoursRetryAfter() throws Exception {
        transport.replies.add(new ApiResponse(ApiResponse.LIMIT_ERR, "BurpUploadTraffic",
                JsonParser.parseString("{\"retry_after\": 7}")));
        BatchUploader.Outcome out = uploader.process(List.of(rec("a")), transport);
        assertEquals(1, out.retry().size());
        assertEquals(7000, out.pauseMillis());
    }

    @Test
    void networkFailureChecksBatchStatusAndKeepsBatchId() throws Exception {
        transport.replies.add(new GatewayTransport.TransportException("timeout"));
        JsonObject known = JsonParser.parseString("{\"known\": true, \"records\": [{\"capture_id\": \"a\", \"status\": \"accepted\"}]}")
                .getAsJsonObject();
        transport.replies.add(new ApiResponse(ApiResponse.OK, "BurpGetBatchStatus", known));
        BatchUploader.Outcome out = uploader.process(List.of(rec("a")), transport);
        assertEquals(List.of("BurpUploadTraffic", "BurpGetBatchStatus"), transport.functions);
        assertTrue(out.retry().isEmpty());
        assertEquals(1, log.accepted());
        String sentId = sentBatch(transport.bodies.get(0)).get("batch_id").getAsString();
        assertEquals(sentId, transport.bodies.get(1).get("batch_id").getAsString());
    }

    @Test
    void unknownBatchIsResentWithSameId() throws Exception {
        transport.replies.add(new GatewayTransport.TransportException("timeout"));
        transport.replies.add(new ApiResponse(ApiResponse.OK, "BurpGetBatchStatus", JsonParser.parseString("{\"known\": false}")));
        transport.replies.add(ok("a", "accepted"));
        uploader.process(List.of(rec("a")), transport);
        assertEquals(List.of("BurpUploadTraffic", "BurpGetBatchStatus", "BurpUploadTraffic"), transport.functions);
        assertEquals(transport.bodies.get(0).toString(), transport.bodies.get(2).toString());
    }

    @Test
    void repeatedNetworkFailureRetriesLaterThenGivesUp() throws Exception {
        for (int round = 0; round < RetryPolicy.MAX_RECORD_ATTEMPTS; round++) {
            for (int i = 0; i < 3; i++) {
                transport.replies.add(new GatewayTransport.TransportException("down"));
            }
            BatchUploader.Outcome out = uploader.process(List.of(rec("a")), transport);
            if (round < RetryPolicy.MAX_RECORD_ATTEMPTS - 1) {
                assertEquals(1, out.retry().size());
                assertTrue(out.pauseMillis() > 0);
            } else {
                assertTrue(out.retry().isEmpty());
                assertEquals(1, log.dropped());
            }
        }
    }

    @Test
    void retryDelaysAreCapped() {
        RetryPolicy p = new RetryPolicy(() -> 1.0);
        assertEquals(1000, p.delayMillis(0));
        assertEquals(RetryPolicy.CAP_MILLIS, p.delayMillis(30));
    }

    @Test
    void tokenBucketAllowsBurstThenPaces() {
        TokenBucket b = new TokenBucket(1, 2, 0);
        assertEquals(0, b.tryAcquire(0));
        assertEquals(0, b.tryAcquire(0));
        assertTrue(b.tryAcquire(0) > 0);
        assertEquals(0, b.tryAcquire(1_000_000_000L));
    }
}
