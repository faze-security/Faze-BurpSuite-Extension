package com.faze.burp.capture;

import burp.api.montoya.core.ToolType;
import com.faze.burp.scope.ScopeAsset;
import com.faze.burp.scope.ScopeMatcher;
import com.faze.burp.sync.CaptureQueue;
import com.faze.burp.sync.TrafficLog;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CaptureCoreTest {

    static final String IN = "https://app.example.com/api/users";
    static final byte[] REQ = "GET /api/users HTTP/1.1\r\nHost: app.example.com\r\nCookie: s=SECRET\r\n\r\n"
            .getBytes(StandardCharsets.ISO_8859_1);
    static final byte[] RESP = "HTTP/1.1 200 OK\r\nSet-Cookie: s=SECRET\r\n\r\n{}".getBytes(StandardCharsets.ISO_8859_1);

    MutableClock clock;
    MemoryBudget budget;
    CaptureQueue queue;
    PairingStore pairing;
    TrafficLog log;
    AtomicBoolean capturing;
    CaptureCore core;
    AtomicInteger copies;
    AtomicLong generation;
    AtomicInteger urlReads;

    @BeforeEach
    void setUp() {
        clock = new MutableClock(Instant.parse("2026-12-20T12:00:00Z"));
        budget = new MemoryBudget(MemoryBudget.DEFAULT_LIMIT);
        queue = new CaptureQueue(budget);
        pairing = new PairingStore(budget, clock);
        log = new TrafficLog();
        capturing = new AtomicBoolean(true);
        copies = new AtomicInteger();
        ScopeMatcher scope = new ScopeMatcher(
                List.of(ScopeAsset.parse(101, "app.example.com", "https", "web").orElseThrow()),
                List.of("/logout"), "v1");
        generation = new AtomicLong(1);
        urlReads = new AtomicInteger();
        core = new CaptureCore(capturing::get, () -> scope, generation::get, pairing, queue, log, clock);
    }

    private byte[] copy(byte[] b) {
        copies.incrementAndGet();
        return b;
    }

    private void request(int id, ToolType tool, String url) {
        request(id, tool, url, "GET");
    }

    private void request(int id, ToolType tool, String url, String method) {
        core.onRequest(id, tool, () -> {
            urlReads.incrementAndGet();
            return url;
        }, () -> method, () -> copy(REQ));
    }

    private CaptureCore socketCore(AtomicBoolean ws) {
        ScopeMatcher scope = new ScopeMatcher(
                List.of(ScopeAsset.parse(101, "example.com", "", "web").orElseThrow()), List.of("/logout"), "v1");
        return new CaptureCore(capturing::get, ws::get, () -> scope, generation::get, pairing, queue, log, clock);
    }

    @Test
    void webSocketMessagesFollowScopeSubdomainsAndTheCheckbox() throws Exception {
        AtomicBoolean ws = new AtomicBoolean(true);
        CaptureCore c = socketCore(ws);
        byte[] hello = "{\"op\":\"sub\",\"token\":1}".getBytes(StandardCharsets.UTF_8);
        c.onWebSocketMessage("wss://api.example.com:8443/socket?token=abc&room=1", true, false, () -> hello);
        c.onWebSocketMessage("ws://api.example.com/socket", false, true, () -> new byte[]{1, 2, 3});
        c.onWebSocketMessage("wss://other.test/socket", true, false, () -> hello);
        c.onWebSocketMessage("wss://api.example.com/logout", true, false, () -> hello);
        ws.set(false);
        c.onWebSocketMessage("wss://api.example.com/socket", true, false, () -> hello);
        List<CaptureRecord> got = queue.takeBatch(10, 1 << 20, 10);
        assertEquals(2, got.size());
        CaptureRecord first = got.get(0);
        assertEquals("WEBSOCKET", first.method());
        assertEquals("PROXY", first.source());
        assertEquals("https://api.example.com:8443/socket?token=REDACTED&room=1", first.url());
        assertEquals(101, first.assetId());
        String text = new String(first.request(), StandardCharsets.ISO_8859_1);
        assertTrue(text.startsWith("WEBSOCKET /socket?token=REDACTED&room=1 HTTP/1.1\r\nHost: api.example.com:8443\r\n"));
        assertTrue(text.contains("X-Faze-Ws-Direction: client_to_server"));
        assertTrue(text.endsWith("\r\n\r\n{\"op\":\"sub\",\"token\":\"REDACTED\"}"), text);
        assertFalse(text.contains("\"token\":1"));
        assertEquals("http://api.example.com/socket", got.get(1).url());
        assertTrue(new String(got.get(1).request(), StandardCharsets.ISO_8859_1).contains("server_to_client"));
    }

    @Test
    void webSocketsNeedCaptureOnAndOversizedPayloadIsTruncated() throws Exception {
        AtomicBoolean ws = new AtomicBoolean(true);
        CaptureCore c = socketCore(ws);
        capturing.set(false);
        c.onWebSocketMessage("wss://example.com/s", true, false, () -> new byte[10]);
        assertEquals(0, queue.size());
        capturing.set(true);
        c.onWebSocketMessage("wss://example.com/s", true, true, () -> new byte[200_000]);
        CaptureRecord r = queue.takeBatch(10, 1 << 22, 10).get(0);
        assertTrue(r.requestTruncated());
        assertTrue(r.request().length < 1_000);
        assertTrue(new String(r.request(), StandardCharsets.ISO_8859_1).contains("X-Faze-Ws-Payload: omitted-binary"));
    }

    @Test
    void oversizedTextFrameIsOmittedNotCutAndUrlUserinfoIsRedacted() throws Exception {
        AtomicBoolean ws = new AtomicBoolean(true);
        CaptureCore c = socketCore(ws);
        byte[] big = ("{\"token\":\"" + "a".repeat(70_000) + "\"}").getBytes(StandardCharsets.UTF_8);
        c.onWebSocketMessage("wss://alice:pw@api.example.com/s", true, false, () -> big);
        CaptureRecord r = queue.takeBatch(10, 1 << 22, 10).get(0);
        assertEquals("https://REDACTED@api.example.com/s", r.url());
        assertTrue(r.requestTruncated());
        String text = new String(r.request(), StandardCharsets.ISO_8859_1);
        assertTrue(text.contains("omitted-too-large"));
        assertFalse(text.contains("aaaa"));
    }

    @Test
    void aPairTheQueueRefusedIsNotRememberedAsDuplicate() throws Exception {
        byte[] huge = new byte[(int) CaptureQueue.MAX_BYTES + 10];
        CaptureRecord r = new CaptureRecord("c1", "PROXY", "GET", IN, 200, huge, new byte[0], false, false,
                Instant.now(), 101, "x", 1);
        ContentDeduper deduper = new ContentDeduper();
        assertTrue(deduper.claim(1, r));
        assertEquals(1, queue.offer(r));
        assertFalse(queue.isNewest(r));
        deduper.forget(1, r);
        assertTrue(deduper.claim(1, r));
    }

    @Test
    void sameParameterNamesAreQueuedOnceEvenWhenValuesDiffer() throws Exception {
        request(1, ToolType.PROXY, "https://app.example.com/?v=1");
        core.onResponse(1, 200, () -> RESP);
        request(2, ToolType.REPEATER, "https://app.example.com/?v=2");
        core.onResponse(2, 200, () -> "HTTP/1.1 200 OK\r\n\r\n{\"changed\":true}".getBytes(StandardCharsets.ISO_8859_1));
        request(3, ToolType.PROXY, "https://app.example.com/?v=3&x=1");
        core.onResponse(3, 200, () -> RESP);
        assertEquals(2, queue.size());
        assertEquals(1, log.duplicates());
        assertEquals(2, log.queued());
    }

    @Test
    void differentBodyValuesAreTheSameRequest() throws Exception {
        byte[] first = "POST /login HTTP/1.1\r\nHost: app.example.com\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nuser=alice"
                .getBytes(StandardCharsets.ISO_8859_1);
        byte[] second = "POST /login HTTP/1.1\r\nHost: app.example.com\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nuser=bob"
                .getBytes(StandardCharsets.ISO_8859_1);
        core.onRequest(1, ToolType.PROXY, () -> "https://app.example.com/login", () -> "POST", () -> first);
        core.onResponse(1, 200, () -> RESP);
        core.onRequest(2, ToolType.PROXY, () -> "https://app.example.com/login", () -> "POST", () -> second);
        core.onResponse(2, 401, () -> RESP);
        assertEquals(1, queue.size());
        assertEquals(1, log.duplicates());
    }

    @Test
    void otherToolsNeverReadTheUrl() {
        request(1, ToolType.INTRUDER, IN);
        request(2, ToolType.EXTENSIONS, IN);
        assertEquals(0, urlReads.get());
    }

    @Test
    void queryStringSecretsAreRedactedInTheRecordUrl() throws Exception {
        request(1, ToolType.PROXY, IN + "?token=abc&page=2");
        core.onResponse(1, 200, () -> RESP);
        CaptureRecord r = queue.takeBatch(10, 1 << 20, 10).get(0);
        assertEquals(IN + "?token=REDACTED&page=2", r.url());
    }

    @Test
    void methodsAndUrlsTheServerWouldRejectAreDroppedEarly() {
        request(1, ToolType.PROXY, IN, "G ET");
        request(2, ToolType.PROXY, IN, "");
        request(3, ToolType.PROXY, IN + "?q=" + "x".repeat(CaptureCore.MAX_URL_LENGTH), "GET");
        assertEquals(0, pairing.size());
        assertEquals(0, copies.get());
        assertEquals(3, log.dropped());
        request(4, ToolType.PROXY, IN, "patch");
        assertEquals(1, pairing.size());
    }

    @Test
    void recordsFromAnEarlierSessionAreNotQueued() {
        request(1, ToolType.PROXY, IN);
        generation.incrementAndGet();
        core.onResponse(1, 200, () -> RESP);
        core.flushPending();
        assertEquals(0, queue.size());
    }

    @Test
    void queueOverflowIsLogged() {
        for (int i = 0; i < CaptureQueue.MAX_RECORDS + 2; i++) {
            request(i, ToolType.PROXY, IN + "/" + i);
            core.onResponse(i, 200, () -> RESP);
        }
        assertEquals(2, log.dropped());
    }

    @Test
    void pairsRequestAndResponseByMessageIdAndRedacts() throws Exception {
        request(7, ToolType.PROXY, IN);
        core.onResponse(7, 200, () -> copy(RESP));
        List<CaptureRecord> batch = queue.takeBatch(10, 1 << 20, 10);
        assertEquals(1, batch.size());
        CaptureRecord r = batch.get(0);
        assertEquals("PROXY", r.source());
        assertEquals(200, r.statusCode());
        assertEquals(101, r.assetId());
        assertFalse(new String(r.request(), StandardCharsets.ISO_8859_1).contains("SECRET"));
        assertFalse(new String(r.response(), StandardCharsets.ISO_8859_1).contains("SECRET"));
        assertEquals(0, pairing.size());
    }

    @ParameterizedTest
    @EnumSource(value = ToolType.class, names = {"PROXY", "REPEATER", "SCANNER"}, mode = EnumSource.Mode.EXCLUDE)
    void everyOtherToolIsIgnoredIncludingIntruder(ToolType tool) {
        request(1, tool, IN);
        assertEquals(0, pairing.size());
        assertEquals(0, copies.get());
        assertEquals(0, urlReads.get());
    }

    @Test
    void fazeApiHostAndPortAreNotCaptured() {
        ScopeMatcher scope = new ScopeMatcher(
                List.of(ScopeAsset.parse(7, "127.0.0.1", "http", "web").orElseThrow(),
                        ScopeAsset.parse(8, "api.faze.security", "https", "web").orElseThrow()),
                List.of(), "v1");
        CaptureCore api = new CaptureCore(capturing::get, () -> false, () -> scope, generation::get, pairing, queue,
                log, clock, new ContentDeduper(), () -> "http://127.0.0.1:8090");
        api.onRequest(1, ToolType.PROXY, () -> "http://127.0.0.1:8090/BurpGetSession", () -> "POST", () -> copy(REQ));
        api.onRequest(2, ToolType.PROXY, () -> "http://127.0.0.1:8081/", () -> "GET", () -> copy(REQ));
        assertEquals(1, copies.get());
        assertEquals(1, pairing.size());
        assertEquals(1, log.skippedOutOfScope());

        CaptureCore prod = new CaptureCore(capturing::get, () -> false, () -> scope, generation::get, pairing, queue,
                log, clock, new ContentDeduper(), () -> "https://api.faze.security");
        prod.onRequest(3, ToolType.PROXY, () -> "https://api.faze.security/BurpUploadTraffic", () -> "POST",
                () -> copy(REQ));
        assertEquals(1, pairing.size());
    }

    @Test
    void extensionUpdateTrafficIsNotCaptured() {
        ScopeMatcher scope = new ScopeMatcher(
                List.of(ScopeAsset.parse(9, "github.com", "https", "web").orElseThrow(),
                        ScopeAsset.parse(10, "api.github.com", "https", "web").orElseThrow(),
                        ScopeAsset.parse(11, "app.example.com", "https", "web").orElseThrow()),
                List.of(), "v1");
        CaptureCore github = new CaptureCore(capturing::get, () -> false, () -> scope, generation::get, pairing, queue,
                log, clock, new ContentDeduper(), () -> "https://api.faze.security");
        github.onRequest(1, ToolType.PROXY,
                () -> "https://api.github.com/repos/faze-security/Faze-BurpSuite-Extension/contents/VERSION?ref=master",
                () -> "GET", () -> copy(REQ));
        github.onRequest(2, ToolType.PROXY, () -> "https://github.com/faze-security/Faze-BurpSuite-Extension",
                () -> "GET", () -> copy(REQ));
        github.onRequest(3, ToolType.PROXY, () -> "https://app.example.com/", () -> "GET", () -> copy(REQ));
        assertEquals(2, pairing.size());
        assertEquals(1, log.skippedOutOfScope());

        ScopeMatcher cdnScope = new ScopeMatcher(
                List.of(ScopeAsset.parse(12, "release-assets.githubusercontent.com", "https", "web").orElseThrow()),
                List.of(), "v1");
        CaptureCore cdn = new CaptureCore(capturing::get, () -> false, () -> cdnScope, generation::get, pairing, queue,
                log, clock, new ContentDeduper(), () -> "https://api.faze.security");
        cdn.onRequest(4, ToolType.PROXY, () -> "https://release-assets.githubusercontent.com/github-production-release-asset/1",
                () -> "GET", () -> copy(REQ));
        assertEquals(3, pairing.size());
    }

    @Test
    void websocketDirectionAndPayloadAreKept() {
        CaptureCore sockets = new CaptureCore(capturing::get, () -> true, this::coreScope, generation::get, pairing, queue,
                log, clock, new ContentDeduper(), () -> "");
        sockets.onWebSocketMessage("wss://app.example.com/socket", true, false,
                () -> "{\"op\":\"sub\",\"id\":1}".getBytes(StandardCharsets.UTF_8));
        sockets.onWebSocketMessage("wss://app.example.com/socket", false, false,
                () -> "{\"op\":\"sub\",\"id\":1}".getBytes(StandardCharsets.UTF_8));
        sockets.onWebSocketMessage("wss://app.example.com/socket", true, false,
                () -> "{\"op\":\"sub\",\"id\":2}".getBytes(StandardCharsets.UTF_8));
        assertEquals(3, queue.size());
        assertEquals(0, log.duplicates());
    }

    @Test
    void parameterNamesThatContainCommasStayDistinct() {
        request(1, ToolType.PROXY, "https://app.example.com/?a,b=1");
        core.onResponse(1, 200, () -> RESP);
        request(2, ToolType.PROXY, "https://app.example.com/?a=1&b=2");
        core.onResponse(2, 200, () -> RESP);
        assertEquals(2, queue.size());
        assertEquals(0, log.duplicates());
    }

    @Test
    void evictedShapeCanBeCapturedAgain() {
        for (int i = 0; i < CaptureQueue.MAX_RECORDS; i++) {
            request(i + 1, ToolType.PROXY, "https://app.example.com/p" + i);
            core.onResponse(i + 1, 200, () -> RESP);
        }
        request(10_000, ToolType.PROXY, "https://app.example.com/new");
        core.onResponse(10_000, 200, () -> RESP);
        assertEquals(CaptureQueue.MAX_RECORDS, queue.size());
        request(10_001, ToolType.PROXY, "https://app.example.com/p0");
        core.onResponse(10_001, 200, () -> RESP);
        assertEquals(0, log.duplicates());
        assertEquals(CaptureQueue.MAX_RECORDS, queue.size());
    }

    @Test
    void deepJsonDoesNotEscapeCapture() {
        String deep = "[".repeat(ContentDeduper.MAX_JSON_DEPTH + 8) + "0" + "]".repeat(ContentDeduper.MAX_JSON_DEPTH + 8);
        byte[] body = ("POST /json HTTP/1.1\r\nHost: app.example.com\r\nContent-Type: application/json\r\n\r\n" + deep)
                .getBytes(StandardCharsets.ISO_8859_1);
        core.onRequest(1, ToolType.PROXY, () -> "https://app.example.com/json", () -> "POST", () -> body);
        core.onResponse(1, 200, () -> RESP);
        assertEquals(1, queue.size());
    }

    private ScopeMatcher coreScope() {
        return new ScopeMatcher(
                List.of(ScopeAsset.parse(101, "app.example.com", "https", "web").orElseThrow()),
                List.of("/logout"), "v1");
    }

    @Test
    void outOfScopeAndExcludedAreNotCopied() {
        request(1, ToolType.REPEATER, "https://evil.test/");
        request(2, ToolType.REPEATER, "https://app.example.com/logout");
        assertEquals(0, copies.get());
        assertEquals(0, pairing.size());
        assertEquals(2, log.skippedOutOfScope());
    }

    @Test
    void nothingCapturedWhileCaptureIsOff() {
        capturing.set(false);
        request(1, ToolType.PROXY, IN);
        assertEquals(0, copies.get());
    }

    @Test
    void responseWithoutCapturedRequestIsIgnored() {
        core.onResponse(99, 200, () -> copy(RESP));
        assertEquals(0, queue.size());
        assertEquals(0, copies.get());
    }

    @Test
    void unansweredRequestsExpireAsRequestOnly() throws Exception {
        request(3, ToolType.SCANNER, IN);
        clock.advanceMillis(PairingStore.TTL_MILLIS + 1);
        core.expirePending();
        List<CaptureRecord> batch = queue.takeBatch(10, 1 << 20, 10);
        assertEquals(1, batch.size());
        assertEquals(0, batch.get(0).response().length);
        assertEquals(0, pairing.size());
        assertEquals(0, budget.used());
    }

    static final class MutableClock extends Clock {
        private Instant now;

        MutableClock(Instant now) {
            this.now = now;
        }

        void advanceMillis(long ms) {
            now = now.plusMillis(ms);
        }

        @Override
        public ZoneOffset getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }
}
