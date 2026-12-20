package com.faze.burp.auth;

import com.faze.burp.api.ApiResponse;
import com.faze.burp.api.GatewayTransport;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SessionManagerTest {

    static final class TestClock extends Clock {
        Instant now = Instant.parse("2026-12-20T12:00:00Z");

        @Override
        public ZoneOffset getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }

    static JsonElement sessionFixture() throws Exception {
        Path file = Path.of(System.getProperty("contracts.dir", "contracts"), "fixtures", "session_editor.json");
        return JsonParser.parseString(Files.readString(file, StandardCharsets.UTF_8)).getAsJsonObject().get("Data");
    }

    static GatewayTransport replying(ApiResponse response) {
        return (function, body) -> response;
    }

    @Test
    void editorSessionFromContractFixture() throws Exception {
        SessionManager m = new SessionManager(new LoginBackoff(new TestClock()));
        SessionManager.Status s = m.login(replying(new ApiResponse(ApiResponse.OK, "BurpGetSession", sessionFixture())));
        assertEquals(SessionManager.State.CONNECTED, s.state());
        assertTrue(m.canIngest());
        assertEquals(3, m.scope().assets().size());
        assertEquals(0, s.session().skippedAssets());
        assertTrue(m.scope().decide("https://app.example.com/x").inScope());
        assertFalse(m.scope().decide("https://app.example.com/logout").inScope());
    }

    @Test
    void viewerIsReadOnly() throws Exception {
        JsonObject data = sessionFixture().getAsJsonObject().deepCopy();
        data.addProperty("can_ingest", false);
        data.addProperty("role", "viewer");
        SessionManager m = new SessionManager(new LoginBackoff(new TestClock()));
        SessionManager.Status s = m.login(replying(new ApiResponse(ApiResponse.OK, "BurpGetSession", data)));
        assertEquals(SessionManager.State.CONNECTED, s.state());
        assertFalse(m.canIngest());
        assertTrue(s.message().contains("read only"));
    }

    @Test
    void everyAuthFailureShowsTheSameMessageAndBacksOff() {
        TestClock clock = new TestClock();
        SessionManager m = new SessionManager(new LoginBackoff(clock));
        GatewayTransport denied = replying(new ApiResponse(ApiResponse.ACCESS_ERR, "BurpGetSession",
                JsonParser.parseString("\"Access Denied\"")));
        assertEquals(SessionManager.ACCESS_DENIED_MESSAGE, m.login(denied).message());
        assertEquals(5, m.secondsUntilLoginAllowed());
        assertTrue(m.login(denied).message().startsWith("Too many attempts"));
        clock.now = clock.now.plusSeconds(5);
        assertEquals(SessionManager.ACCESS_DENIED_MESSAGE, m.login(denied).message());
        assertEquals(15, m.secondsUntilLoginAllowed());
        clock.now = clock.now.plusSeconds(15);
        m.login(denied);
        assertEquals(60, m.secondsUntilLoginAllowed());
        clock.now = clock.now.plusSeconds(60);
        m.login(denied);
        assertEquals(60, m.secondsUntilLoginAllowed());
    }

    @Test
    void serverCooldownIsRespected() {
        SessionManager m = new SessionManager(new LoginBackoff(new TestClock()));
        m.login(replying(new ApiResponse(ApiResponse.LIMIT_ERR, "BurpGetSession",
                JsonParser.parseString("{\"retry_after\": 900}"))));
        assertEquals(900, m.secondsUntilLoginAllowed());
    }

    @Test
    void networkErrorDoesNotConsumeBackoff() {
        SessionManager m = new SessionManager(new LoginBackoff(new TestClock()));
        SessionManager.Status s = m.login((f, b) -> {
            throw new GatewayTransport.TransportException("network error: ConnectException");
        });
        assertTrue(s.message().startsWith("Cannot reach FAZE"));
        assertEquals(0, m.secondsUntilLoginAllowed());
    }

    /** Answers from a function and records whether it was closed. */
    static final class Closeable implements GatewayTransport {
        final GatewayTransport inner;
        boolean closed;

        Closeable(GatewayTransport inner) {
            this.inner = inner;
        }

        @Override
        public ApiResponse call(String function, JsonObject body) throws TransportException {
            return inner.call(function, body);
        }

        @Override
        public void close() {
            closed = true;
        }
    }

    @Test
    void logoutDuringLoginWins() throws Exception {
        SessionManager m = new SessionManager(new LoginBackoff(new TestClock()));
        JsonElement data = sessionFixture();
        Closeable candidate = new Closeable((f, b) -> {
            m.logout("Logged out.");
            return new ApiResponse(ApiResponse.OK, "BurpGetSession", data);
        });
        SessionManager.Status s = m.login(candidate);
        assertEquals(SessionManager.State.DISCONNECTED, s.state());
        assertNull(m.transport());
        assertTrue(candidate.closed);
    }

    @Test
    void refreshThatRacesLogoutDoesNotResurrectTheSession() throws Exception {
        SessionManager m = new SessionManager(new LoginBackoff(new TestClock()));
        JsonElement data = sessionFixture();
        boolean[] refreshing = {false};
        Closeable t = new Closeable((f, b) -> {
            if (refreshing[0]) {
                m.logout("Logged out.");
            }
            return new ApiResponse(ApiResponse.OK, "BurpGetSession", data);
        });
        m.login(t);
        refreshing[0] = true;
        m.refresh();
        assertEquals(SessionManager.State.DISCONNECTED, m.status().state());
        assertNull(m.session());
        assertFalse(m.canIngest());
        assertTrue(t.closed);
    }

    @Test
    void newLoginClosesThePreviousTransport() throws Exception {
        SessionManager m = new SessionManager(new LoginBackoff(new TestClock()));
        ApiResponse ok = new ApiResponse(ApiResponse.OK, "BurpGetSession", sessionFixture());
        Closeable first = new Closeable(replying(ok));
        Closeable second = new Closeable(replying(ok));
        m.login(first);
        long gen = m.generation();
        m.login(second);
        assertTrue(first.closed);
        assertFalse(second.closed);
        assertTrue(m.generation() > gen);
        assertFalse(m.logoutIfCurrent(gen, "stale"));
        assertEquals(SessionManager.State.CONNECTED, m.status().state());
    }

    @Test
    void rejectedRequestPointsAtTheUrlAndOtherErrorsDoNotBackOff() {
        SessionManager m = new SessionManager(new LoginBackoff(new TestClock()));
        SessionManager.Status s = m.login((f, b) -> {
            throw new GatewayTransport.TransportException("HTTP 404", false, null);
        });
        assertTrue(s.message().contains("Check the API URL"));
        s = m.login(replying(new ApiResponse(ApiResponse.DB_ERR, "BurpGetSession", JsonParser.parseString("\"x\""))));
        assertEquals("FAZE could not complete the login. Try again later.", s.message());
        assertEquals(0, m.secondsUntilLoginAllowed());
    }

    @Test
    void serverCooldownIsCapped() {
        SessionManager m = new SessionManager(new LoginBackoff(new TestClock()));
        m.login(replying(new ApiResponse(ApiResponse.LIMIT_ERR, "BurpGetSession",
                JsonParser.parseString("{\"retry_after\": 99999999}"))));
        assertEquals(SessionManager.MAX_SERVER_WAIT_SECONDS, m.secondsUntilLoginAllowed());
    }

    @Test
    void serverLimitsAreClampedAndFlagsFailClosed() throws Exception {
        JsonObject data = sessionFixture().getAsJsonObject().deepCopy();
        JsonObject limits = new JsonObject();
        limits.addProperty("max_records", 0);
        limits.addProperty("max_batch_bytes", 10);
        data.add("limits", limits);
        data.addProperty("can_ingest", "true");
        SessionInfo low = SessionInfo.parse(data, null);
        assertEquals(1, low.maxRecords());
        assertEquals(SessionInfo.CLIENT_MIN_BATCH_BYTES, low.maxBatchBytes());
        assertFalse(low.canIngest());

        limits.addProperty("max_records", 1_000_000);
        limits.addProperty("max_batch_bytes", Long.MAX_VALUE);
        SessionInfo high = SessionInfo.parse(data, null);
        assertEquals(SessionInfo.CLIENT_MAX_RECORDS, high.maxRecords());
        assertEquals(SessionInfo.CLIENT_MAX_BATCH_BYTES, high.maxBatchBytes());
    }

    @Test
    void refreshKeepsScopeWhenUnchangedAndLogsOutOnAccessLoss() throws Exception {
        SessionManager m = new SessionManager(new LoginBackoff(new TestClock()));
        JsonObject data = sessionFixture().getAsJsonObject();
        GatewayTransport[] next = {replying(new ApiResponse(ApiResponse.OK, "BurpGetSession", data))};
        m.login((f, b) -> next[0].call(f, b));
        JsonObject unchanged = new JsonObject();
        unchanged.add("art", data.get("art"));
        unchanged.addProperty("role", "editor");
        unchanged.addProperty("can_ingest", true);
        unchanged.addProperty("scope_version", data.get("scope_version").getAsString());
        unchanged.addProperty("unchanged", true);
        next[0] = replying(new ApiResponse(ApiResponse.OK, "BurpGetSession", unchanged));
        m.refresh();
        assertEquals(3, m.scope().assets().size());
        next[0] = replying(new ApiResponse(ApiResponse.ACCESS_ERR, "BurpGetSession", JsonParser.parseString("\"Access Denied\"")));
        m.refresh();
        assertEquals(SessionManager.State.DISCONNECTED, m.status().state());
        assertFalse(m.canIngest());
    }
}
