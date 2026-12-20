package com.faze.burp.api;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class FazeApiClientTest {

    static final String UUID = "3f2b8c1e-9d4a-4b7e-8f21-6a0c5d9e1b37";

    HttpServer server;
    final AtomicReference<String> lastPath = new AtomicReference<>();
    final AtomicReference<String> lastApiKey = new AtomicReference<>();
    final AtomicReference<String> lastBody = new AtomicReference<>();
    volatile int status = 200;
    volatile String reply = "{\"Error\":0,\"Function\":\"BurpGetSession\",\"Data\":{\"ok\":true}}";
    volatile String location;

    @BeforeEach
    void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", ex -> {
            lastPath.set(ex.getRequestURI().getPath());
            lastApiKey.set(ex.getRequestHeaders().getFirst("apikey"));
            lastBody.set(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            if (location != null) {
                ex.getResponseHeaders().add("Location", location);
            }
            byte[] out = reply.getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(status, out.length == 0 ? -1 : out.length);
            if (out.length > 0) {
                ex.getResponseBody().write(out);
            }
            ex.close();
        });
        server.start();
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    FazeApiClient client() {
        URI base = FazeApiClient.validateBaseUrl("http://127.0.0.1:" + server.getAddress().getPort());
        assertNotNull(base);
        return new FazeApiClient(base, Credentials.of("key-123".toCharArray(), "Acme", UUID.toUpperCase()));
    }

    @Test
    void sendsFunctionPathApiKeyHeaderAndCredentialsInBody() throws Exception {
        ApiResponse r = client().call("BurpGetSession", new JsonObject());
        assertTrue(r.ok());
        assertEquals("/BurpGetSession", lastPath.get());
        assertEquals("key-123", lastApiKey.get());
        JsonObject body = JsonParser.parseString(lastBody.get()).getAsJsonObject();
        assertEquals("acme", body.get("client_token").getAsString());
        assertEquals(UUID, body.get("uuid").getAsString());
        assertFalse(body.has("apikey") || body.has("apiKey"), "API key travels only in the header");
    }

    @Test
    void redirectIsNeverFollowed() {
        status = 302;
        location = "https://evil.test/";
        reply = "";
        assertThrows(GatewayTransport.TransportException.class, () -> client().call("BurpGetSession", new JsonObject()));
    }

    @Test
    void serverErrorsAndGarbageAreRetryable() {
        status = 502;
        assertThrows(GatewayTransport.TransportException.class, () -> client().call("BurpGetSession", new JsonObject()));
        status = 200;
        reply = "<html>nope</html>";
        assertThrows(GatewayTransport.TransportException.class, () -> client().call("BurpGetSession", new JsonObject()));
    }

    @Test
    void clientErrorsWithoutEnvelopeAreNotRetryable() {
        status = 404;
        reply = "<html>not found</html>";
        GatewayTransport.TransportException e = assertThrows(GatewayTransport.TransportException.class,
                () -> client().call("BurpGetSession", new JsonObject()));
        assertFalse(e.retryable());
        assertEquals("HTTP 404", e.getMessage());

        status = 302;
        location = "https://evil.test/";
        reply = "";
        assertFalse(assertThrows(GatewayTransport.TransportException.class,
                () -> client().call("BurpGetSession", new JsonObject())).retryable());
    }

    @Test
    void throttlingAndTimeoutsStayRetryable() {
        for (int code : new int[]{408, 429, 503}) {
            status = code;
            assertTrue(assertThrows(GatewayTransport.TransportException.class,
                    () -> client().call("BurpGetSession", new JsonObject())).retryable(), "HTTP " + code);
        }
    }

    @Test
    void envelopeOnClientErrorIsStillParsed() throws Exception {
        status = 403;
        reply = "{\"Error\":4,\"Function\":\"BurpGetSession\",\"Data\":\"Access Denied\"}";
        assertEquals(ApiResponse.ACCESS_ERR, client().call("BurpGetSession", new JsonObject()).error());
    }

    @Test
    void oversizedResponseIsCutOffNotBuffered() {
        reply = "{\"Error\":0,\"Data\":\"" + "x".repeat(4 * 1024 * 1024) + "\"}";
        GatewayTransport.TransportException e = assertThrows(GatewayTransport.TransportException.class,
                () -> client().call("BurpGetSession", new JsonObject()));
        assertEquals("oversized response", e.getMessage());
        assertFalse(e.retryable());
    }

    @Test
    void nonEnvelopeFieldsAreRejected() {
        reply = "{\"Error\":\"zero\",\"Data\":1}";
        assertThrows(GatewayTransport.TransportException.class, () -> client().call("BurpGetSession", new JsonObject()));
        reply = "{\"Error\":{},\"Data\":1}";
        assertThrows(GatewayTransport.TransportException.class, () -> client().call("BurpGetSession", new JsonObject()));
    }

    @Test
    void messageAndRetryAfterTolerateOddShapes() {
        ApiResponse r = new ApiResponse(9, "f", JsonParser.parseString("{\"message\": {}, \"retry_after\": [1]}"));
        assertEquals("", r.message());
        assertEquals(5, r.retryAfterSeconds(5));
        assertEquals(ApiResponse.MAX_RETRY_AFTER_SECONDS,
                new ApiResponse(9, "f", JsonParser.parseString("{\"retry_after\": 1e12}")).retryAfterSeconds(5));
    }

    @Test
    void gatewayErrorsAreParsedNotThrown() throws Exception {
        reply = "{\"Error\":4,\"Function\":\"BurpGetSession\",\"Data\":\"Access Denied\"}";
        ApiResponse r = client().call("BurpGetSession", new JsonObject());
        assertEquals(ApiResponse.ACCESS_ERR, r.error());
        assertEquals("Access Denied", r.message());
    }

    @Test
    void baseUrlValidation() {
        assertNotNull(FazeApiClient.validateBaseUrl("https://api.faze.security/"));
        assertNotNull(FazeApiClient.validateBaseUrl("http://localhost:8080"));
        assertNull(FazeApiClient.validateBaseUrl("http://api.faze.security"));
        assertNull(FazeApiClient.validateBaseUrl("https://user:pw@api.faze.security"));
        assertNull(FazeApiClient.validateBaseUrl("ftp://api.faze.security"));
        assertNull(FazeApiClient.validateBaseUrl(""));
    }

    @Test
    void credentialsFormatAndToStringRedaction() {
        assertNull(Credentials.of("k".toCharArray(), "ab", UUID));
        assertNull(Credentials.of("k".toCharArray(), "acme", "not-a-uuid"));
        assertNull(Credentials.of(new char[0], "acme", UUID));
        Credentials c = Credentials.of(" k ".toCharArray(), " ACME ", UUID);
        assertNotNull(c);
        assertEquals("Credentials[redacted]", c.toString());
    }
}
