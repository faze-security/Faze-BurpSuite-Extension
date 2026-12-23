package com.faze.burp.api;

import com.faze.burp.settings.BuildInfo;
import com.google.gson.Gson;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.google.gson.JsonPrimitive;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.regex.Pattern;

/**
 * {@code POST {base}/{Function}} with the {@code apikey} header and a JSON body. No redirects are
 * followed (a redirect could leak the API key to another host) and TLS is validated normally.
 * <p>
 * <b>Dev channel only:</b> when the JAR is built with {@code -Pchannel=dev} the client installs a
 * trust-all {@link SSLContext} so that a local self-signed certificate (e.g. {@code localhost:443})
 * is accepted without importing it into the JVM truststore. This bypass is never compiled into
 * {@code prod} or {@code staging} builds.
 */
public final class FazeApiClient implements GatewayTransport {

    public static final String DEFAULT_BASE_URL = "https://api.faze.security";
    private static final Pattern FUNCTION_RE = Pattern.compile("^[A-Za-z]{1,64}$");
    private static final int MAX_RESPONSE_BYTES = 4 * 1024 * 1024;
    private static final long TOTAL_TIMEOUT_SECONDS = 20;

    private final HttpClient http;
    private final URI base;
    private final Credentials credentials;
    private final Gson gson = new Gson();

    public FazeApiClient(URI base, Credentials credentials) {
        this.base = base;
        this.credentials = credentials;
        HttpClient.Builder builder = HttpClient.newBuilder()
                .followRedirects(HttpClient.Redirect.NEVER)
                .connectTimeout(Duration.ofSeconds(3));
        if (BuildInfo.channel().equals("dev")) {
            try {
                builder.sslContext(trustAllSslContext());
            } catch (Exception ignored) {
                // fall back to default TLS if the trust-all context fails to initialise
            }
        }
        this.http = builder.build();
    }

    /**
     * Dev-only trust-all {@link SSLContext}: accepts any certificate and any hostname.
     * <strong>Never used in prod or staging builds.</strong>
     */
    private static SSLContext trustAllSslContext() throws Exception {
        TrustManager[] tm = {new X509TrustManager() {
            @Override public void checkClientTrusted(X509Certificate[] c, String a) {}
            @Override public void checkServerTrusted(X509Certificate[] c, String a) {}
            @Override public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
        }};
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, tm, new SecureRandom());
        return ctx;
    }

    /** https only, except plain http to loopback for local testing. Returns null when not allowed. */
    public static URI validateBaseUrl(String text) {
        if (text == null || text.isBlank()) {
            return null;
        }
        URI uri;
        try {
            uri = URI.create(text.strip().replaceAll("/+$", ""));
        } catch (IllegalArgumentException e) {
            return null;
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        String host = uri.getHost() == null ? "" : uri.getHost().toLowerCase(Locale.ROOT);
        if (host.isEmpty() || uri.getUserInfo() != null || uri.getQuery() != null || uri.getFragment() != null) {
            return null;
        }
        boolean loopback = host.equals("localhost") || host.equals("127.0.0.1") || host.equals("[::1]");
        if (scheme.equals("https") || (scheme.equals("http") && loopback)) {
            return uri;
        }
        return null;
    }

    public Credentials credentials() {
        return credentials;
    }

    @Override
    public ApiResponse call(String function, JsonObject body) throws TransportException {
        if (!FUNCTION_RE.matcher(function).matches()) {
            throw new IllegalArgumentException("bad function name");
        }
        JsonObject payload = body.deepCopy();
        payload.addProperty("client_token", credentials.clientToken());
        payload.addProperty("uuid", credentials.artUuid());
        HttpRequest request = HttpRequest.newBuilder(URI.create(base + "/" + function))
                .timeout(Duration.ofSeconds(15))
                .header("Content-Type", "application/json")
                .header("Accept", "application/json")
                .header("apikey", credentials.apiKey())
                .header("User-Agent", "FAZE-Burp-Extension/1.0")
                .POST(HttpRequest.BodyPublishers.ofString(gson.toJson(payload), StandardCharsets.UTF_8))
                .build();
        CompletableFuture<HttpResponse<byte[]>> pending =
                http.sendAsync(request, info -> new LimitedBody(MAX_RESPONSE_BYTES));
        HttpResponse<byte[]> response;
        try {
            response = pending.get(TOTAL_TIMEOUT_SECONDS, TimeUnit.SECONDS);
        } catch (TimeoutException e) {
            pending.cancel(true);
            throw new TransportException("timeout", e);
        } catch (ExecutionException e) {
            Throwable cause = e.getCause() == null ? e : e.getCause();
            if (cause instanceof TooLarge) {
                throw new TransportException("oversized response", false, cause);
            }
            throw new TransportException("network error: " + cause.getClass().getSimpleName(), cause);
        } catch (InterruptedException e) {
            pending.cancel(true);
            Thread.currentThread().interrupt();
            throw new TransportException("interrupted", e);
        }
        int status = response.statusCode();
        if (status >= 300 && status < 400) {
            throw new TransportException("unexpected redirect (HTTP " + status + ")", false, null);
        }
        if (status >= 500 || status == 429 || status == 408) {
            throw new TransportException("server unavailable (HTTP " + status + ")");
        }
        ApiResponse parsed = parse(response.body());
        if (parsed == null) {
            if (status >= 400) {
                throw new TransportException("HTTP " + status, false, null);
            }
            throw new TransportException("unexpected response (HTTP " + status + ")");
        }
        return parsed;
    }

    /** The Gateway envelope, or null when the body is empty or not an envelope. */
    private ApiResponse parse(byte[] bytes) {
        if (bytes == null || bytes.length == 0) {
            return null;
        }
        try {
            JsonObject obj = gson.fromJson(new String(bytes, StandardCharsets.UTF_8), JsonObject.class);
            if (obj == null || !(obj.get("Error") instanceof JsonPrimitive error) || !error.isNumber()) {
                return null;
            }
            String fn = obj.get("Function") instanceof JsonPrimitive f ? f.getAsString() : "";
            return new ApiResponse(error.getAsInt(), fn, obj.get("Data"));
        } catch (JsonParseException | IllegalStateException | UnsupportedOperationException | NumberFormatException e) {
            return null;
        }
    }

    /** Aborts in-flight calls instead of waiting for them, so logout never blocks the caller. */
    @Override
    public void close() {
        http.shutdownNow();
    }

    private static final class TooLarge extends IOException {
        TooLarge() {
            super("response too large");
        }
    }

    /** Collects at most {@code limit} bytes; cancels the exchange as soon as the body is larger. */
    private static final class LimitedBody implements HttpResponse.BodySubscriber<byte[]> {
        private final int limit;
        private final CompletableFuture<byte[]> result = new CompletableFuture<>();
        private final ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        private Flow.Subscription subscription;

        LimitedBody(int limit) {
            this.limit = limit;
        }

        @Override
        public CompletionStage<byte[]> getBody() {
            return result;
        }

        @Override
        public void onSubscribe(Flow.Subscription s) {
            subscription = s;
            s.request(Long.MAX_VALUE);
        }

        @Override
        public void onNext(List<ByteBuffer> items) {
            if (result.isDone()) {
                return;
            }
            for (ByteBuffer b : items) {
                if (buffer.size() + b.remaining() > limit) {
                    subscription.cancel();
                    result.completeExceptionally(new TooLarge());
                    return;
                }
                byte[] chunk = new byte[b.remaining()];
                b.get(chunk);
                buffer.writeBytes(chunk);
            }
        }

        @Override
        public void onError(Throwable t) {
            result.completeExceptionally(t);
        }

        @Override
        public void onComplete() {
            result.complete(buffer.toByteArray());
        }
    }
}
