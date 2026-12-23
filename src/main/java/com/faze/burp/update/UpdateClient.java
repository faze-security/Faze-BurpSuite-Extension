package com.faze.burp.update;

import com.faze.burp.settings.BuildInfo;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.google.gson.JsonParser;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Finds the newest GitHub release of one channel and downloads it into an {@link UpdateStore}. The JAR is
 * fetched only after its manifest's signature is verified. No FAZE credential is sent. Redirects are followed
 * only onto the release host allowlist.
 */
final class UpdateClient {

    private static final int MAX_METADATA_BYTES = 4 * 1024 * 1024;
    private static final int MAX_REDIRECTS = 5;

    private final HttpClient http;
    private final String channel;
    private final URI metadata;
    private final boolean loopbackHttp;

    UpdateClient(String channel) {
        this(channel, UpdateHosts.metadata(channel), false);
    }

    /** Loopback HTTP is accepted only in tests, never by the production constructor. */
    UpdateClient(String channel, URI metadata, boolean loopbackHttp) {
        this.channel = channel;
        this.metadata = metadata;
        this.loopbackHttp = loopbackHttp;
        this.http = HttpClient.newBuilder()
                .followRedirects(HttpClient.Redirect.NEVER)
                .connectTimeout(Duration.ofSeconds(5))
                .build();
    }

    void close() {
        http.shutdownNow();
    }

    /** The newest published release of this channel, by its git tag, or null when there is none. */
    ReleaseOffer newest() throws UpdateException {
        HttpResult result = get(metadata, true, MAX_METADATA_BYTES, 20);
        if (result.status == 404) {
            return null;
        }
        if (result.status != 200) {
            throw new UpdateException(result.status == 403 || result.status == 429
                    ? "GitHub refused the update check. Try again later."
                    : "The update check failed (HTTP " + result.status + ").");
        }
        JsonElement root;
        try {
            root = JsonParser.parseString(new String(result.body, StandardCharsets.UTF_8));
        } catch (JsonParseException e) {
            throw new UpdateException("GitHub returned an unreadable release.", e);
        }
        JsonArray releases = new JsonArray();
        if (root instanceof JsonArray list) {
            releases = list;
        } else {
            releases.add(root);
        }
        ReleaseOffer newest = null;
        for (JsonElement el : releases) {
            ReleaseOffer offer = el instanceof JsonObject o ? parse(o) : null;
            if (offer != null && (newest == null || offer.version().compareTo(newest.version()) > 0)) {
                newest = offer;
            }
        }
        return newest;
    }

    /** Null for drafts, other channels and tags that are not versions. */
    private ReleaseOffer parse(JsonObject release) {
        ExtensionVersion version = ExtensionVersion.parse(text(release, "tag_name")).orElse(null);
        if (version == null || !version.channel().equals(channel) || bool(release, "draft")) {
            return null;
        }
        URI jar = null;
        URI manifest = null;
        for (JsonElement el : release.get("assets") instanceof JsonArray a ? a : new JsonArray()) {
            if (el instanceof JsonObject asset) {
                if (version.jarName().equals(text(asset, "name"))) {
                    jar = downloadUri(text(asset, "browser_download_url"));
                } else if (version.manifestName().equals(text(asset, "name"))) {
                    manifest = downloadUri(text(asset, "browser_download_url"));
                }
            }
        }
        return jar == null || manifest == null ? new ReleaseOffer(version, null, null)
                : new ReleaseOffer(version, jar, manifest);
    }

    /**
     * Verifies the release and stores it. Nothing is stored when the signature or the hash is wrong, or when the
     * release needs a newer loader than {@code loader}; the caller has to check the latter.
     */
    SignedRelease download(ReleaseOffer offer, UpdateStore store, int loader) throws UpdateException {
        if (offer.jarUrl() == null) {
            throw new UpdateException("Version " + offer.version() + " was published without a signature.");
        }
        byte[] manifest = get(offer.manifestUrl(), false, SignedRelease.MAX_BYTES, 20).requireOk();
        SignedRelease release = store.verify(manifest)
                .filter(r -> r.version().equals(offer.version()))
                .orElseThrow(() -> new UpdateException("Version " + offer.version()
                        + " is not signed by FAZE, so it was not downloaded."));
        if (release.loader() > loader) {
            return release;
        }
        byte[] jar = get(offer.jarUrl(), false, UpdateStore.MAX_JAR_BYTES, 120).requireOk();
        if (!release.matches(jar)) {
            throw new UpdateException("The download of version " + offer.version() + " was damaged.");
        }
        try {
            store.save(release, manifest, jar);
        } catch (IOException e) {
            throw new UpdateException("Could not save version " + offer.version() + " in " + store.directory() + ".", e);
        }
        return release;
    }

    private URI downloadUri(String url) {
        try {
            URI uri = URI.create(url);
            return UpdateHosts.allowed(uri, false, loopbackHttp) ? uri : null;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private HttpResult get(URI start, boolean isMetadata, int limit, long timeoutSeconds) throws UpdateException {
        URI current = start;
        for (int hop = 0; hop <= MAX_REDIRECTS; hop++) {
            if (!UpdateHosts.allowed(current, isMetadata, loopbackHttp)) {
                throw new UpdateException("The update left the allowed GitHub hosts.");
            }
            HttpResponse<byte[]> response = send(current, limit, timeoutSeconds);
            int status = response.statusCode();
            if (status < 300 || status >= 400) {
                return new HttpResult(status, response.body() == null ? new byte[0] : response.body());
            }
            if (isMetadata) {
                throw new UpdateException("The update check was redirected.");
            }
            try {
                current = current.resolve(response.headers().firstValue("Location").orElse(""));
            } catch (IllegalArgumentException e) {
                throw new UpdateException("GitHub returned an unusable redirect.", e);
            }
        }
        throw new UpdateException("The update download redirected too many times.");
    }

    private HttpResponse<byte[]> send(URI uri, int limit, long timeoutSeconds) throws UpdateException {
        HttpRequest request = HttpRequest.newBuilder(uri)
                .timeout(Duration.ofSeconds(timeoutSeconds))
                .header("Accept", "application/vnd.github+json, application/octet-stream")
                .header("User-Agent", "FAZE-Burp-Extension/" + BuildInfo.version())
                .header("X-GitHub-Api-Version", "2022-11-28")
                .GET()
                .build();
        CompletableFuture<HttpResponse<byte[]>> pending = http.sendAsync(request, info -> new LimitedBody(limit));
        try {
            return pending.get(timeoutSeconds, TimeUnit.SECONDS);
        } catch (TimeoutException e) {
            pending.cancel(true);
            throw new UpdateException("The update request timed out.", e);
        } catch (ExecutionException e) {
            Throwable cause = e.getCause() == null ? e : e.getCause();
            if (cause instanceof TooLarge) {
                throw new UpdateException("The update response is too large.", cause);
            }
            throw new UpdateException("Could not reach GitHub.", cause);
        } catch (InterruptedException e) {
            pending.cancel(true);
            Thread.currentThread().interrupt();
            throw new UpdateException("The update request was stopped.", e);
        }
    }

    private static boolean bool(JsonObject o, String key) {
        return o.get(key) != null && o.get(key).isJsonPrimitive() && o.get(key).getAsBoolean();
    }

    private static String text(JsonObject o, String key) {
        return o.get(key) != null && o.get(key).isJsonPrimitive() ? o.get(key).getAsString() : "";
    }

    private record HttpResult(int status, byte[] body) {
        byte[] requireOk() throws UpdateException {
            if (status != 200) {
                throw new UpdateException("The update download failed (HTTP " + status + ").");
            }
            return body;
        }
    }

    static final class UpdateException extends Exception {
        UpdateException(String message) {
            super(message);
        }

        UpdateException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    private static final class TooLarge extends IOException {
        TooLarge() {
            super("response too large");
        }
    }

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
