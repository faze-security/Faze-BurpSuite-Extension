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
import java.util.Base64;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Reads the latest GitHub release and downloads its JAR after the published SHA-256 matches.
 * No FAZE credential is sent. Redirects are followed only onto the release host allowlist.
 */
public final class UpdateClient {

    static final int MAX_METADATA_BYTES = 1024 * 1024;
    static final int MAX_SHA_BYTES = 4096;
    static final int MAX_JAR_BYTES = 16 * 1024 * 1024;
    private static final int MAX_REDIRECTS = 5;

    public enum Kind { UP_TO_DATE, NO_RELEASE, AVAILABLE }

    public record CheckResult(Kind kind, ExtensionVersion remote, ReleaseOffer offer) {
    }

    private final HttpClient http;
    private final URI versionUri;
    private final URI latest;
    private final boolean offerDownload;
    private final boolean loopbackHttp;

    public UpdateClient() {
        this(UpdateHosts.versionUri(BuildInfo.updateBranch()), UpdateHosts.LATEST,
                BuildInfo.releaseDownloadAllowed(), false);
    }

    /** Test client. Loopback HTTP is accepted only here, never by the production constructor. */
    UpdateClient(URI versionUri, boolean loopbackHttp) {
        this(versionUri, versionUri.resolve("/releases/latest"), true, loopbackHttp);
    }

    UpdateClient(URI versionUri, URI latest, boolean offerDownload, boolean loopbackHttp) {
        this.versionUri = versionUri;
        this.latest = latest;
        this.offerDownload = offerDownload;
        this.loopbackHttp = loopbackHttp;
        this.http = HttpClient.newBuilder()
                .followRedirects(HttpClient.Redirect.NEVER)
                .connectTimeout(Duration.ofSeconds(5))
                .build();
    }

    public void close() {
        http.shutdownNow();
    }

    /**
     * Reads {@code VERSION} from this JAR's branch. Production may also offer the matching
     * GitHub release for download. Staging and dev only report the branch version.
     */
    public CheckResult check() throws UpdateException {
        HttpResult result = get(versionUri, true, MAX_METADATA_BYTES, 20);
        if (result.status == 404) {
            return new CheckResult(Kind.NO_RELEASE, null, null);
        }
        if (result.status != 200) {
            throw new UpdateException(result.status == 403 || result.status == 429
                    ? "GitHub refused the update check. Try again later."
                    : "Update check failed (HTTP " + result.status + ").");
        }
        ExtensionVersion remote = parseVersionFile(new String(result.body, StandardCharsets.UTF_8));
        ExtensionVersion current = ExtensionVersion.parse(BuildInfo.version()).orElse(new ExtensionVersion(0, 0, 0));
        if (remote.compareTo(current) <= 0) {
            return new CheckResult(Kind.UP_TO_DATE, remote, null);
        }
        return new CheckResult(Kind.AVAILABLE, remote, offerDownload ? releaseFor(remote) : null);
    }

    /** A release is offered only when its tag matches the newer branch version. */
    private ReleaseOffer releaseFor(ExtensionVersion remote) {
        try {
            HttpResult result = get(latest, true, MAX_METADATA_BYTES, 20);
            if (result.status != 200) {
                return null;
            }
            ReleaseOffer offer = parseRelease(new String(result.body, StandardCharsets.UTF_8), loopbackHttp);
            return offer.version().equals(remote) ? offer : null;
        } catch (UpdateException e) {
            return null;
        }
    }

    static ExtensionVersion parseVersionFile(String json) throws UpdateException {
        JsonObject root;
        try {
            root = JsonParser.parseString(json).getAsJsonObject();
        } catch (JsonParseException | IllegalStateException e) {
            throw new UpdateException("GitHub returned an unreadable VERSION file.", e);
        }
        if (!"base64".equals(text(root, "encoding"))) {
            throw new UpdateException("GitHub returned an unreadable VERSION file.");
        }
        String encoded = text(root, "content").replaceAll("\\s", "");
        String decoded;
        try {
            decoded = new String(Base64.getDecoder().decode(encoded), StandardCharsets.UTF_8).strip();
        } catch (IllegalArgumentException e) {
            throw new UpdateException("GitHub returned an unreadable VERSION file.", e);
        }
        return ExtensionVersion.parse(decoded)
                .orElseThrow(() -> new UpdateException("The VERSION file on this branch is not a version."));
    }

    /**
     * Downloads the JAR and its checksum into {@code directory}. The running extension file is
     * left unchanged. A hash mismatch does not leave a JAR behind.
     */
    public Path download(ReleaseOffer offer, Path directory, Path runningJar) throws UpdateException {
        if (offer == null || directory == null) {
            throw new UpdateException("Nothing to download.");
        }
        if (offer.jarBytes() > MAX_JAR_BYTES) {
            throw new UpdateException("The published JAR is larger than this extension will download.");
        }
        byte[] shaBody = get(offer.sha256Url(), false, MAX_SHA_BYTES, 20).requireOk("checksum");
        String expected = parseSha256(new String(shaBody, StandardCharsets.UTF_8), offer.version().jarName());
        byte[] jar = get(offer.jarUrl(), false, MAX_JAR_BYTES, 60).requireOk("JAR");
        if (jar.length < 4 || jar[0] != 'P' || jar[1] != 'K') {
            throw new UpdateException("The download is not a JAR.");
        }
        if (!sha256(jar).equals(expected)) {
            throw new UpdateException("The downloaded JAR does not match the published SHA-256.");
        }
        Path partial = null;
        try {
            Files.createDirectories(directory);
            Path target = directory.resolve(offer.version().jarName()).toAbsolutePath().normalize();
            if (runningJar != null && target.equals(runningJar.toAbsolutePath().normalize())) {
                throw new UpdateException("The download would replace the JAR Burp is using.");
            }
            partial = directory.resolve(offer.version().jarName() + ".part");
            Files.write(partial, jar);
            try {
                Files.move(partial, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(partial, target, StandardCopyOption.REPLACE_EXISTING);
            }
            partial = null;
            Files.writeString(directory.resolve(offer.version().sha256Name()),
                    expected + "  " + offer.version().jarName() + "\n");
            return target;
        } catch (IOException e) {
            throw new UpdateException("Could not save the new JAR.", e);
        } finally {
            if (partial != null) {
                try {
                    Files.deleteIfExists(partial);
                } catch (IOException ignored) {
                    // the failed download is already reported
                }
            }
        }
    }

    static ReleaseOffer parseRelease(String json, boolean loopbackHttp) throws UpdateException {
        JsonObject root;
        try {
            root = JsonParser.parseString(json).getAsJsonObject();
        } catch (JsonParseException | IllegalStateException e) {
            throw new UpdateException("GitHub returned an unreadable release.", e);
        }
        if (bool(root, "draft") || bool(root, "prerelease")) {
            throw new UpdateException("The latest GitHub release is not a published version.");
        }
        ExtensionVersion version = ExtensionVersion.parse(text(root, "tag_name"))
                .orElseThrow(() -> new UpdateException("The latest release tag is not a version."));
        JsonArray assets = root.get("assets") instanceof JsonArray a ? a : new JsonArray();
        URI jar = null;
        URI sha = null;
        long jarBytes = -1;
        for (JsonElement el : assets) {
            if (!(el instanceof JsonObject asset)) {
                continue;
            }
            String name = text(asset, "name");
            String url = text(asset, "browser_download_url");
            if (version.jarName().equals(name)) {
                jar = downloadUri(url, loopbackHttp);
                jarBytes = number(asset, "size");
            } else if (version.sha256Name().equals(name)) {
                sha = downloadUri(url, loopbackHttp);
            }
        }
        if (jar == null || sha == null) {
            throw new UpdateException("The latest release does not include the production JAR and its SHA-256.");
        }
        if (jarBytes < 1 || jarBytes > MAX_JAR_BYTES) {
            throw new UpdateException("The published JAR size is outside the download limit.");
        }
        return new ReleaseOffer(version, jar, sha, jarBytes);
    }

    static String parseSha256(String text, String jarName) throws UpdateException {
        if (text == null) {
            throw new UpdateException("The published SHA-256 is empty.");
        }
        String line = text.strip().split("\\R", 2)[0].strip();
        String[] parts = line.split("\\s+");
        if (parts.length == 0 || !parts[0].matches("[0-9a-fA-F]{64}")) {
            throw new UpdateException("The published SHA-256 is not valid.");
        }
        if (parts.length > 1) {
            String named = parts[parts.length - 1];
            if (named.startsWith("*")) {
                named = named.substring(1);
            }
            if (!jarName.equals(named)) {
                throw new UpdateException("The published SHA-256 names a different file.");
            }
        }
        return parts[0].toLowerCase(Locale.ROOT);
    }

    private static URI downloadUri(String url, boolean loopback) throws UpdateException {
        URI uri;
        try {
            uri = URI.create(url);
        } catch (IllegalArgumentException | NullPointerException e) {
            throw new UpdateException("The release download URL is not valid.", e);
        }
        if (!UpdateHosts.allowed(uri, false, loopback)) {
            throw new UpdateException("The release download URL is not a GitHub release file.");
        }
        return uri;
    }

    private HttpResult get(URI start, boolean metadata, int limit, long timeoutSeconds) throws UpdateException {
        URI current = start;
        for (int hop = 0; hop <= MAX_REDIRECTS; hop++) {
            boolean allowed = metadata
                    ? UpdateHosts.allowed(current, true, loopbackHttp)
                    : UpdateHosts.allowed(current, false, loopbackHttp);
            if (!allowed) {
                throw new UpdateException("The update address is not allowed.");
            }
            HttpResponse<byte[]> response = send(current, limit, timeoutSeconds);
            int status = response.statusCode();
            if (status >= 300 && status < 400) {
                if (metadata) {
                    throw new UpdateException("The update check was redirected.");
                }
                String location = response.headers().firstValue("Location").orElse("");
                URI next;
                try {
                    next = current.resolve(location);
                } catch (IllegalArgumentException e) {
                    throw new UpdateException("GitHub returned an unusable redirect.", e);
                }
                if (!UpdateHosts.allowed(next, false, loopbackHttp)) {
                    throw new UpdateException("The update redirect left the allowed GitHub hosts.");
                }
                current = next;
                continue;
            }
            return new HttpResult(status, response.body() == null ? new byte[0] : response.body());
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

    static String sha256(byte[] bytes) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static boolean bool(JsonObject o, String key) {
        return o.get(key) != null && o.get(key).isJsonPrimitive() && o.get(key).getAsBoolean();
    }

    private static String text(JsonObject o, String key) {
        return o.get(key) != null && o.get(key).isJsonPrimitive() ? o.get(key).getAsString() : "";
    }

    private static long number(JsonObject o, String key) {
        try {
            return o.get(key) != null && o.get(key).isJsonPrimitive() ? o.get(key).getAsLong() : -1;
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    private record HttpResult(int status, byte[] body) {
        byte[] requireOk(String what) throws UpdateException {
            if (status != 200) {
                throw new UpdateException("Could not download the " + what + " (HTTP " + status + ").");
            }
            return body;
        }
    }

    public static final class UpdateException extends Exception {
        public UpdateException(String message) {
            super(message);
        }

        public UpdateException(String message, Throwable cause) {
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
