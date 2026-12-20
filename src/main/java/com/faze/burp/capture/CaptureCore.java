package com.faze.burp.capture;

import burp.api.montoya.core.ToolType;
import com.faze.burp.privacy.RedactionPolicy;
import com.faze.burp.privacy.SensitiveNames;

import com.faze.burp.scope.ScopeMatcher;
import com.faze.burp.scope.Urls;
import com.faze.burp.update.UpdateHosts;
import com.faze.burp.sync.CaptureQueue;
import com.faze.burp.sync.TrafficLog;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import java.util.function.BooleanSupplier;
import java.util.function.LongSupplier;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/**
 * Capture decisions, free of Burp runtime objects so they can be unit-tested. Only Proxy,
 * Repeater and Scanner traffic is captured; Intruder and every other tool are always ignored.
 * Nothing here can modify, block or replay a request: the handler always continues unchanged.
 */
public final class CaptureCore {

    /** Same limits the server applies per record; anything else would be rejected there. */
    public static final int MAX_URL_LENGTH = 8192;
    private static final Pattern METHOD_RE = Pattern.compile("^[A-Z]{1,16}$");

    private final BooleanSupplier capturing;
    private final BooleanSupplier webSockets;
    private final Supplier<ScopeMatcher> scope;
    private final LongSupplier generation;
    private final PairingStore pairing;
    private final CaptureQueue queue;
    private final TrafficLog log;
    private final Clock clock;
    private final ContentDeduper deduper;
    private final Supplier<String> apiBase;

    public CaptureCore(BooleanSupplier capturing, Supplier<ScopeMatcher> scope, LongSupplier generation,
                       PairingStore pairing, CaptureQueue queue, TrafficLog log, Clock clock) {
        this(capturing, () -> false, scope, generation, pairing, queue, log, clock);
    }

    public CaptureCore(BooleanSupplier capturing, BooleanSupplier webSockets, Supplier<ScopeMatcher> scope,
                       LongSupplier generation, PairingStore pairing, CaptureQueue queue, TrafficLog log,
                       Clock clock) {
        this(capturing, webSockets, scope, generation, pairing, queue, log, clock, new ContentDeduper());
    }

    public CaptureCore(BooleanSupplier capturing, BooleanSupplier webSockets, Supplier<ScopeMatcher> scope,
                       LongSupplier generation, PairingStore pairing, CaptureQueue queue, TrafficLog log,
                       Clock clock, ContentDeduper deduper) {
        this(capturing, webSockets, scope, generation, pairing, queue, log, clock, deduper, () -> "");
    }

    public CaptureCore(BooleanSupplier capturing, BooleanSupplier webSockets, Supplier<ScopeMatcher> scope,
                       LongSupplier generation, PairingStore pairing, CaptureQueue queue, TrafficLog log,
                       Clock clock, ContentDeduper deduper, Supplier<String> apiBase) {
        this.deduper = deduper;
        this.webSockets = webSockets;
        this.capturing = capturing;
        this.scope = scope;
        this.generation = generation;
        this.pairing = pairing;
        this.queue = queue;
        this.log = log;
        this.clock = clock;
        this.apiBase = apiBase;
    }

    public static String sourceOf(ToolType tool) {
        if (tool == null) {
            return null;
        }
        return switch (tool) {
            case PROXY -> "PROXY";
            case REPEATER -> "REPEATER";
            case SCANNER -> "SCANNER";
            default -> null;
        };
    }

    /** Cheap pre-check the handler runs before touching the request at all. */
    public boolean wants(ToolType tool) {
        return capturing.getAsBoolean() && sourceOf(tool) != null;
    }

    /**
     * {@code url} and {@code method} are suppliers so nothing is read for ignored tools, and
     * {@code boundedBytes} is only invoked for in-scope traffic.
     */
    public void onRequest(int messageId, ToolType tool, Supplier<String> url, Supplier<String> method,
                          Supplier<byte[]> boundedBytes) {
        if (!wants(tool)) {
            return;
        }
        long gen = generation.getAsLong();
        String target = url.get();
        if (isFazeApi(target) || UpdateHosts.isUpdateTraffic(target)) {
            log.countSkipped();
            return;
        }
        ScopeMatcher.Decision decision = scope.get().decide(target);
        if (!decision.inScope()) {
            log.countSkipped();
            return;
        }
        String rawMethod = method.get();
        String verb = rawMethod == null ? "" : rawMethod.toUpperCase(Locale.ROOT);
        String safeUrl = SensitiveNames.redactQuery(target);
        if (!METHOD_RE.matcher(verb).matches() || safeUrl.length() > MAX_URL_LENGTH) {
            log.add(new TrafficLog.Entry(Instant.now(clock), sourceOf(tool), verb, abbreviate(safeUrl), 0,
                    TrafficLog.Outcome.DROPPED, "method or URL not accepted by FAZE"));
            return;
        }
        RedactionPolicy.Result redacted = RedactionPolicy.apply(boundedBytes.get());
        PairingStore.Pending pending = new PairingStore.Pending(UUID.randomUUID().toString(), sourceOf(tool), verb,
                safeUrl, redacted.bytes(), redacted.truncated(), clock.instant(), decision.asset().assetId(),
                decision.asset().asset(), gen);
        enqueue(pairing.put(messageId, pending));
    }

    /** Capture on, WebSocket box ticked. Checked again per message so toggling takes effect at once. */
    public boolean wantsWebSockets() {
        return capturing.getAsBoolean() && webSockets.getAsBoolean();
    }

    /**
     * One WebSocket message, stored in the existing record shape with no schema change: method
     * {@code WEBSOCKET}, the upgrade URL, and a request whose head names the direction and whose body
     * is the payload (so the same header and query redaction applies). The URL goes through the same
     * scope and exclude rules as any request, with ws/wss treated as http/https.
     */
    public void onWebSocketMessage(String upgradeUrl, boolean clientToServer, boolean binary,
                                   Supplier<byte[]> payload) {
        if (!wantsWebSockets() || upgradeUrl == null) {
            return;
        }
        long gen = generation.getAsLong();
        String target = upgradeUrl.startsWith("wss://") ? "https://" + upgradeUrl.substring(6)
                : upgradeUrl.startsWith("ws://") ? "http://" + upgradeUrl.substring(5) : upgradeUrl;
        if (isFazeApi(target) || UpdateHosts.isUpdateTraffic(target)) {
            log.countSkipped();
            return;
        }
        ScopeMatcher.Decision decision = scope.get().decide(target);
        if (!decision.inScope()) {
            log.countSkipped();
            return;
        }
        String safeUrl = SensitiveNames.redactQuery(target);
        if (safeUrl.length() > MAX_URL_LENGTH) {
            log.add(new TrafficLog.Entry(Instant.now(clock), "PROXY", "WEBSOCKET", abbreviate(safeUrl), 0,
                    TrafficLog.Outcome.DROPPED, "URL not accepted by FAZE"));
            return;
        }
        String rest = safeUrl.substring(safeUrl.indexOf("://") + 3);
        int slash = rest.indexOf('/');
        String hostPart = slash < 0 ? rest : rest.substring(0, slash);
        String pathPart = slash < 0 ? "/" : rest.substring(slash);
        // The payload can only be scrubbed as text and only when it is whole: binary frames and frames over
        // the cap are not uploaded (metadata only), because a cut or opaque payload cannot be sanitised safely.
        byte[] body = payload.get();
        String omitted = binary ? "binary" : body.length > RedactionPolicy.MAX_BODY_BYTES ? "too-large" : null;
        byte[] content = omitted != null ? new byte[0]
                : SensitiveNames.redactPayload(new String(body, StandardCharsets.UTF_8)).getBytes(StandardCharsets.UTF_8);
        String head = "WEBSOCKET " + pathPart + " HTTP/1.1\r\nHost: " + hostPart.replaceAll("[\\r\\n]", "")
                + "\r\nX-Faze-Ws-Direction: " + (clientToServer ? "client_to_server" : "server_to_client")
                + "\r\nX-Faze-Ws-Frame: " + (binary ? "binary" : "text")
                + (omitted != null ? "\r\nX-Faze-Ws-Payload: omitted-" + omitted : "") + "\r\n\r\n";
        byte[] headBytes = head.getBytes(StandardCharsets.ISO_8859_1);
        byte[] message = new byte[headBytes.length + content.length];
        System.arraycopy(headBytes, 0, message, 0, headBytes.length);
        System.arraycopy(content, 0, message, headBytes.length, content.length);
        RedactionPolicy.Result redacted = RedactionPolicy.apply(message);
        PairingStore.Pending pending = new PairingStore.Pending(UUID.randomUUID().toString(), "PROXY", "WEBSOCKET",
                safeUrl, redacted.bytes(), redacted.truncated() || omitted != null, clock.instant(),
                decision.asset().assetId(), decision.asset().asset(), gen);
        enqueue(List.of(pending.toRecord(0, new byte[0], false)));
    }

    public void onResponse(int messageId, int statusCode, Supplier<byte[]> boundedBytes) {
        PairingStore.Pending pending = pairing.take(messageId);
        if (pending == null) {
            return;
        }
        RedactionPolicy.Result redacted = RedactionPolicy.apply(boundedBytes.get());
        enqueue(List.of(pending.toRecord(statusCode, redacted.bytes(), redacted.truncated())));
    }

    /** Periodic: requests whose response never arrived are uploaded request-only. */
    public void expirePending() {
        enqueue(pairing.expire());
    }

    public void flushPending() {
        enqueue(pairing.drain());
    }

    private void enqueue(List<CaptureRecord> records) {
        for (CaptureRecord r : records) {
            if (r.generation() != generation.getAsLong()) {
                continue;
            }
            if (!deduper.claim(r.generation(), r)) {
                log.add(new TrafficLog.Entry(Instant.now(clock), r.source(), r.method(), r.url(), r.statusCode(),
                        TrafficLog.Outcome.DUPLICATE, "same parameters, not sent"));
                continue;
            }
            CaptureQueue.Admission admission = queue.admit(r);
            for (CaptureRecord dropped : admission.evicted()) {
                deduper.forget(dropped.generation(), dropped);
            }
            if (admission.kept()) {
                log.add(new TrafficLog.Entry(Instant.now(clock), r.source(), r.method(), r.url(), r.statusCode(),
                        TrafficLog.Outcome.QUEUED, r.response().length == 0 ? "request only" : ""));
            } else {
                // The claim is released so a record the queue refused can be captured again.
                deduper.forget(r.generation(), r);
                log.add(new TrafficLog.Entry(Instant.now(clock), r.source(), r.method(), r.url(), r.statusCode(),
                        TrafficLog.Outcome.DROPPED, "does not fit in the queue"));
            }
            for (int i = 0; i < admission.evicted().size(); i++) {
                log.add(new TrafficLog.Entry(Instant.now(clock), "", "", "", 0, TrafficLog.Outcome.DROPPED,
                        "queue full, oldest record dropped"));
            }
        }
    }

    private static String abbreviate(String url) {
        return url.length() <= 200 ? url : url.substring(0, 200) + "...";
    }

    /** Same host and port as the FAZE API this extension is logged into. Other ports on that host stay capturable. */
    private boolean isFazeApi(String url) {
        String base = apiBase.get();
        if (base == null || base.isBlank() || url == null) {
            return false;
        }
        OptionalHost api = hostPort(base);
        OptionalHost target = hostPort(url);
        return api != null && target != null && api.host.equals(target.host) && api.port == target.port;
    }

    private static OptionalHost hostPort(String url) {
        return Urls.parse(url).map(t -> new OptionalHost(t.host(), t.port())).orElse(null);
    }

    private record OptionalHost(String host, int port) {
    }
}
