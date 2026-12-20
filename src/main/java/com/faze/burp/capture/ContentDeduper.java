package com.faze.burp.capture;

import com.faze.burp.scope.Urls;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Remembers request shapes already queued in this login, so the same HTTP request is not uploaded
 * again when only query or body values change. This matches Finder form insert: {@code list_keys}
 * is {@code action;method;param-names}, and the values are stored on the first form only.
 * {@code https://attackit.co.il/?v=1} and {@code https://attackit.co.il/?v=2} are the same shape.
 * A different path, method, or parameter name is kept. The response is not part of the shape.
 * WebSocket messages keep the direction and the exact redacted payload, so a later message is not
 * dropped just because its keys match. A truncated request is never treated as a duplicate.
 */
public final class ContentDeduper {

    public static final int CAPACITY = 10_000;
    static final int MAX_JSON_DEPTH = 32;
    private static final Pattern MULTIPART_NAME = Pattern.compile("(?i)name=\"([^\"]+)\"");

    private final Map<String, Boolean> seen = new LinkedHashMap<>(256, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, Boolean> eldest) {
            return size() > CAPACITY;
        }
    };
    private long generation = Long.MIN_VALUE;

    private void switchGeneration(long generation) {
        if (generation != this.generation) {
            seen.clear();
            this.generation = generation;
        }
    }

    /**
     * Claims this shape for {@code generation}. Returns false when the same shape is already claimed.
     * Truncated requests are never claimed, so they can be captured again.
     */
    public synchronized boolean claim(long generation, CaptureRecord record) {
        switchGeneration(generation);
        if (record.requestTruncated()) {
            return true;
        }
        String key = fingerprint(record);
        if (seen.containsKey(key)) {
            return false;
        }
        seen.put(key, Boolean.TRUE);
        return true;
    }

    /** Drops a claim when the queue refused the record or later evicted it. */
    public synchronized void forget(long generation, CaptureRecord record) {
        if (generation != this.generation || record == null || record.requestTruncated()) {
            return;
        }
        seen.remove(fingerprint(record));
    }

    public synchronized void clear() {
        seen.clear();
        generation = Long.MIN_VALUE;
    }

    static String fingerprint(CaptureRecord record) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(shape(record).getBytes(StandardCharsets.UTF_8));
            return hex(digest.digest());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * HTTP: {@code method;scheme;host;port;path;query-names;body-kind;body-names}. Values are omitted.
     * WebSocket: direction and the exact redacted payload. An unparsed body stays exact.
     */
    static String shape(CaptureRecord record) {
        Optional<Urls.Target> parsed = Urls.parse(record.url());
        if (parsed.isEmpty()) {
            return "exact\n" + record.method() + "\n" + record.url() + "\n"
                    + new String(record.request(), StandardCharsets.ISO_8859_1);
        }
        Urls.Target target = parsed.get();
        if ("WEBSOCKET".equals(record.method())) {
            return "WEBSOCKET;" + target.scheme() + ";" + target.host() + ";" + target.port() + ";"
                    + target.path() + ";" + encodeNames(names(target.query())) + ";"
                    + header(record.request(), "x-faze-ws-direction") + ";"
                    + payload(record.request());
        }
        BodyShape body = bodyShape(record.request());
        return record.method() + ";" + target.scheme() + ";" + target.host() + ";" + target.port() + ";"
                + target.path() + ";" + encodeNames(names(target.query())) + ";" + body.kind + ";" + body.names;
    }

    private static List<String> names(String query) {
        List<String> names = new ArrayList<>();
        if (query == null || query.isEmpty()) {
            return names;
        }
        for (String part : query.split("&", -1)) {
            if (part.isEmpty()) {
                continue;
            }
            int eq = part.indexOf('=');
            names.add(eq < 0 ? part : part.substring(0, eq));
        }
        Collections.sort(names);
        return names;
    }

    /** Length-prefixed names, so {@code a, b} and the pair {@code a}, {@code b} stay different. */
    static String encodeNames(List<String> names) {
        StringBuilder out = new StringBuilder();
        for (String name : names) {
            out.append(name.length()).append(':').append(name).append(',');
        }
        return out.toString();
    }

    private record BodyShape(String kind, String names) {
    }

    private static BodyShape bodyShape(byte[] request) {
        String raw = new String(request == null ? new byte[0] : request, StandardCharsets.ISO_8859_1);
        int split = raw.indexOf("\r\n\r\n");
        String head = split < 0 ? raw : raw.substring(0, split);
        String body = split < 0 ? "" : raw.substring(split + 4);
        if (body.isEmpty()) {
            return new BodyShape("empty", "");
        }
        String type = contentType(head);
        if (type.contains("json") || body.startsWith("{") || body.startsWith("[")) {
            List<String> keys = jsonKeys(body);
            if (keys != null) {
                return new BodyShape("json", encodeNames(keys));
            }
        }
        if (type.contains("multipart/form-data") || head.toLowerCase(Locale.ROOT).contains("multipart/form-data")) {
            List<String> keys = new ArrayList<>();
            Matcher matcher = MULTIPART_NAME.matcher(body);
            while (matcher.find()) {
                keys.add(matcher.group(1));
            }
            Collections.sort(keys);
            return new BodyShape("multipart", encodeNames(keys));
        }
        if (type.contains("application/x-www-form-urlencoded") || looksLikeForm(body)) {
            return new BodyShape("form", encodeNames(names(body)));
        }
        return new BodyShape("raw", body);
    }

    private static boolean looksLikeForm(String body) {
        return body.indexOf('=') > 0 && body.indexOf('\n') < 0 && body.indexOf('{') < 0;
    }

    private static String contentType(String head) {
        for (String line : head.split("\r\n")) {
            int colon = line.indexOf(':');
            if (colon > 0 && line.substring(0, colon).strip().equalsIgnoreCase("content-type")) {
                return line.substring(colon + 1).toLowerCase(Locale.ROOT);
            }
        }
        return "";
    }

    private static String header(byte[] request, String name) {
        String raw = new String(request == null ? new byte[0] : request, StandardCharsets.ISO_8859_1);
        int split = raw.indexOf("\r\n\r\n");
        String head = split < 0 ? raw : raw.substring(0, split);
        for (String line : head.split("\r\n")) {
            int colon = line.indexOf(':');
            if (colon > 0 && line.substring(0, colon).strip().equalsIgnoreCase(name)) {
                return line.substring(colon + 1).strip();
            }
        }
        return "";
    }

    private static String payload(byte[] request) {
        String raw = new String(request == null ? new byte[0] : request, StandardCharsets.ISO_8859_1);
        int split = raw.indexOf("\r\n\r\n");
        return split < 0 ? "" : raw.substring(split + 4);
    }

    /** Key paths only. A key that contains {@code .} is escaped, so {@code user.id} is not {@code user} / {@code id}. */
    private static List<String> jsonKeys(String body) {
        if (deeperThan(body, MAX_JSON_DEPTH)) {
            return null;
        }
        try {
            JsonElement root = JsonParser.parseString(body);
            List<String> keys = new ArrayList<>();
            collectKeys("", root, keys, 0);
            Collections.sort(keys);
            return keys;
        } catch (RuntimeException | StackOverflowError e) {
            return null;
        }
    }

    private static void collectKeys(String prefix, JsonElement element, List<String> keys, int depth) {
        if (depth > MAX_JSON_DEPTH) {
            throw new IllegalArgumentException("json too deep");
        }
        if (element instanceof JsonObject object) {
            for (Map.Entry<String, JsonElement> entry : object.entrySet()) {
                String segment = escape(entry.getKey());
                String path = prefix.isEmpty() ? segment : prefix + "." + segment;
                keys.add(path);
                collectKeys(path, entry.getValue(), keys, depth + 1);
            }
        } else if (element instanceof JsonArray array) {
            for (JsonElement child : array) {
                collectKeys(prefix, child, keys, depth + 1);
            }
        }
    }

    private static String escape(String key) {
        return key.replace("\\", "\\\\").replace(".", "\\.");
    }

    static boolean deeperThan(String body, int max) {
        int depth = 0;
        boolean string = false;
        boolean escape = false;
        for (int i = 0; i < body.length(); i++) {
            char c = body.charAt(i);
            if (string) {
                if (escape) {
                    escape = false;
                } else if (c == '\\') {
                    escape = true;
                } else if (c == '"') {
                    string = false;
                }
                continue;
            }
            if (c == '"') {
                string = true;
            } else if (c == '{' || c == '[') {
                depth++;
                if (depth > max) {
                    return true;
                }
            } else if (c == '}' || c == ']') {
                depth = Math.max(0, depth - 1);
            }
        }
        return false;
    }

    private static String hex(byte[] bytes) {
        StringBuilder out = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            out.append(Character.forDigit((b >> 4) & 0xF, 16)).append(Character.forDigit(b & 0xF, 16));
        }
        return out.toString();
    }
}
