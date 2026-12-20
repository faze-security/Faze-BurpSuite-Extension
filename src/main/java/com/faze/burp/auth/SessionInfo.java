package com.faze.burp.auth;

import com.faze.burp.scope.ScopeAsset;
import com.faze.burp.scope.ScopeMatcher;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonPrimitive;

import java.util.ArrayList;
import java.util.List;

/** Parsed {@code BurpGetSession} data. Unknown fields are ignored; missing ones fail closed. */
public record SessionInfo(String artName, String artUuid, boolean canIngest, String role,
                          ScopeMatcher scope, int maxRecords, long maxBatchBytes, int skippedAssets) {

    public static final int CLIENT_MAX_RECORDS = 100;
    public static final long CLIENT_MAX_BATCH_BYTES = 512L * 1024;
    /** Below this a single typical record would never fit and the queue would stall. */
    public static final long CLIENT_MIN_BATCH_BYTES = 16L * 1024;

    /** {@code previous} supplies the scope when the server answers {@code unchanged: true}. */
    public static SessionInfo parse(JsonElement data, SessionInfo previous) {
        if (data == null || !data.isJsonObject()) {
            throw new IllegalArgumentException("session data missing");
        }
        JsonObject o = data.getAsJsonObject();
        JsonObject art = o.has("art") && o.get("art").isJsonObject() ? o.getAsJsonObject("art") : new JsonObject();
        String name = str(art, "name");
        String uuid = str(art, "uuid");
        boolean canIngest = bool(o, "can_ingest");
        String role = str(o, "role");
        String version = str(o, "scope_version");
        JsonObject limits = o.has("limits") && o.get("limits").isJsonObject() ? o.getAsJsonObject("limits") : new JsonObject();
        int maxRecords = (int) clamp(num(limits, "max_records", CLIENT_MAX_RECORDS), 1, CLIENT_MAX_RECORDS);
        long maxBatch = clamp(num(limits, "max_batch_bytes", CLIENT_MAX_BATCH_BYTES) / 2,
                CLIENT_MIN_BATCH_BYTES, CLIENT_MAX_BATCH_BYTES);

        boolean unchanged = bool(o, "unchanged");
        if (unchanged && previous != null && previous.scope().version().equals(version)) {
            return new SessionInfo(name, uuid, canIngest, role, previous.scope(), maxRecords, maxBatch,
                    previous.skippedAssets());
        }
        List<ScopeAsset> assets = new ArrayList<>();
        int skipped = 0;
        JsonArray rows = o.has("assets") && o.get("assets").isJsonArray() ? o.getAsJsonArray("assets") : new JsonArray();
        for (JsonElement row : rows) {
            if (!row.isJsonObject()) {
                continue;
            }
            JsonObject a = row.getAsJsonObject();
            var parsed = ScopeAsset.parse(num(a, "asset_id", 0), str(a, "asset"), str(a, "protocol"), str(a, "type"));
            if (parsed.isPresent()) {
                assets.add(parsed.get());
            } else {
                skipped++;
            }
        }
        List<String> exclude = new ArrayList<>();
        if (o.has("exclude") && o.get("exclude").isJsonArray()) {
            for (JsonElement e : o.getAsJsonArray("exclude")) {
                if (e.isJsonPrimitive()) {
                    exclude.add(e.getAsString());
                }
            }
        }
        return new SessionInfo(name, uuid, canIngest, role, new ScopeMatcher(assets, exclude, version),
                maxRecords, maxBatch, skipped);
    }

    private static String str(JsonObject o, String key) {
        JsonElement e = o.get(key);
        return e == null || e.isJsonNull() || !e.isJsonPrimitive() ? "" : e.getAsString();
    }

    private static boolean bool(JsonObject o, String key) {
        return o.get(key) instanceof JsonPrimitive p && p.isBoolean() && p.getAsBoolean();
    }

    private static long clamp(long v, long min, long max) {
        return Math.max(min, Math.min(max, v));
    }

    private static long num(JsonObject o, String key, long fallback) {
        JsonElement e = o.get(key);
        try {
            return e == null || e.isJsonNull() ? fallback : e.getAsLong();
        } catch (RuntimeException ex) {
            return fallback;
        }
    }
}
