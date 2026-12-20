package com.faze.burp.api;

import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
import com.google.gson.JsonPrimitive;

/** Gateway envelope {@code {"Error": int, "Function": str, "Data": any}}. */
public record ApiResponse(int error, String function, JsonElement data) {

    public static final int OK = 0;
    public static final int ERR = 1;
    public static final int DB_ERR = 2;
    public static final int ACCESS_ERR = 4;
    public static final int LIMIT_ERR = 9;

    public ApiResponse {
        data = data == null ? JsonNull.INSTANCE : data;
    }

    public boolean ok() {
        return error == OK;
    }

    public static final long MAX_RETRY_AFTER_SECONDS = 3600;

    /** Human-readable message from {@code Data} when it is a string or carries a string {@code message}. */
    public String message() {
        if (data.isJsonPrimitive()) {
            return data.getAsString();
        }
        if (data.isJsonObject() && data.getAsJsonObject().get("message") instanceof JsonPrimitive p) {
            return p.getAsString();
        }
        return "";
    }

    /** Seconds from {@code Data.retry_after} (clamped to 1..3600), or {@code fallback}. */
    public long retryAfterSeconds(long fallback) {
        if (data.isJsonObject() && data.getAsJsonObject().get("retry_after") instanceof JsonPrimitive p) {
            try {
                return Math.max(1, Math.min(MAX_RETRY_AFTER_SECONDS, p.getAsLong()));
            } catch (RuntimeException e) {
                return fallback;
            }
        }
        return fallback;
    }
}
