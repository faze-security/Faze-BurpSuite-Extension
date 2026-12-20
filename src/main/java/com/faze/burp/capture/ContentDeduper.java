package com.faze.burp.capture;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Remembers fingerprints of request/response pairs already queued in this login, so an identical
 * pair is not uploaded again. Bounded: the oldest fingerprint is forgotten first. A pair whose
 * body was truncated is never treated as a duplicate, because the unseen tail may differ.
 * The key uses the redacted bytes, so two captures that differ only in a stripped secret match.
 */
public final class ContentDeduper {

    public static final int CAPACITY = 10_000;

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

    /** True when this pair was already queued in {@code generation}. Truncated pairs are never repeats. */
    public synchronized boolean seen(long generation, CaptureRecord record) {
        switchGeneration(generation);
        if (record.requestTruncated() || record.responseTruncated()) {
            return false;
        }
        return seen.containsKey(fingerprint(record));
    }

    /** Call only after the record is really in the queue, so a record the queue refused can come again. */
    public synchronized void remember(long generation, CaptureRecord record) {
        switchGeneration(generation);
        if (!record.requestTruncated() && !record.responseTruncated()) {
            seen.put(fingerprint(record), Boolean.TRUE);
        }
    }

    public synchronized void clear() {
        seen.clear();
        generation = Long.MIN_VALUE;
    }

    static String fingerprint(CaptureRecord record) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            update(digest, record.method());
            update(digest, record.url());
            update(digest, Integer.toString(record.statusCode()));
            digest.update(record.request());
            digest.update((byte) 0);
            digest.update(record.response());
            return hex(digest.digest());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static void update(MessageDigest digest, String value) {
        digest.update(value.getBytes(StandardCharsets.UTF_8));
        digest.update((byte) 0);
    }

    private static String hex(byte[] bytes) {
        StringBuilder out = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            out.append(Character.forDigit((b >> 4) & 0xF, 16)).append(Character.forDigit(b & 0xF, 16));
        }
        return out.toString();
    }
}
