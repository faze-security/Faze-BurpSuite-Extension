package com.faze.burp.capture;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Holds redacted requests until Burp delivers the matching status code (same {@code messageId}).
 * Bounded by entry count, bytes and age; anything evicted is handed back as a request-only record
 * so nothing in scope is silently lost.
 */
public final class PairingStore {

    public static final int MAX_ENTRIES = 256;
    public static final long MAX_BYTES = 2L * 1024 * 1024;
    public static final long TTL_MILLIS = 60_000;

    public record Pending(String captureId, String source, String method, String url, byte[] request,
                          boolean requestTruncated, Instant capturedAt, long assetId, String assetLabel,
                          long generation) {
        long bytes() {
            return request.length + 256L + url.length() * 2L;
        }

        /** The upload schema still has the response fields, so they are sent empty. */
        CaptureRecord toRecord(int statusCode) {
            return new CaptureRecord(captureId, source, method, url, statusCode, request, new byte[0],
                    requestTruncated, false, capturedAt, assetId, assetLabel, generation);
        }

        CaptureRecord requestOnly() {
            return toRecord(0);
        }
    }

    private final Map<Integer, Pending> entries = new LinkedHashMap<>();
    private final MemoryBudget budget;
    private final Clock clock;
    private long bytes;

    public PairingStore(MemoryBudget budget, Clock clock) {
        this.budget = budget;
        this.clock = clock;
    }

    /**
     * Returns records evicted to make room (request-only). If the budget cannot hold the new entry
     * even after eviction, the entry itself comes back as a request-only record.
     */
    public synchronized List<CaptureRecord> put(int messageId, Pending pending) {
        List<CaptureRecord> evicted = new ArrayList<>(expireLocked());
        Pending previous = entries.remove(messageId);
        if (previous != null) {
            releaseLocked(previous);
            evicted.add(previous.requestOnly());
        }
        long size = pending.bytes();
        if (size > MAX_BYTES) {
            evicted.add(pending.requestOnly());
            return evicted;
        }
        while (!entries.isEmpty() && (entries.size() >= MAX_ENTRIES || bytes + size > MAX_BYTES)) {
            evicted.add(removeEldestLocked().requestOnly());
        }
        if (!budget.tryReserve(size)) {
            evicted.add(pending.requestOnly());
            return evicted;
        }
        entries.put(messageId, pending);
        bytes += size;
        return evicted;
    }

    public synchronized Pending take(int messageId) {
        Pending pending = entries.remove(messageId);
        if (pending != null) {
            releaseLocked(pending);
        }
        return pending;
    }

    public synchronized List<CaptureRecord> expire() {
        return expireLocked();
    }

    public synchronized List<CaptureRecord> drain() {
        List<CaptureRecord> out = new ArrayList<>();
        for (Pending p : entries.values()) {
            budget.release(p.bytes());
            out.add(p.requestOnly());
        }
        entries.clear();
        bytes = 0;
        return out;
    }

    public synchronized int size() {
        return entries.size();
    }

    public synchronized long bytes() {
        return bytes;
    }

    private List<CaptureRecord> expireLocked() {
        List<CaptureRecord> out = new ArrayList<>();
        Instant cutoff = clock.instant().minusMillis(TTL_MILLIS);
        Iterator<Pending> it = entries.values().iterator();
        while (it.hasNext()) {
            Pending p = it.next();
            if (!p.capturedAt().isBefore(cutoff)) {
                break;
            }
            it.remove();
            bytes -= p.bytes();
            budget.release(p.bytes());
            out.add(p.requestOnly());
        }
        return out;
    }

    private Pending removeEldestLocked() {
        Iterator<Map.Entry<Integer, Pending>> it = entries.entrySet().iterator();
        Pending eldest = it.next().getValue();
        it.remove();
        releaseLocked(eldest);
        return eldest;
    }

    private void releaseLocked(Pending p) {
        bytes -= p.bytes();
        budget.release(p.bytes());
    }
}
