package com.faze.burp.sync;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Last {@value #CAPACITY} capture outcomes plus running counters. Writers are the HTTP handler and
 * the upload worker; the UI polls {@link #version()} at a fixed rate and copies a snapshot.
 */
public final class TrafficLog {

    public static final int CAPACITY = 500;

    public enum Outcome { QUEUED, ACCEPTED, DUPLICATE, REJECTED, RETRYING, DROPPED }

    public record Entry(Instant time, String source, String method, String url, int status,
                        Outcome outcome, String detail) {
    }

    private final Entry[] ring = new Entry[CAPACITY];
    private int next;
    private int size;
    private final AtomicLong version = new AtomicLong();
    private final AtomicLong queued = new AtomicLong();
    private final AtomicLong accepted = new AtomicLong();
    private final AtomicLong rejected = new AtomicLong();
    private final AtomicLong dropped = new AtomicLong();
    private final AtomicLong skippedOutOfScope = new AtomicLong();
    private final AtomicLong duplicates = new AtomicLong();

    public synchronized void add(Entry entry) {
        ring[next] = entry;
        next = (next + 1) % CAPACITY;
        size = Math.min(CAPACITY, size + 1);
        switch (entry.outcome()) {
            case QUEUED -> queued.incrementAndGet();
            case ACCEPTED -> accepted.incrementAndGet();
            case DUPLICATE -> {
                if ("already stored".equals(entry.detail())) {
                    accepted.incrementAndGet();
                } else {
                    duplicates.incrementAndGet();
                }
            }
            case REJECTED -> rejected.incrementAndGet();
            case DROPPED -> dropped.incrementAndGet();
            default -> {
            }
        }
        version.incrementAndGet();
    }

    public void countSkipped() {
        skippedOutOfScope.incrementAndGet();
    }

    /** Newest first. */
    public synchronized List<Entry> snapshot() {
        List<Entry> out = new ArrayList<>(size);
        for (int i = 1; i <= size; i++) {
            out.add(ring[(next - i + CAPACITY) % CAPACITY]);
        }
        return out;
    }

    /** Forget everything shown to the user, counters included (called on logout so a new login starts clean). */
    public synchronized void clear() {
        java.util.Arrays.fill(ring, null);
        next = 0;
        size = 0;
        queued.set(0);
        accepted.set(0);
        rejected.set(0);
        dropped.set(0);
        skippedOutOfScope.set(0);
        duplicates.set(0);
        version.incrementAndGet();
    }

    public long version() {
        return version.get();
    }

    public long queued() {
        return queued.get();
    }

    public long accepted() {
        return accepted.get();
    }

    public long rejected() {
        return rejected.get();
    }

    public long dropped() {
        return dropped.get();
    }

    public long skippedOutOfScope() {
        return skippedOutOfScope.get();
    }

    /** Pairs dropped locally because the same redacted request and response were already queued. */
    public long duplicates() {
        return duplicates.get();
    }
}
