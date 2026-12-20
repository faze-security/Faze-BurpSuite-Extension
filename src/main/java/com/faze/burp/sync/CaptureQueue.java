package com.faze.burp.sync;

import com.faze.burp.capture.CaptureRecord;
import com.faze.burp.capture.MemoryBudget;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Bounded FIFO between the HTTP handler and the single upload worker. When full the oldest
 * record is dropped (counted) so Burp's own traffic is never slowed down.
 */
public final class CaptureQueue {

    public static final int MAX_RECORDS = 512;
    public static final long MAX_BYTES = 8L * 1024 * 1024;

    private final Deque<CaptureRecord> records = new ArrayDeque<>();
    private final MemoryBudget budget;
    private final AtomicLong dropped = new AtomicLong();
    private long bytes;

    public CaptureQueue(MemoryBudget budget) {
        this.budget = budget;
    }

    /** Records removed to make room, and whether {@code record} itself was kept. */
    public record Admission(boolean kept, List<CaptureRecord> evicted) {
    }

    /** Returns how many records were dropped to make room (or 1 if this record itself did not fit). */
    public synchronized int offer(CaptureRecord record) {
        Admission admission = admit(record);
        return admission.evicted().size() + (admission.kept() ? 0 : 1);
    }

    /** Queues {@code record}, returning every older record dropped to make room. */
    public synchronized Admission admit(CaptureRecord record) {
        long size = record.memoryBytes();
        if (size > MAX_BYTES) {
            dropped.incrementAndGet();
            return new Admission(false, List.of());
        }
        List<CaptureRecord> evicted = new ArrayList<>();
        while (!records.isEmpty() && (records.size() >= MAX_RECORDS || bytes + size > MAX_BYTES)) {
            evicted.add(dropFirst());
        }
        while (!budget.tryReserve(size)) {
            if (records.isEmpty()) {
                dropped.addAndGet(evicted.size() + 1L);
                return new Admission(false, List.copyOf(evicted));
            }
            evicted.add(dropFirst());
        }
        records.addLast(record);
        bytes += size;
        dropped.addAndGet(evicted.size());
        notifyAll();
        return new Admission(true, List.copyOf(evicted));
    }

    /** True when {@code record} is the most recently queued one, i.e. the last {@link #offer} kept it. */
    public synchronized boolean isNewest(CaptureRecord record) {
        return records.peekLast() == record;
    }

    /** Put records that must be retried back at the head, oldest first. Returns the ones that no longer fit. */
    public synchronized List<CaptureRecord> requeueFront(List<CaptureRecord> retry) {
        List<CaptureRecord> lost = new ArrayList<>();
        for (int i = retry.size() - 1; i >= 0; i--) {
            CaptureRecord record = retry.get(i);
            long size = record.memoryBytes();
            if (records.size() >= MAX_RECORDS || bytes + size > MAX_BYTES || !budget.tryReserve(size)) {
                dropped.incrementAndGet();
                lost.add(record);
                continue;
            }
            records.addFirst(record);
            bytes += size;
        }
        notifyAll();
        return lost;
    }

    /**
     * Waits up to {@code timeoutMillis} for at least one record, then takes as many as fit in
     * {@code maxRecords} / {@code maxWireBytes} (always at least one).
     */
    public synchronized List<CaptureRecord> takeBatch(int maxRecords, long maxWireBytes, long timeoutMillis)
            throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMillis);
        while (records.isEmpty()) {
            long remaining = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime());
            if (remaining <= 0) {
                return List.of();
            }
            wait(remaining);
        }
        List<CaptureRecord> batch = new ArrayList<>();
        long wire = 0;
        while (!records.isEmpty() && batch.size() < maxRecords) {
            CaptureRecord next = records.peekFirst();
            if (!batch.isEmpty() && wire + next.wireBytes() > maxWireBytes) {
                break;
            }
            records.pollFirst();
            removeLocked(next);
            batch.add(next);
            wire += next.wireBytes();
        }
        return batch;
    }

    public synchronized void clear() {
        while (!records.isEmpty()) {
            removeLocked(records.pollFirst());
        }
    }

    public synchronized int size() {
        return records.size();
    }

    public synchronized long bytes() {
        return bytes;
    }

    public long dropped() {
        return dropped.get();
    }

    private CaptureRecord dropFirst() {
        CaptureRecord oldest = records.pollFirst();
        removeLocked(oldest);
        return oldest;
    }

    private void removeLocked(CaptureRecord record) {
        long size = record.memoryBytes();
        bytes -= size;
        budget.release(size);
    }
}
