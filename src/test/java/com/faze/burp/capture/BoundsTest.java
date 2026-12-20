package com.faze.burp.capture;

import com.faze.burp.sync.CaptureQueue;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Pairing store and queue stay inside their entry / byte / global-memory limits. */
class BoundsTest {

    static final Clock CLOCK = Clock.fixed(Instant.parse("2026-12-20T12:00:00Z"), ZoneOffset.UTC);

    static PairingStore.Pending pending(String id, int bytes) {
        return new PairingStore.Pending(id, "PROXY", "GET", "https://a.example.com/" + id, new byte[bytes], false,
                CLOCK.instant(), 1, "a.example.com", 0);
    }

    static CaptureRecord record(String id, int bytes) {
        return new CaptureRecord(id, "PROXY", "GET", "https://a.example.com/" + id, 200, new byte[bytes], new byte[0],
                false, false, CLOCK.instant(), 1, "a.example.com", 0);
    }

    @Test
    void oversizedPendingIsEmittedWithoutEvictingOthers() {
        MemoryBudget budget = new MemoryBudget(MemoryBudget.DEFAULT_LIMIT);
        PairingStore store = new PairingStore(budget, CLOCK);
        store.put(1, pending("small", 10));
        List<CaptureRecord> out = store.put(2, pending("huge", (int) PairingStore.MAX_BYTES));
        assertEquals(List.of("huge"), out.stream().map(CaptureRecord::captureId).toList());
        assertEquals(1, store.size());
        assertEquals(store.bytes(), budget.used());
    }

    @Test
    void offerAndRequeueReportWhatWasLost() {
        CaptureQueue queue = new CaptureQueue(new MemoryBudget(MemoryBudget.DEFAULT_LIMIT));
        int lost = 0;
        for (int i = 0; i < CaptureQueue.MAX_RECORDS + 3; i++) {
            lost += queue.offer(record("r" + i, 1));
        }
        assertEquals(3, lost);
        List<CaptureRecord> back = queue.requeueFront(List.of(record("x", 1), record("y", 1)));
        assertEquals(List.of("y", "x"), back.stream().map(CaptureRecord::captureId).toList());
        assertEquals(5, queue.dropped());
    }

    @Test
    void pairingStoreEvictsOldestAsRequestOnlyWhenFull() {
        MemoryBudget budget = new MemoryBudget(MemoryBudget.DEFAULT_LIMIT);
        PairingStore store = new PairingStore(budget, CLOCK);
        List<CaptureRecord> evicted = new ArrayList<>();
        for (int i = 0; i < PairingStore.MAX_ENTRIES + 10; i++) {
            evicted.addAll(store.put(i, pending("p" + i, 10)));
        }
        assertEquals(PairingStore.MAX_ENTRIES, store.size());
        assertEquals(10, evicted.size());
        assertEquals("p0", evicted.get(0).captureId());
        store.drain();
        assertEquals(0, budget.used());
    }

    @Test
    void pairingStoreRespectsByteCap() {
        MemoryBudget budget = new MemoryBudget(MemoryBudget.DEFAULT_LIMIT);
        PairingStore store = new PairingStore(budget, CLOCK);
        for (int i = 0; i < 40; i++) {
            store.put(i, pending("p" + i, 100 * 1024));
        }
        assertTrue(store.bytes() <= PairingStore.MAX_BYTES);
        assertEquals(store.bytes(), budget.used());
    }

    @Test
    void queueDropsOldestAndCounts() throws Exception {
        MemoryBudget budget = new MemoryBudget(MemoryBudget.DEFAULT_LIMIT);
        CaptureQueue queue = new CaptureQueue(budget);
        for (int i = 0; i < CaptureQueue.MAX_RECORDS + 5; i++) {
            queue.offer(record("r" + i, 10));
        }
        assertEquals(CaptureQueue.MAX_RECORDS, queue.size());
        assertEquals(5, queue.dropped());
        assertEquals("r5", queue.takeBatch(1, 1 << 20, 10).get(0).captureId());
    }

    @Test
    void queueRespectsByteCapAndGlobalBudget() {
        MemoryBudget budget = new MemoryBudget(1024 * 1024);
        CaptureQueue queue = new CaptureQueue(budget);
        for (int i = 0; i < 50; i++) {
            queue.offer(record("r" + i, 64 * 1024));
        }
        assertTrue(budget.used() <= budget.limit());
        assertTrue(queue.bytes() <= CaptureQueue.MAX_BYTES);
        assertTrue(queue.dropped() > 0);
        queue.clear();
        assertEquals(0, budget.used());
    }

    @Test
    void takeBatchHonoursWireLimitButAlwaysTakesOne() throws Exception {
        CaptureQueue queue = new CaptureQueue(new MemoryBudget(MemoryBudget.DEFAULT_LIMIT));
        queue.offer(record("big", 400 * 1024));
        queue.offer(record("next", 400 * 1024));
        assertEquals(1, queue.takeBatch(100, 512 * 1024, 10).size());
        assertEquals(1, queue.takeBatch(100, 512 * 1024, 10).size());
        assertTrue(queue.takeBatch(100, 512 * 1024, 10).isEmpty());
    }

    @Test
    void requeueFrontPreservesOrder() throws Exception {
        CaptureQueue queue = new CaptureQueue(new MemoryBudget(MemoryBudget.DEFAULT_LIMIT));
        queue.offer(record("c", 1));
        queue.requeueFront(List.of(record("a", 1), record("b", 1)));
        List<CaptureRecord> all = queue.takeBatch(10, 1 << 20, 10);
        assertEquals(List.of("a", "b", "c"), all.stream().map(CaptureRecord::captureId).toList());
    }
}
