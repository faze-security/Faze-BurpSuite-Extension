package com.faze.burp.sync;

import java.util.function.DoubleSupplier;

/** Exponential backoff with full jitter: 1 s, 2 s, 4 s ... capped at 60 s. */
public final class RetryPolicy {

    public static final long BASE_MILLIS = 1_000;
    public static final long CAP_MILLIS = 60_000;
    public static final int MAX_RECORD_ATTEMPTS = 5;

    private final DoubleSupplier random;

    public RetryPolicy(DoubleSupplier random) {
        this.random = random;
    }

    public long delayMillis(int attempt) {
        long ceiling = Math.min(CAP_MILLIS, BASE_MILLIS << Math.min(attempt, 16));
        return Math.max(BASE_MILLIS / 2, (long) (ceiling * random.getAsDouble()));
    }
}
