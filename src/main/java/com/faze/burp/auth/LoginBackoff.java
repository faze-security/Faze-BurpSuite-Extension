package com.faze.burp.auth;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;

/** Local throttle after failed logins: 5 s, 15 s, then 60 s per further failure. Reset on success. */
public final class LoginBackoff {

    private static final Duration[] STEPS = {Duration.ofSeconds(5), Duration.ofSeconds(15), Duration.ofSeconds(60)};

    private final Clock clock;
    private int failures;
    private Instant nextAllowed = Instant.EPOCH;

    public LoginBackoff(Clock clock) {
        this.clock = clock;
    }

    public synchronized void onFailure() {
        Duration wait = STEPS[Math.min(failures, STEPS.length - 1)];
        failures++;
        nextAllowed = clock.instant().plus(wait);
    }

    /** Server cooldown (LIMIT_ERR retry_after) overrides the local step when longer. */
    public synchronized void onServerCooldown(long seconds) {
        Instant until = clock.instant().plusSeconds(seconds);
        if (until.isAfter(nextAllowed)) {
            nextAllowed = until;
        }
    }

    public synchronized void onSuccess() {
        failures = 0;
        nextAllowed = Instant.EPOCH;
    }

    public synchronized long secondsUntilAllowed() {
        long millis = Duration.between(clock.instant(), nextAllowed).toMillis();
        return millis <= 0 ? 0 : (millis + 999) / 1000;
    }
}
