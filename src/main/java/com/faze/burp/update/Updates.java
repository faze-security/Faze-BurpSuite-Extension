package com.faze.burp.update;

/** The update check as the FAZE tab sees it. */
public interface Updates {

    enum State { OFF, CHECKING, CURRENT, DOWNLOADING, READY, MANUAL, BLOCKED, FAILED }

    /**
     * @param version for {@code READY} the version a restart would start, for {@code MANUAL} the one to install
     *                by hand; otherwise the version that is still ready from an earlier check, or null
     */
    record View(State state, String message, ExtensionVersion version) {
    }

    void start();

    void checkNow();

    /** Stops FAZE and starts the newest downloaded version. The login is lost. */
    void restart();

    void stop();
}
