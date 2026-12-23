package com.faze.burp;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Runs {@link FazeBurpExtension#initialize} against a stub Montoya API: registrations and a clean unload. */
class ExtensionLifecycleTest {

    private final StubBurp burp = new StubBurp();

    @Test
    void initializeRegistersEverythingAndUnloadStopsThreads() throws Exception {
        new FazeBurpExtension().initialize(burp.api());

        assertTrue(burp.calls.contains("Extension.setName"));
        assertNotNull(burp.httpHandler, "HTTP handler registered");
        assertNotNull(burp.tab, "suite tab registered");
        assertTrue(burp.errors.isEmpty(), burp.errors.toString());
        assertTrue(StubBurp.threadAlive("faze-uploader"));
        assertTrue(burp.calls.indexOf("Extension.registerUnloadingHandler")
                < burp.calls.indexOf("UserInterface.registerSuiteTab"),
                "unload handler registered before anything that can fail");

        burp.unloading.extensionUnloaded();
        assertTrue(StubBurp.threadsEnd(), "every faze-* thread stops on unload");
        assertEquals(3, burp.count("Registration.deregister"), "tab, HTTP handler and WebSocket handler");
        assertEquals(0, burp.prefs.keySet().stream().filter(k -> k.toLowerCase().contains("key")
                || k.toLowerCase().contains("token") || k.toLowerCase().contains("uuid")).count(),
                "no credential is ever persisted");
    }

    @Test
    void uiFailureIsLoggedAndLeavesNothingRunning() throws Exception {
        burp.failSuiteTab = true;
        new FazeBurpExtension().initialize(burp.api());
        assertTrue(burp.errors.stream().anyMatch(e -> e.contains("could not build the UI")), burp.errors.toString());
        assertNull(burp.httpHandler, "no capture without the tab that controls it");
        assertTrue(StubBurp.threadsEnd());
        burp.unloading.extensionUnloaded();
    }

    @Test
    void periodicTaskSurvivesExceptions() {
        int[] runs = {0};
        Runnable task = FazeCore.guarded(() -> {
            runs[0]++;
            throw new IllegalStateException("boom");
        });
        task.run();
        task.run();
        assertEquals(2, runs[0]);
    }
}