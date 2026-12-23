package com.faze.burp.ui;

import burp.api.montoya.persistence.Preferences;
import com.faze.burp.api.ApiResponse;
import com.faze.burp.auth.LoginBackoff;
import com.faze.burp.auth.SessionManager;
import com.faze.burp.capture.MemoryBudget;
import com.faze.burp.settings.Settings;
import com.faze.burp.sync.CaptureQueue;
import com.faze.burp.sync.TrafficLog;
import com.faze.burp.ui.theme.ThemeManager;
import com.faze.burp.ui.theme.ThemeMode;
import com.faze.burp.update.ExtensionVersion;
import com.faze.burp.update.Updates;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.swing.SwingUtilities;
import java.lang.reflect.Proxy;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** When the tab asks for a check, and what it shows for each answer. */
class UpdateHeaderTest {

    private static final ExtensionVersion NEWER = ExtensionVersion.parse("999.0.0").orElseThrow();

    private final SessionManager sessions = new SessionManager(new LoginBackoff(Clock.systemUTC()));
    private final ExecutorService background = Executors.newSingleThreadExecutor();
    private final AtomicInteger checks = new AtomicInteger();
    private final AtomicInteger restarts = new AtomicInteger();
    private FazePanel panel;

    private final Updates updates = new Updates() {
        @Override
        public void start() {
            // startup is not a login
        }

        @Override
        public void checkNow() {
            checks.incrementAndGet();
        }

        @Override
        public void restart() {
            restarts.incrementAndGet();
        }

        @Override
        public void stop() {
            // nothing runs
        }
    };

    @BeforeEach
    void open() throws Exception {
        Preferences prefs = (Preferences) Proxy.newProxyInstance(Preferences.class.getClassLoader(),
                new Class<?>[]{Preferences.class}, (p, m, a) -> null);
        MemoryBudget budget = new MemoryBudget(MemoryBudget.DEFAULT_LIMIT);
        SwingUtilities.invokeAndWait(() -> {
            panel = new FazePanel(sessions, new Settings(prefs), new ThemeManager(ThemeMode.LIGHT, () -> false),
                    new TrafficLog(), new CaptureQueue(budget), budget, new AtomicBoolean(), new AtomicBoolean(),
                    r -> null, background, () -> { }, listener -> updates);
        });
    }

    @AfterEach
    void close() throws Exception {
        SwingUtilities.invokeAndWait(() -> panel.dispose());
        background.shutdownNow();
    }

    private static void flushEdt() throws Exception {
        for (int i = 0; i < 3; i++) {
            SwingUtilities.invokeAndWait(() -> { });
        }
    }

    private void login() throws Exception {
        Path fixture = Path.of(System.getProperty("contracts.dir", "contracts"), "fixtures", "session_editor.json");
        JsonObject data = JsonParser.parseString(Files.readString(fixture)).getAsJsonObject().getAsJsonObject("Data");
        sessions.login((f, b) -> new ApiResponse(ApiResponse.OK, f, data));
        flushEdt();
    }

    @Test
    void everySuccessfulLoginChecksOnceAndRefreshDoesNot() throws Exception {
        login();
        assertEquals(1, checks.get());

        sessions.refresh();
        flushEdt();
        assertEquals(1, checks.get(), "the refresh every minute must not check");

        sessions.logout("Logged out.");
        login();
        assertEquals(2, checks.get());
    }

    @Test
    void failedLoginDoesNotCheck() throws Exception {
        sessions.login((f, b) -> new ApiResponse(ApiResponse.ACCESS_ERR, f, JsonParser.parseString("\"Access Denied\"")));
        flushEdt();
        assertEquals(0, checks.get());
    }

    private void show(Updates.State state, ExtensionVersion version) {
        panel.showUpdate(new Updates.View(state, "message", version));
    }

    @Test
    void buttonIsShownOnlyWhenANewerVersionIsReady() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            assertFalse(panel.updateButton.isVisible());
            for (Updates.State state : Updates.State.values()) {
                show(state, null);
                assertFalse(panel.updateButton.isVisible(), state.name());
            }
            show(Updates.State.READY, NEWER);
            assertTrue(panel.updateButton.isVisible());
            assertEquals("Restart FAZE to update", panel.updateButton.getText());
            show(Updates.State.CHECKING, NEWER);
            assertTrue(panel.updateButton.isVisible(), "a later check does not hide it");
            show(Updates.State.MANUAL, NEWER);
            assertEquals("Get version 999.0.0", panel.updateButton.getText());
        });
    }

    @Test
    void beforeLoginOneClickRestarts() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            show(Updates.State.READY, NEWER);
            panel.updateButton.doClick();
            assertEquals(1, restarts.get());
            panel.updateButton.doClick();
            assertEquals(1, restarts.get(), "a second click while it restarts does nothing");
        });
    }
}
