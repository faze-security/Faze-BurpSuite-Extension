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
import com.faze.burp.update.ReleaseOffer;
import com.faze.burp.update.UpdateChecker;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.swing.SwingUtilities;
import java.lang.reflect.Proxy;
import java.net.URI;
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

/** Counts started checks only; what GitHub answers (or whether it is reachable) does not matter here. */
class UpdateHeaderTest {

    private static final ReleaseOffer OFFER = new ReleaseOffer(ExtensionVersion.parse("999.0.0").orElseThrow(),
            URI.create("https://github.com/x.jar"), URI.create("https://github.com/x.jar.sha256"), 10);

    private final SessionManager sessions = new SessionManager(new LoginBackoff(Clock.systemUTC()));
    private final ExecutorService background = Executors.newSingleThreadExecutor();
    private final AtomicInteger checks = new AtomicInteger();
    private FazePanel panel;

    @BeforeEach
    void open() throws Exception {
        Preferences prefs = (Preferences) Proxy.newProxyInstance(Preferences.class.getClassLoader(),
                new Class<?>[]{Preferences.class}, (p, m, a) -> null);
        MemoryBudget budget = new MemoryBudget(MemoryBudget.DEFAULT_LIMIT);
        SwingUtilities.invokeAndWait(() -> {
            // No extension file, so the startup check is off and only login can start one.
            panel = new FazePanel(sessions, new Settings(prefs), new ThemeManager(ThemeMode.LIGHT, () -> false),
                    new TrafficLog(), new CaptureQueue(budget), budget, new AtomicBoolean(), new AtomicBoolean(),
                    r -> null, background, () -> { }, "");
            panel.updateLabel.addPropertyChangeListener("text", e -> {
                if (String.valueOf(e.getNewValue()).startsWith("Checking GitHub")) {
                    checks.incrementAndGet();
                }
            });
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

        SwingUtilities.invokeAndWait(() -> panel.updateLabel.setText(""));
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

    private void show(UpdateChecker.State state, ReleaseOffer offer) {
        panel.showUpdateButton(new UpdateChecker.View(state, "", offer, null));
    }

    @Test
    void buttonIsShownOnlyWhenANewerVersionExists() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            assertFalse(panel.updateButton.isVisible());
            for (UpdateChecker.State none : new UpdateChecker.State[]{UpdateChecker.State.CHECKING,
                    UpdateChecker.State.CURRENT, UpdateChecker.State.NONE, UpdateChecker.State.OFF,
                    UpdateChecker.State.FAILED}) {
                show(none, null);
                assertFalse(panel.updateButton.isVisible(), none.name());
            }

            show(UpdateChecker.State.AVAILABLE, null);
            assertTrue(panel.updateButton.isVisible());
            assertEquals("New version available", panel.updateButton.getText());

            show(UpdateChecker.State.AVAILABLE, OFFER);
            assertEquals("Download version 999.0.0", panel.updateButton.getText());
            show(UpdateChecker.State.DOWNLOADING, OFFER);
            assertTrue(panel.updateButton.isVisible());
            assertFalse(panel.updateButton.isEnabled());
            show(UpdateChecker.State.FAILED, OFFER);
            assertTrue(panel.updateButton.isEnabled(), "a failed download can be retried");

            show(UpdateChecker.State.CURRENT, null);
            assertFalse(panel.updateButton.isVisible());
        });
    }
}
