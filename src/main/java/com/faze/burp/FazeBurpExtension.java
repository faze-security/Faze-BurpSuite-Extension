package com.faze.burp;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.ui.Theme;
import com.faze.burp.api.FazeApiClient;
import com.faze.burp.auth.LoginBackoff;
import com.faze.burp.auth.SessionManager;
import com.faze.burp.capture.CaptureCore;
import com.faze.burp.capture.ContentDeduper;
import com.faze.burp.capture.HttpCaptureHandler;
import com.faze.burp.capture.MemoryBudget;
import com.faze.burp.capture.PairingStore;
import com.faze.burp.capture.WebSocketCaptureHandler;
import com.faze.burp.settings.Settings;
import com.faze.burp.sync.BatchUploader;
import com.faze.burp.sync.CaptureQueue;
import com.faze.burp.sync.RetryPolicy;
import com.faze.burp.sync.TokenBucket;
import com.faze.burp.sync.TrafficLog;
import com.faze.burp.ui.FazePanel;
import com.faze.burp.ui.theme.ThemeManager;

import javax.swing.SwingUtilities;
import java.lang.reflect.InvocationTargetException;
import java.time.Clock;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/** Burp entry point: wires capture, upload and UI, and tears everything down on unload. */
public final class FazeBurpExtension implements BurpExtension {

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("FAZE");
        Clock clock = Clock.systemUTC();

        Settings settings = new Settings(api.persistence().preferences());
        MemoryBudget budget = new MemoryBudget(MemoryBudget.DEFAULT_LIMIT);
        CaptureQueue queue = new CaptureQueue(budget);
        PairingStore pairing = new PairingStore(budget, clock);
        TrafficLog log = new TrafficLog();
        AtomicBoolean capturing = new AtomicBoolean(false);
        SessionManager sessions = new SessionManager(new LoginBackoff(clock));

        AtomicBoolean webSockets = new AtomicBoolean(settings.captureWebSockets());
        ContentDeduper deduper = new ContentDeduper();
        CaptureCore core = new CaptureCore(() -> capturing.get() && sessions.canIngest(), webSockets::get,
                sessions::scope,
                sessions::generation, pairing, queue, log, clock, deduper, settings::baseUrl);

        ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor(daemon("faze-scheduler"));
        ExecutorService background = Executors.newSingleThreadExecutor(daemon("faze-session"));
        BatchUploader uploader = new BatchUploader(queue, sessions, log,
                new RetryPolicy(() -> ThreadLocalRandom.current().nextDouble()),
                new TokenBucket(1.0, 2, System.nanoTime()), Thread::sleep, deduper);
        Thread uploadThread = daemon("faze-uploader").newThread(uploader);

        Runnable clearCaptured = () -> {
            capturing.set(false);
            pairing.drain();
            queue.clear();
            deduper.clear();
            log.clear();
        };
        FazePanel[] panel = new FazePanel[1];

        // Registered before any thread starts, so a failure further down still gets cleaned up.
        api.extension().registerUnloadingHandler(() -> {
            capturing.set(false);
            uploader.stop();
            uploadThread.interrupt();
            scheduler.shutdownNow();
            background.shutdownNow();
            sessions.logout("Extension unloaded.");
            clearCaptured.run();
            if (panel[0] != null) {
                SwingUtilities.invokeLater(panel[0]::dispose);
            }
        });

        sessions.addListener(status -> {
            if (status.state() == SessionManager.State.DISCONNECTED) {
                clearCaptured.run();
            }
        });

        uploadThread.start();
        scheduler.scheduleWithFixedDelay(guarded(core::expirePending), 5, 5, TimeUnit.SECONDS);
        scheduler.scheduleWithFixedDelay(guarded(sessions::refresh), 60, 60, TimeUnit.SECONDS);

        ThemeManager theme = new ThemeManager(settings.theme(), () -> api.userInterface().currentTheme() == Theme.DARK);
        try {
            SwingUtilities.invokeAndWait(() -> {
                panel[0] = new FazePanel(sessions, settings, theme, log, queue, budget, capturing, webSockets,
                        req -> new FazeApiClient(req.baseUrl(), req.credentials()), background, clearCaptured,
                        api.extension().filename());
                api.userInterface().registerSuiteTab("FAZE", panel[0]);
            });
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            api.logging().logToError("FAZE: interrupted while building the UI.");
        } catch (InvocationTargetException | RuntimeException e) {
            Throwable cause = e instanceof InvocationTargetException ite && ite.getCause() != null ? ite.getCause() : e;
            api.logging().logToError("FAZE: could not build the UI: " + cause.getClass().getSimpleName());
        }

        api.http().registerHttpHandler(new HttpCaptureHandler(core, api.logging()));
        api.proxy().registerWebSocketCreationHandler(new WebSocketCaptureHandler(core, api.logging()));

        api.logging().logToOutput("FAZE extension loaded. Log in from the FAZE tab.");
    }

    /** An exception escaping a periodic task would silently cancel all its future runs. */
    static Runnable guarded(Runnable task) {
        return () -> {
            try {
                task.run();
            } catch (RuntimeException ignored) {
                // next run retries
            }
        };
    }

    private static java.util.concurrent.ThreadFactory daemon(String name) {
        return r -> {
            Thread t = new Thread(r, name);
            t.setDaemon(true);
            return t;
        };
    }
}
