package com.faze.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Registration;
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
import com.faze.burp.settings.BuildInfo;
import com.faze.burp.settings.Settings;
import com.faze.burp.sync.BatchUploader;
import com.faze.burp.sync.CaptureQueue;
import com.faze.burp.sync.RetryPolicy;
import com.faze.burp.sync.TokenBucket;
import com.faze.burp.sync.TrafficLog;
import com.faze.burp.ui.FazePanel;
import com.faze.burp.ui.theme.ThemeManager;
import com.faze.burp.update.UpdateChecker;
import com.faze.burp.update.UpdateHost;

import javax.swing.SwingUtilities;
import java.lang.reflect.InvocationTargetException;
import java.time.Clock;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/** Wires capture, upload and UI of one FAZE version, and tears everything down again. */
public final class FazeCore {

    /** What {@link #stop} undoes, newest first. */
    private final Deque<Runnable> cleanup = new ArrayDeque<>();

    private FazeCore() {
    }

    /**
     * Called by loaders of other versions through reflection: the name, parameters and behaviour are fixed, see
     * {@link com.faze.burp.loader.CoreRunner}.
     *
     * @return stops this version and removes it from Burp
     */
    public static Runnable start(MontoyaApi api, Map<String, Object> host) {
        FazeCore core = new FazeCore();
        try {
            core.run(api, BuildInfo.automaticUpdates() ? UpdateHost.from(host) : Optional.empty());
            return core::stop;
        } catch (RuntimeException | LinkageError e) {
            core.stop();
            throw e;
        }
    }

    private void stop() {
        for (Runnable step; (step = cleanup.pollFirst()) != null; ) {
            try {
                step.run();
            } catch (RuntimeException e) {
                // the remaining steps still have to run
            }
        }
    }

    private void onStop(Registration registration) {
        cleanup.addFirst(registration::deregister);
    }

    private void run(MontoyaApi api, Optional<UpdateHost> host) {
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

        // Added before any thread starts, so a failure further down still gets cleaned up.
        cleanup.addFirst(() -> {
            capturing.set(false);
            uploader.stop();
            uploadThread.interrupt();
            scheduler.shutdownNow();
            background.shutdownNow();
            sessions.logout("Extension unloaded.");
            clearCaptured.run();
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
                FazePanel panel = new FazePanel(sessions, settings, theme, log, queue, budget, capturing, webSockets,
                        req -> new FazeApiClient(req.baseUrl(), req.credentials()), background, clearCaptured,
                        view -> UpdateChecker.create(BuildInfo.version(), BuildInfo.channel(), host, view));
                cleanup.addFirst(() -> SwingUtilities.invokeLater(panel::dispose));
                onStop(api.userInterface().registerSuiteTab("FAZE", panel));
            });
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("interrupted while building the UI", e);
        } catch (InvocationTargetException e) {
            throw new IllegalStateException("could not build the UI", e.getCause());
        }

        onStop(api.http().registerHttpHandler(new HttpCaptureHandler(core, api.logging())));
        onStop(api.proxy().registerWebSocketCreationHandler(new WebSocketCaptureHandler(core, api.logging())));

        api.logging().logToOutput("FAZE " + BuildInfo.version() + " loaded. Log in from the FAZE tab.");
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

    private static ThreadFactory daemon(String name) {
        return r -> {
            Thread t = new Thread(r, name);
            t.setDaemon(true);
            return t;
        };
    }
}
