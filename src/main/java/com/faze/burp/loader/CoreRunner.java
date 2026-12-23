package com.faze.burp.loader;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.logging.Logging;
import com.faze.burp.FazeCore;
import com.faze.burp.update.ExtensionVersion;
import com.faze.burp.update.SignedRelease;
import com.faze.burp.update.UpdateHost;
import com.faze.burp.update.UpdateStore;

import java.lang.reflect.InvocationTargetException;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Starts the newest FAZE version on this computer: a downloaded one if it is signed, newer than the installed
 * JAR and able to start, otherwise the installed JAR's own code.
 *
 * <p>Contract with every later version: class {@code com.faze.burp.FazeCore} with
 * {@code public static Runnable start(MontoyaApi, Map<String, Object>)}, see {@link UpdateHost}. It either starts
 * and returns the action that stops it completely, or throws after undoing whatever it had done.
 */
public final class CoreRunner {

    private final MontoyaApi api;
    private final Logging log;
    private final ExtensionVersion installed;
    private final int loader;
    private final UpdateStore store;
    private final AtomicReference<Runnable> running = new AtomicReference<>();
    private volatile boolean unloaded;

    /** @param store null when this build does not update itself */
    public CoreRunner(MontoyaApi api, String installed, int loader, UpdateStore store) {
        this.api = api;
        this.log = api.logging();
        this.installed = ExtensionVersion.parse(installed).orElseThrow();
        this.loader = loader;
        this.store = store;
    }

    public synchronized void start() {
        Runnable stop = startNewest();
        running.set(stop);
        // Burp may unload the extension while a version is still starting; unload() then found nothing to stop.
        if (unloaded) {
            stopCurrent();
        }
    }

    /** Replaces the running version on a separate thread, because the caller belongs to that version. */
    public void restart() {
        Thread t = new Thread(() -> {
            synchronized (this) {
                stopCurrent();
                if (!unloaded) {
                    start();
                }
            }
        }, "faze-loader");
        t.setDaemon(true);
        t.start();
    }

    /** Takes no lock: Burp may call this on the thread that a version needs in order to finish starting. */
    public void unload() {
        unloaded = true;
        stopCurrent();
    }

    private void stopCurrent() {
        Runnable stop = running.getAndSet(null);
        if (stop == null) {
            return;
        }
        try {
            stop.run();
        } catch (Throwable e) {
            log.logToError("FAZE: the previous version did not stop cleanly: " + e);
        }
    }

    private Runnable startNewest() {
        Map<String, Object> host = store == null ? Map.of()
                : new UpdateHost(loader, store.directory(), this::restart).toMap();
        if (store != null) {
            for (SignedRelease release : store.newerThan(installed, loader)) {
                Runnable stop = startDownloaded(release, host);
                if (stop != null) {
                    return stop;
                }
            }
        }
        try {
            return FazeCore.start(api, host);
        } catch (RuntimeException | LinkageError e) {
            log.logToError("FAZE " + installed + " could not start: " + e);
            return null;
        }
    }

    private Runnable startDownloaded(SignedRelease release, Map<String, Object> host) {
        byte[] jar = store.jar(release).orElse(null);
        if (jar == null || !store.beginStart(release.version())) {
            return null;
        }
        try {
            ClassLoader core = new CoreClassLoader(jar, CoreRunner.class.getClassLoader());
            Object stop = Class.forName("com.faze.burp.FazeCore", true, core)
                    .getMethod("start", MontoyaApi.class, Map.class).invoke(null, api, host);
            store.started(release.version());
            return (Runnable) stop;
        } catch (Throwable e) {
            Throwable cause = e instanceof InvocationTargetException && e.getCause() != null ? e.getCause() : e;
            store.block(release.version());
            log.logToError("FAZE " + release.version() + " could not start, using an older version: " + cause);
            return null;
        }
    }
}
