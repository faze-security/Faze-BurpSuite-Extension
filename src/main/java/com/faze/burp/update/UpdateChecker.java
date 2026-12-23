package com.faze.burp.update;

import com.faze.burp.settings.BuildInfo;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.function.Consumer;

/**
 * Background update check. The loaded JAR asks GitHub at startup and after each login. A download starts
 * only when the user asks, and the production JAR is saved beside the current file.
 */
public final class UpdateChecker {

    public enum State { OFF, CHECKING, CURRENT, NONE, AVAILABLE, DOWNLOADING, SAVED, FAILED }

    public record View(State state, String message, ReleaseOffer offer, Path saved) {
    }

    private final String extensionFile;
    private final UpdateClient client;
    private final ExecutorService worker;
    private final Consumer<View> listener;
    private volatile ReleaseOffer offer;
    private volatile boolean stopped;

    public UpdateChecker(String extensionFile, Consumer<View> listener) {
        this(extensionFile, new UpdateClient(), listener);
    }

    UpdateChecker(String extensionFile, UpdateClient client, Consumer<View> listener) {
        this.extensionFile = extensionFile;
        this.client = client;
        this.listener = listener;
        this.worker = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "faze-update");
            t.setDaemon(true);
            return t;
        });
    }

    public void start() {
        if (extensionFile == null || extensionFile.isBlank()) {
            publish(new View(State.OFF, "Version " + BuildInfo.version() + ".", null, null));
            return;
        }
        checkNow();
    }

    public void checkNow() {
        if (stopped) {
            return;
        }
        publish(new View(State.CHECKING, "Checking GitHub for a newer version…", null, null));
        submit(() -> {
            try {
                UpdateClient.CheckResult result = client.check();
                if (stopped) {
                    return;
                }
                switch (result.kind()) {
                    case NO_RELEASE -> {
                        offer = null;
                        publish(new View(State.NONE,
                                "No VERSION file on the " + BuildInfo.updateBranch() + " branch.", null, null));
                    }
                    case UP_TO_DATE -> {
                        offer = null;
                        publish(new View(State.CURRENT,
                                "Version " + BuildInfo.version() + " is up to date with " + BuildInfo.updateBranch() + ".",
                                null, null));
                    }
                    case AVAILABLE -> {
                        offer = result.offer();
                        String message = offer == null
                                ? "Version " + result.remote() + " is on " + BuildInfo.updateBranch()
                                + ". No release download is published for this channel."
                                : "Version " + offer.version() + " is available.";
                        publish(new View(State.AVAILABLE, message, offer, null));
                    }
                }
            } catch (UpdateClient.UpdateException e) {
                if (!stopped) {
                    publish(new View(State.FAILED, e.getMessage(), offer, null));
                }
            }
        });
    }

    public void download() {
        ReleaseOffer current = offer;
        if (current == null || stopped) {
            return;
        }
        publish(new View(State.DOWNLOADING, "Downloading version " + current.version() + "…", current, null));
        submit(() -> {
            try {
                Path saved = client.download(current, directory(), runningJar());
                if (!stopped) {
                    publish(new View(State.SAVED,
                            "Saved " + saved.getFileName() + ". Load that JAR in Extensions. The running extension was not replaced.",
                            current, saved));
                }
            } catch (UpdateClient.UpdateException e) {
                if (!stopped) {
                    publish(new View(State.FAILED, e.getMessage(), current, null));
                }
            }
        });
    }

    public void stop() {
        stopped = true;
        worker.shutdownNow();
        client.close();
    }

    Path directory() {
        Path running = runningJar();
        if (running != null) {
            Path parent = running.getParent();
            if (parent != null && Files.isDirectory(parent) && Files.isWritable(parent)) {
                return parent;
            }
        }
        Path downloads = Path.of(System.getProperty("user.home", "."), "Downloads");
        if (Files.isDirectory(downloads) && Files.isWritable(downloads)) {
            return downloads;
        }
        return Path.of(System.getProperty("java.io.tmpdir", "."));
    }

    private Path runningJar() {
        if (extensionFile == null || extensionFile.isBlank()) {
            return null;
        }
        return Path.of(extensionFile).toAbsolutePath().normalize();
    }

    private void submit(Runnable task) {
        try {
            worker.execute(task);
        } catch (RejectedExecutionException ignored) {
            // unload already stopped the checker
        }
    }

    private void publish(View view) {
        listener.accept(view);
    }
}
