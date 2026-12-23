package com.faze.burp.update;

import java.util.List;
import java.util.Optional;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

/**
 * Finds, downloads and verifies newer versions in the background: at startup, after each login and every few
 * hours. The downloaded version is started by the loader when Burp next opens, or when the user asks.
 */
public final class UpdateChecker implements Updates {

    private static final long INTERVAL_HOURS = 6;

    private final ExtensionVersion current;
    private final UpdateHost host;
    private final UpdateStore store;
    private final UpdateClient client;
    private final Consumer<View> listener;
    private final ScheduledExecutorService worker;
    private volatile ExtensionVersion ready;
    private volatile boolean stopped;

    /** @param host empty for a local build, which never updates itself */
    public static Updates create(String current, String channel, Optional<UpdateHost> host, Consumer<View> listener) {
        if (host.isEmpty()) {
            return new Off("Local build. Automatic updates are off.", listener);
        }
        return new UpdateChecker(ExtensionVersion.parse(current).orElseThrow(), host.get(),
                new UpdateStore(host.get().directory(), channel), new UpdateClient(channel), listener);
    }

    UpdateChecker(ExtensionVersion current, UpdateHost host, UpdateStore store, UpdateClient client,
                  Consumer<View> listener) {
        this.current = current;
        this.host = host;
        this.store = store;
        this.client = client;
        this.listener = listener;
        this.worker = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "faze-update");
            t.setDaemon(true);
            return t;
        });
    }

    @Override
    public void start() {
        worker.scheduleWithFixedDelay(this::check, 0, INTERVAL_HOURS, TimeUnit.HOURS);
    }

    @Override
    public void checkNow() {
        try {
            worker.execute(this::check);
        } catch (RejectedExecutionException ignored) {
            // unload already stopped the checker
        }
    }

    @Override
    public void restart() {
        host.restart().run();
    }

    @Override
    public void stop() {
        stopped = true;
        worker.shutdownNow();
        client.close();
    }

    /** Must not throw: that would cancel the periodic check. */
    void check() {
        try {
            publish(State.CHECKING, "Checking for a newer version\u2026");
            ready = stored();
            ReleaseOffer offer = client.newest();
            if (offer == null || offer.version().compareTo(ready != null ? ready : current) <= 0) {
                done();
            } else if (store.blocked().contains(offer.version().toString())) {
                if (ready != null) {
                    done();
                } else {
                    publish(State.BLOCKED, "Version " + offer.version() + " could not start here, so FAZE stays on "
                            + current + ".");
                }
            } else {
                publish(State.DOWNLOADING, "Downloading version " + offer.version() + "\u2026");
                SignedRelease release = client.download(offer, store, host.loader());
                if (release.loader() > host.loader()) {
                    publish(new View(State.MANUAL, "Version " + release.version() + " must be installed by hand once.",
                            release.version()));
                } else {
                    ready = release.version();
                    done();
                }
            }
        } catch (UpdateClient.UpdateException e) {
            if (ready != null) {
                done();
            } else {
                publish(State.FAILED, e.getMessage());
            }
        } catch (RuntimeException e) {
            publish(State.FAILED, "The update check failed.");
        }
    }

    private void done() {
        if (ready != null) {
            publish(State.READY, "Version " + ready + " is ready. It starts when Burp next opens.");
        } else {
            publish(State.CURRENT, "FAZE is up to date.");
        }
    }

    /** A version downloaded earlier, by this or another Burp window, that is still intact. */
    private ExtensionVersion stored() {
        List<SignedRelease> newer = store.newerThan(current, host.loader());
        return newer.isEmpty() || store.jar(newer.get(0)).isEmpty() ? null : newer.get(0).version();
    }

    private void publish(State state, String message) {
        publish(new View(state, message, ready));
    }

    private void publish(View view) {
        if (!stopped) {
            listener.accept(view);
        }
    }

    private record Off(String message, Consumer<View> listener) implements Updates {
        @Override
        public void start() {
            listener.accept(new View(State.OFF, message, null));
        }

        @Override
        public void checkNow() {
            start();
        }

        @Override
        public void restart() {
            // nothing to switch to
        }

        @Override
        public void stop() {
            // nothing runs
        }
    }
}
