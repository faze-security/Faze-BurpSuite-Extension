package com.faze.burp.auth;

import com.faze.burp.api.ApiResponse;
import com.faze.burp.api.GatewayTransport;
import com.faze.burp.scope.ScopeMatcher;
import com.google.gson.JsonObject;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;

/**
 * Owns the authenticated session: login, periodic scope refresh and logout. The transport (and
 * with it the credentials) exists only while connected and is dropped on logout or access loss.
 *
 * <p>Every login and logout bumps {@link #generation()}. Network calls run outside the lock and
 * only commit if the generation is unchanged, so a slow refresh can never resurrect a session
 * that was logged out (or replaced) while it was in flight.
 */
public final class SessionManager {

    /** Shown for every authentication failure so the UI never hints at which value was wrong. */
    public static final String ACCESS_DENIED_MESSAGE =
            "Access denied. Check the API key, client token and ART UUID.";
    public static final long MAX_SERVER_WAIT_SECONDS = 900;

    public enum State { DISCONNECTED, CONNECTING, CONNECTED }

    public record Status(State state, SessionInfo session, String message) {
    }

    /** Consistent view for the upload worker; {@code transport}/{@code session} are null when logged out. */
    public record Snapshot(long generation, GatewayTransport transport, SessionInfo session, boolean canIngest) {
    }

    private final Object lock = new Object();
    private final LoginBackoff backoff;
    private final List<Consumer<Status>> listeners = new CopyOnWriteArrayList<>();
    private volatile long generation;
    private volatile GatewayTransport transport;
    private volatile SessionInfo session;
    private volatile Status status = new Status(State.DISCONNECTED, null, "");

    public SessionManager(LoginBackoff backoff) {
        this.backoff = backoff;
    }

    public void addListener(Consumer<Status> listener) {
        listeners.add(listener);
    }

    public Status status() {
        return status;
    }

    public SessionInfo session() {
        return session;
    }

    public GatewayTransport transport() {
        return transport;
    }

    /** Changes on every login and logout; records and batches are tagged with it. */
    public long generation() {
        return generation;
    }

    public ScopeMatcher scope() {
        SessionInfo s = session;
        return s == null ? ScopeMatcher.EMPTY : s.scope();
    }

    public boolean canIngest() {
        SessionInfo s = session;
        return s != null && s.canIngest() && status.state() == State.CONNECTED;
    }

    public Snapshot snapshot() {
        synchronized (lock) {
            return new Snapshot(generation, transport, session, canIngest());
        }
    }

    public long secondsUntilLoginAllowed() {
        return backoff.secondsUntilAllowed();
    }

    /** Blocking; call from a background thread. {@code candidate} is closed unless it becomes the session. */
    public Status login(GatewayTransport candidate) {
        long wait = backoff.secondsUntilAllowed();
        if (wait > 0) {
            candidate.close();
            return publish(new Status(State.DISCONNECTED, null, "Too many attempts. Try again in " + wait + " s."));
        }
        long gen;
        GatewayTransport previous;
        synchronized (lock) {
            gen = ++generation;
            previous = transport;
            transport = null;
            session = null;
            publishLocked(new Status(State.CONNECTING, null, "Connecting..."));
        }
        closeQuietly(previous);
        Status result;
        try {
            ApiResponse response = candidate.call("BurpGetSession", new JsonObject());
            if (response.ok()) {
                SessionInfo info = SessionInfo.parse(response.data(), null);
                synchronized (lock) {
                    if (gen != generation) {
                        closeQuietly(candidate);
                        return status;
                    }
                    backoff.onSuccess();
                    transport = candidate;
                    session = info;
                    return publishLocked(new Status(State.CONNECTED, info, connectedMessage(info)));
                }
            }
            if (response.error() == ApiResponse.LIMIT_ERR) {
                backoff.onServerCooldown(Math.min(MAX_SERVER_WAIT_SECONDS, response.retryAfterSeconds(60)));
                result = new Status(State.DISCONNECTED, null,
                        "Too many attempts. Try again in " + backoff.secondsUntilAllowed() + " s.");
            } else if (response.error() == ApiResponse.ACCESS_ERR) {
                backoff.onFailure();
                result = new Status(State.DISCONNECTED, null, ACCESS_DENIED_MESSAGE);
            } else {
                result = new Status(State.DISCONNECTED, null, "FAZE could not complete the login. Try again later.");
            }
        } catch (GatewayTransport.TransportException e) {
            result = new Status(State.DISCONNECTED, null, e.retryable()
                    ? "Cannot reach FAZE: " + e.getMessage()
                    : "FAZE rejected the request (" + e.getMessage() + "). Check the API URL.");
        } catch (RuntimeException e) {
            result = new Status(State.DISCONNECTED, null, "Unexpected response from FAZE.");
        }
        closeQuietly(candidate);
        synchronized (lock) {
            return gen == generation ? publishLocked(result) : status;
        }
    }

    /** Re-reads scope with {@code if_scope_version}. Access loss disconnects; network errors keep the old scope. */
    public void refresh() {
        long gen;
        GatewayTransport t;
        SessionInfo current;
        synchronized (lock) {
            gen = generation;
            t = transport;
            current = session;
        }
        if (t == null || current == null) {
            return;
        }
        JsonObject body = new JsonObject();
        body.addProperty("if_scope_version", current.scope().version());
        try {
            ApiResponse response = t.call("BurpGetSession", body);
            if (response.ok()) {
                SessionInfo info = SessionInfo.parse(response.data(), current);
                synchronized (lock) {
                    if (gen == generation && transport == t) {
                        session = info;
                        publishLocked(new Status(State.CONNECTED, info, connectedMessage(info)));
                    }
                }
            } else if (response.error() == ApiResponse.ACCESS_ERR) {
                logoutIfCurrent(gen, "Access was revoked. Log in again.");
            }
        } catch (GatewayTransport.TransportException | RuntimeException ignored) {
            // keep the last known scope; the next refresh retries
        }
    }

    public void logout(String message) {
        GatewayTransport previous;
        synchronized (lock) {
            previous = endLocked(message);
        }
        closeQuietly(previous);
    }

    /** Logs out only if no login/logout happened since {@code gen} was read. */
    public boolean logoutIfCurrent(long gen, String message) {
        GatewayTransport previous;
        synchronized (lock) {
            if (gen != generation) {
                return false;
            }
            previous = endLocked(message);
        }
        closeQuietly(previous);
        return true;
    }

    private GatewayTransport endLocked(String message) {
        generation++;
        GatewayTransport previous = transport;
        transport = null;
        session = null;
        publishLocked(new Status(State.DISCONNECTED, null, message));
        return previous;
    }

    private static void closeQuietly(GatewayTransport t) {
        if (t != null) {
            try {
                t.close();
            } catch (RuntimeException ignored) {
                // closing is best effort
            }
        }
    }

    private static String connectedMessage(SessionInfo info) {
        String base = "Connected to " + info.artName() + " (" + info.role() + ")";
        return info.canIngest() ? base : base + " - read only, Editor role required to capture";
    }

    private Status publish(Status next) {
        synchronized (lock) {
            return publishLocked(next);
        }
    }

    private Status publishLocked(Status next) {
        status = next;
        for (Consumer<Status> l : listeners) {
            try {
                l.accept(next);
            } catch (RuntimeException ignored) {
                // a broken listener must not break the session
            }
        }
        return next;
    }
}
