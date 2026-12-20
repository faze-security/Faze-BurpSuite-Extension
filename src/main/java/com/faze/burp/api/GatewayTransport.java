package com.faze.burp.api;

import com.google.gson.JsonObject;

/** One authenticated Gateway call. Implementations never log the body or the API key. */
public interface GatewayTransport {

    /**
     * Network errors, timeouts, 5xx, 429 and unparsable replies are {@code retryable}; other HTTP
     * 4xx without a Gateway envelope (wrong URL, proxy refusing the request) are not.
     */
    final class TransportException extends Exception {
        private final boolean retryable;

        public TransportException(String message) {
            this(message, true, null);
        }

        public TransportException(String message, Throwable cause) {
            this(message, true, cause);
        }

        public TransportException(String message, boolean retryable, Throwable cause) {
            super(message, cause);
            this.retryable = retryable;
        }

        public boolean retryable() {
            return retryable;
        }
    }

    ApiResponse call(String function, JsonObject body) throws TransportException;

    /** Releases connections; the transport must not be used afterwards. */
    default void close() {
    }
}
