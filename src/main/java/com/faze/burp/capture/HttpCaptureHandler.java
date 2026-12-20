package com.faze.burp.capture;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import burp.api.montoya.logging.Logging;
import com.faze.burp.privacy.RedactionPolicy;

import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Observes Burp traffic and always continues it unchanged. Failures are swallowed (logged once)
 * so a capture bug can never break the user's testing.
 */
public final class HttpCaptureHandler implements HttpHandler {

    private final CaptureCore core;
    private final Logging logging;
    private final AtomicBoolean errorLogged = new AtomicBoolean();

    public HttpCaptureHandler(CaptureCore core, Logging logging) {
        this.core = core;
        this.logging = logging;
    }

    @Override
    public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent request) {
        try {
            ToolType tool = request.toolSource().toolType();
            if (core.wants(tool)) {
                core.onRequest(request.messageId(), tool, request::url, request::method,
                        () -> bounded(request.toByteArray(), request.bodyOffset()));
            }
        } catch (RuntimeException e) {
            logOnce(e);
        }
        return RequestToBeSentAction.continueWith(request);
    }

    @Override
    public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived response) {
        try {
            core.onResponse(response.messageId(), response.statusCode(),
                    () -> bounded(response.toByteArray(), response.bodyOffset()));
        } catch (RuntimeException e) {
            logOnce(e);
        }
        return ResponseReceivedAction.continueWith(response);
    }

    /** Copies headers plus at most one byte more than the body cap, so truncation is detectable. */
    static byte[] bounded(ByteArray all, int bodyOffset) {
        int length = all.length();
        long limit = (long) Math.max(0, bodyOffset) + RedactionPolicy.MAX_BODY_BYTES + 1;
        if (length <= limit) {
            return all.getBytes();
        }
        return all.subArray(0, (int) limit).getBytes();
    }

    private void logOnce(RuntimeException e) {
        if (errorLogged.compareAndSet(false, true)) {
            logging.logToError("FAZE capture error (further errors suppressed): " + e.getClass().getSimpleName());
        }
    }
}
