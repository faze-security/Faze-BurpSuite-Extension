package com.faze.burp.capture;

import burp.api.montoya.logging.Logging;
import burp.api.montoya.proxy.websocket.BinaryMessageReceivedAction;
import burp.api.montoya.proxy.websocket.BinaryMessageToBeSentAction;
import burp.api.montoya.proxy.websocket.InterceptedBinaryMessage;
import burp.api.montoya.proxy.websocket.InterceptedTextMessage;
import burp.api.montoya.proxy.websocket.ProxyMessageHandler;
import burp.api.montoya.proxy.websocket.ProxyWebSocketCreation;
import burp.api.montoya.proxy.websocket.ProxyWebSocketCreationHandler;
import burp.api.montoya.proxy.websocket.TextMessageReceivedAction;
import burp.api.montoya.proxy.websocket.TextMessageToBeSentAction;
import burp.api.montoya.websocket.Direction;

import com.faze.burp.privacy.RedactionPolicy;

import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Observes Proxy WebSocket messages and always forwards them unchanged (never intercepts, edits
 * or drops). Only the "received" callbacks are used: Burp calls them once per message in either
 * direction, while the "to be sent" callbacks would report each message a second time.
 */
public final class WebSocketCaptureHandler implements ProxyWebSocketCreationHandler {

    private final CaptureCore core;
    private final Logging logging;
    private final AtomicBoolean errorLogged = new AtomicBoolean();

    public WebSocketCaptureHandler(CaptureCore core, Logging logging) {
        this.core = core;
        this.logging = logging;
    }

    @Override
    public void handleWebSocketCreation(ProxyWebSocketCreation creation) {
        try {
            // Registered even while capture is off: the box and the capture switch are checked per
            // message, so turning them on later also covers connections that are already open.
            String url = creation.upgradeRequest().url();
            creation.proxyWebSocket().registerProxyMessageHandler(new Messages(url));
        } catch (RuntimeException e) {
            logOnce(e);
        }
    }

    private final class Messages implements ProxyMessageHandler {
        private final String url;

        Messages(String url) {
            this.url = url;
        }

        @Override
        public TextMessageReceivedAction handleTextMessageReceived(InterceptedTextMessage message) {
            try {
                core.onWebSocketMessage(url, message.direction() == Direction.CLIENT_TO_SERVER, false, () -> {
                    String text = message.payload();
                    // At most one char more than the cap, so an oversize frame is detectable but never copied whole.
                    int limit = RedactionPolicy.MAX_BODY_BYTES + 1;
                    return (text.length() > limit ? text.substring(0, limit) : text).getBytes(StandardCharsets.UTF_8);
                });
            } catch (RuntimeException e) {
                logOnce(e);
            }
            return TextMessageReceivedAction.continueWith(message);
        }

        @Override
        public TextMessageToBeSentAction handleTextMessageToBeSent(InterceptedTextMessage message) {
            return TextMessageToBeSentAction.continueWith(message);
        }

        @Override
        public BinaryMessageReceivedAction handleBinaryMessageReceived(InterceptedBinaryMessage message) {
            try {
                // Binary frames are never uploaded (metadata only), so no payload bytes are copied at all.
                core.onWebSocketMessage(url, message.direction() == Direction.CLIENT_TO_SERVER, true,
                        () -> new byte[0]);
            } catch (RuntimeException e) {
                logOnce(e);
            }
            return BinaryMessageReceivedAction.continueWith(message);
        }

        @Override
        public BinaryMessageToBeSentAction handleBinaryMessageToBeSent(InterceptedBinaryMessage message) {
            return BinaryMessageToBeSentAction.continueWith(message);
        }
    }

    private void logOnce(RuntimeException e) {
        if (errorLogged.compareAndSet(false, true)) {
            logging.logToError("FAZE WebSocket capture error (further errors suppressed): "
                    + e.getClass().getSimpleName());
        }
    }
}
