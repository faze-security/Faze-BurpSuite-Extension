package com.faze.burp.capture;

import burp.api.montoya.core.ByteArray;
import com.faze.burp.privacy.RedactionPolicy;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

class HttpCaptureHandlerTest {

    /** Minimal ByteArray backed by a Java array; only the methods {@code bounded} uses. */
    static ByteArray bytes(byte[] data) {
        return (ByteArray) Proxy.newProxyInstance(ByteArray.class.getClassLoader(), new Class<?>[]{ByteArray.class},
                (proxy, m, args) -> switch (m.getName()) {
                    case "length" -> data.length;
                    case "getBytes" -> data.clone();
                    case "subArray" -> bytes(Arrays.copyOfRange(data, (int) args[0], (int) args[1]));
                    default -> throw new UnsupportedOperationException(m.getName());
                });
    }

    @Test
    void smallMessagesAreCopiedWhole() {
        byte[] data = new byte[100];
        assertArrayEquals(data, HttpCaptureHandler.bounded(bytes(data), 40));
    }

    @Test
    void largeBodiesAreCutOneByteAfterTheCap() {
        int headers = 300;
        byte[] data = new byte[headers + RedactionPolicy.MAX_BODY_BYTES * 4];
        assertEquals(headers + RedactionPolicy.MAX_BODY_BYTES + 1, HttpCaptureHandler.bounded(bytes(data), headers).length);
    }

    @Test
    void negativeBodyOffsetIsTreatedAsZero() {
        byte[] data = new byte[RedactionPolicy.MAX_BODY_BYTES * 2];
        assertEquals(RedactionPolicy.MAX_BODY_BYTES + 1, HttpCaptureHandler.bounded(bytes(data), -1).length);
    }
}
