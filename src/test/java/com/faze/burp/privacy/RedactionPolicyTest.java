package com.faze.burp.privacy;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RedactionPolicyTest {

    private static String s(byte[] b) {
        return new String(b, StandardCharsets.ISO_8859_1);
    }

    @Test
    void removesSensitiveHeadersNameAndValue() {
        byte[] raw = ("POST /login HTTP/1.1\r\nHost: a.example.com\r\nCookie: sid=SECRET\r\n"
                + "authorization: Bearer SECRET\r\nX-API-Key: SECRET\r\nContent-Type: application/json\r\n\r\n{\"a\":1}")
                .getBytes(StandardCharsets.ISO_8859_1);
        RedactionPolicy.Result r = RedactionPolicy.apply(raw);
        String out = s(r.bytes());
        assertFalse(out.contains("SECRET"));
        assertFalse(out.toLowerCase().contains("cookie"));
        assertTrue(out.startsWith("POST /login HTTP/1.1\r\nHost: a.example.com\r\nContent-Type: application/json\r\n\r\n"));
        assertTrue(out.endsWith("{\"a\":1}"));
        assertEquals(3, r.removedHeaders());
        assertFalse(r.truncated());
    }

    @Test
    void removesSetCookieFromResponses() {
        byte[] raw = "HTTP/1.1 200 OK\r\nSet-Cookie: s=SECRET\r\n\r\nok".getBytes(StandardCharsets.ISO_8859_1);
        assertFalse(s(RedactionPolicy.apply(raw).bytes()).contains("SECRET"));
    }

    @Test
    void truncatesLargeBodiesAndKeepsBinary() {
        byte[] head = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1);
        byte[] raw = new byte[head.length + RedactionPolicy.MAX_BODY_BYTES + 10];
        System.arraycopy(head, 0, raw, 0, head.length);
        for (int i = head.length; i < raw.length; i++) {
            raw[i] = (byte) 0xff;
        }
        RedactionPolicy.Result r = RedactionPolicy.apply(raw);
        assertTrue(r.truncated());
        assertEquals(head.length + RedactionPolicy.MAX_BODY_BYTES, r.bytes().length);
        assertEquals((byte) 0xff, r.bytes()[r.bytes().length - 1]);
    }

    @Test
    void handlesBareLfAndNoBody() {
        byte[] raw = "GET / HTTP/1.1\nHost: a\nCookie: x=1\n\n".getBytes(StandardCharsets.ISO_8859_1);
        assertEquals("GET / HTTP/1.1\r\nHost: a\r\n\r\n", s(RedactionPolicy.apply(raw).bytes()));
        assertEquals(0, RedactionPolicy.apply(new byte[0]).bytes().length);
    }
}
