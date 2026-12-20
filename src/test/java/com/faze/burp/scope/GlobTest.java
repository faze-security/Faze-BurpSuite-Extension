package com.faze.burp.scope;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Expected values are what Python {@code fnmatch.fnmatchcase} returns for the same inputs. */
class GlobTest {

    static boolean m(String pattern, String text) {
        return Glob.compile(pattern).matches(text);
    }

    @Test
    void starAndQuestionMark() {
        assertTrue(m("*/logout*", "/app/logout?x=1"));
        assertTrue(m("a?c", "abc"));
        assertFalse(m("a?c", "ac"));
        assertTrue(m("*", ""));
        assertTrue(m("a**b", "ab"));
        assertFalse(m("a*b", "a/c"));
    }

    @Test
    void characterClasses() {
        assertTrue(m("v[0-9]", "v7"));
        assertFalse(m("v[0-9]", "vx"));
        assertTrue(m("v[!0-9]", "vx"));
        assertFalse(m("v[!0-9]", "v7"));
        assertTrue(m("[]]", "]"));
        assertTrue(m("[!]]", "a"));
        assertFalse(m("[z-a]", "m"), "reversed range matches nothing");
        assertTrue(m("[!]", "[!]"), "']' right after '!' is a member, so the class is unclosed and literal");
        assertFalse(m("[!]", "!"));
    }

    @Test
    void unclosedBracketIsLiteral() {
        assertTrue(m("a[b", "a[b"));
        assertFalse(m("a[b", "ab"));
    }

    @Test
    void regexMetacharactersAreLiteral() {
        assertTrue(m("/a.b(c)+$", "/a.b(c)+$"));
        assertFalse(m("/a.b", "/axb"));
    }

    @Test
    @Timeout(value = 2, unit = TimeUnit.SECONDS)
    void pathologicalPatternIsNotExponential() {
        String text = "a".repeat(5000) + "b";
        assertFalse(m("*a*a*a*a*a*a*a*a*a*a*c", text));
    }
}
