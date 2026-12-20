package com.faze.burp.scope;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Same vectors as Finder-host {@code burp_capture/tests/test_scope.py}. */
class ScopeMatcherVectorsTest {

    static JsonObject vectors() throws IOException {
        Path file = Path.of(System.getProperty("contracts.dir", "contracts"), "scope_vectors.json");
        return JsonParser.parseString(Files.readString(file, StandardCharsets.UTF_8)).getAsJsonObject();
    }

    @TestFactory
    Stream<DynamicTest> goldenVectors() throws IOException {
        List<DynamicTest> tests = new ArrayList<>();
        for (JsonElement e : vectors().getAsJsonArray("match")) {
            JsonObject c = e.getAsJsonObject();
            tests.add(DynamicTest.dynamicTest(c.get("name").getAsString(), () -> run(c)));
        }
        return tests.stream();
    }

    private static void run(JsonObject c) {
        List<ScopeAsset> assets = new ArrayList<>();
        long id = 1;
        for (JsonElement a : c.getAsJsonArray("assets")) {
            JsonObject o = a.getAsJsonObject();
            String protocol = o.has("protocol") ? o.get("protocol").getAsString() : "";
            String type = o.has("type") ? o.get("type").getAsString() : "";
            ScopeAsset.parse(id++, o.get("asset").getAsString(), protocol, type).ifPresent(assets::add);
        }
        List<String> exclude = new ArrayList<>();
        if (c.has("exclude")) {
            for (JsonElement x : c.getAsJsonArray("exclude")) {
                exclude.add(x.getAsString());
            }
        }
        ScopeMatcher.Decision d = new ScopeMatcher(assets, exclude, "v").decide(c.get("url").getAsString());
        String expect = c.get("expect").getAsString();
        if (expect.equals("match")) {
            assertTrue(d.inScope(), "expected match");
            assertEquals(c.get("matched_asset").getAsString(), d.asset().asset());
        } else {
            assertEquals(expect, d.reason().name().toLowerCase(Locale.ROOT));
        }
    }

    @Test
    void vectorFileIsNotEmpty() throws IOException {
        JsonArray cases = vectors().getAsJsonArray("match");
        assertNotNull(cases);
        assertTrue(cases.size() >= 20);
    }

    /** Same cases as Finder-host {@code test_assets_that_never_match}. */
    @Test
    void assetsThatNeverMatch() {
        String[][] cases = {
                {"api.example.com", "grpc", ""}, {"", "https", ""}, {"github.com/acme/app", "", "code"},
                {"github.com", "", "Skills"}, {"ftp://files.example.com", "", ""}, {"*.10.0.0.5", "https", ""},
                {"a*.example.com", "https", ""}, {"10.0.0.0/15", "", "infra"}, {"10.0.0.0/33", "", "infra"},
                {"10.0.0.256/24", "", "infra"}, {"10.0.0.9-10.0.0.1", "", "infra"},
                {"10.0.0.0-10.1.0.0", "", "infra"}, {"app.example.com:0", "https", ""},
        };
        for (String[] c : cases) {
            assertFalse(ScopeAsset.parse(1, c[0], c[1], c[2]).isPresent(), String.join("|", c));
        }
    }

    @Test
    void assetKinds() {
        ScopeAsset host = ScopeAsset.parse(1, "example.com:8443/api", "https", "").orElseThrow();
        assertEquals(ScopeAsset.Kind.HOST, host.kind());
        assertEquals(8443, host.port());
        assertEquals("/api", host.path());
        ScopeAsset net = ScopeAsset.parse(2, "10.0.0.0/24", "", "infra").orElseThrow();
        assertEquals(ScopeAsset.Kind.RANGE, net.kind());
        assertEquals(167772160L, net.start());
        assertEquals(167772415L, net.end());
        assertTrue(ScopeAsset.parse(3, "*.example.com", "https", "").orElseThrow().wildcard());
        assertEquals(-1, Urls.ipv4Value("1.2.3"));
        assertEquals(-1, Urls.ipv4Value("01.2.3.4"));
        assertEquals(-1, Urls.ipv4Value("1.2.3.256"));
        assertEquals(4294967295L, Urls.ipv4Value("255.255.255.255"));
        assertFalse(Urls.parse("https://app.example.com:+80/").isPresent());
    }

    @Test
    void lenientSplitKeepsOddQueryCharacters() {
        assertTrue(Urls.parse("https://app.example.com/a?x={y}|z").isPresent());
        assertFalse(Urls.parse("https://app.example.com:99999/").isPresent());
        assertEquals("evil.test", Urls.parse("https://app.example.com@evil.test/").orElseThrow().host());
        assertEquals("::1", Urls.parse("http://[::1]:8080/x").orElseThrow().host());
    }
}
