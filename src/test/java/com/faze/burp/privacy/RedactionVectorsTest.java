package com.faze.burp.privacy;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;

/** Same redaction vectors as Finder-host {@code burp_capture/tests/test_scope.py}; both sides must agree. */
class RedactionVectorsTest {

    static JsonObject vectors() throws IOException {
        Path file = Path.of(System.getProperty("contracts.dir", "contracts"), "scope_vectors.json");
        return JsonParser.parseString(Files.readString(file, StandardCharsets.UTF_8)).getAsJsonObject();
    }

    private static String apply(String message) {
        return new String(RedactionPolicy.apply(message.getBytes(StandardCharsets.ISO_8859_1)).bytes(),
                StandardCharsets.ISO_8859_1);
    }

    @TestFactory
    Stream<DynamicTest> redactMessage() throws IOException {
        List<DynamicTest> tests = new ArrayList<>();
        for (JsonElement e : vectors().getAsJsonArray("redact_message")) {
            JsonObject c = e.getAsJsonObject();
            String expect = c.get("expect").getAsString();
            tests.add(DynamicTest.dynamicTest(c.get("name").getAsString(), () -> {
                assertEquals(expect, apply(c.get("input").getAsString()));
                assertEquals(expect, apply(expect), "idempotent");
            }));
        }
        return tests.stream();
    }

    @TestFactory
    Stream<DynamicTest> redactPayload() throws IOException {
        List<DynamicTest> tests = new ArrayList<>();
        for (JsonElement e : vectors().getAsJsonArray("redact_payload")) {
            JsonObject c = e.getAsJsonObject();
            String input = c.get("input").getAsString();
            String expect = c.get("expect").getAsString();
            tests.add(DynamicTest.dynamicTest(input, () -> {
                assertEquals(expect, SensitiveNames.redactPayload(input));
                assertEquals(expect, SensitiveNames.redactPayload(expect), "idempotent");
            }));
        }
        return tests.stream();
    }

    @TestFactory
    Stream<DynamicTest> redactQuery() throws IOException {
        List<DynamicTest> tests = new ArrayList<>();
        for (JsonElement e : vectors().getAsJsonArray("redact_query")) {
            JsonObject c = e.getAsJsonObject();
            String input = c.get("input").getAsString();
            String expect = c.get("expect").getAsString();
            tests.add(DynamicTest.dynamicTest(input, () -> {
                assertEquals(expect, SensitiveNames.redactQuery(input));
                assertEquals(expect, SensitiveNames.redactQuery(expect), "idempotent");
            }));
        }
        return tests.stream();
    }
}
