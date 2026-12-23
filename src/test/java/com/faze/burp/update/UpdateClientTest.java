package com.faze.burp.update;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class UpdateClientTest {

    HttpServer server;
    int port;
    final AtomicReference<String> seenKey = new AtomicReference<>();
    volatile int latestStatus = 200;
    volatile String latestBody = "";
    volatile int versionStatus = 200;
    volatile String versionBody = "";
    volatile byte[] jar = jarBytes();
    volatile String shaLine;
    volatile String redirectTo;

    @TempDir
    Path dir;

    @BeforeEach
    void start() throws IOException {
        shaLine = UpdateClient.sha256(jar) + "  faze-burp-extension-999.0.0.jar\n";
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        port = server.getAddress().getPort();
        latestBody = releaseJson("999.0.0", jar.length);
        versionBody = versionJson("999.0.0");
        server.createContext("/", ex -> {
            seenKey.set(ex.getRequestHeaders().getFirst("apikey"));
            String path = ex.getRequestURI().getPath();
            if (redirectTo != null && path.endsWith(".jar")) {
                ex.getResponseHeaders().add("Location", redirectTo);
                ex.sendResponseHeaders(302, -1);
                ex.close();
                return;
            }
            byte[] out;
            int status = 200;
            if (path.equals(UpdateHosts.VERSION_PATH)) {
                status = versionStatus;
                out = versionBody.getBytes(StandardCharsets.UTF_8);
            } else if (path.equals(UpdateHosts.LATEST_PATH)) {
                status = latestStatus;
                out = latestBody.getBytes(StandardCharsets.UTF_8);
            } else if (path.endsWith(".sha256")) {
                out = shaLine.getBytes(StandardCharsets.UTF_8);
            } else if (path.endsWith(".jar")) {
                out = jar;
            } else {
                status = 404;
                out = new byte[0];
            }
            ex.sendResponseHeaders(status, out.length == 0 ? -1 : out.length);
            if (out.length > 0) {
                ex.getResponseBody().write(out);
            }
            ex.close();
        });
        server.start();
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    @Test
    void newerReleaseIsOfferedAndOlderReleaseIsNot() throws Exception {
        UpdateClient client = client();
        UpdateClient.CheckResult newer = client.check();
        assertEquals(UpdateClient.Kind.AVAILABLE, newer.kind());
        assertEquals("999.0.0", newer.offer().version().toString());
        assertEquals(null, seenKey.get());

        versionBody = versionJson("1.0.0");
        latestBody = releaseJson("1.0.0", jar.length);
        assertEquals(UpdateClient.Kind.UP_TO_DATE, client.check().kind());
        client.close();
    }

    @Test
    void missingVersionFileIsReportedWithoutAnOffer() throws Exception {
        versionStatus = 404;
        UpdateClient client = client();
        assertEquals(UpdateClient.Kind.NO_RELEASE, client.check().kind());
        client.close();
    }

    @Test
    void newerBranchVersionWithoutAReleaseHasNoDownload() throws Exception {
        latestStatus = 404;
        UpdateClient client = client();
        UpdateClient.CheckResult result = client.check();
        assertEquals(UpdateClient.Kind.AVAILABLE, result.kind());
        assertEquals("999.0.0", result.remote().toString());
        assertEquals(null, result.offer());
        client.close();
    }

    @Test
    void stagingChannelDoesNotOfferAProductionDownload() throws Exception {
        UpdateClient client = new UpdateClient(
                URI.create("http://127.0.0.1:" + port + UpdateHosts.VERSION_PATH + "?ref=staging"),
                URI.create("http://127.0.0.1:" + port + UpdateHosts.LATEST_PATH),
                false, true);
        UpdateClient.CheckResult result = client.check();
        assertEquals(UpdateClient.Kind.AVAILABLE, result.kind());
        assertEquals(null, result.offer());
        client.close();
    }

    @Test
    void downloadSavesTheJarOnlyWhenTheHashMatches() throws Exception {
        UpdateClient client = client();
        ReleaseOffer offer = client.check().offer();
        Path saved = client.download(offer, dir, dir.resolve("faze-burp-extension-1.0.0.jar"));
        assertEquals("faze-burp-extension-999.0.0.jar", saved.getFileName().toString());
        assertTrue(Files.readAllBytes(saved).length > 0);
        assertTrue(Files.readString(dir.resolve("faze-burp-extension-999.0.0.jar.sha256")).startsWith(UpdateClient.sha256(jar)));

        shaLine = "0".repeat(64) + "  faze-burp-extension-999.0.0.jar\n";
        Path other = dir.resolve("bad");
        assertThrows(UpdateClient.UpdateException.class, () -> client.download(offer, other, null));
        assertFalse(Files.exists(other.resolve("faze-burp-extension-999.0.0.jar")));
        client.close();
    }

    @Test
    void redirectOffTheAllowlistIsRejected() throws Exception {
        redirectTo = "https://evil.example/faze-burp-extension-999.0.0.jar";
        UpdateClient client = client();
        ReleaseOffer offer = client.check().offer();
        UpdateClient.UpdateException error = assertThrows(UpdateClient.UpdateException.class,
                () -> client.download(offer, dir, null));
        assertTrue(error.getMessage().contains("allowed GitHub hosts"));
        client.close();
    }

    @Test
    void productionAllowlistRejectsOtherHostsAndTheDevJar() {
        assertTrue(UpdateHosts.allowed(UpdateHosts.LATEST, true));
        assertTrue(UpdateHosts.allowed(UpdateHosts.versionUri("master"), true));
        assertTrue(UpdateHosts.allowed(UpdateHosts.versionUri("staging"), true));
        assertTrue(UpdateHosts.allowed(UpdateHosts.versionUri("dev"), true));
        assertFalse(UpdateHosts.allowed(URI.create(
                "https://api.github.com" + UpdateHosts.VERSION_PATH + "?ref=main"), true));
        assertFalse(UpdateHosts.allowed(URI.create("https://evil.example" + UpdateHosts.LATEST_PATH), true));
        assertFalse(UpdateHosts.allowed(URI.create(
                "https://github.com/faze-security/Faze-BurpSuite-Extension/releases/download/v999.0.0/faze-burp-extension-999.0.0-dev.jar"),
                false));
        assertTrue(UpdateHosts.allowed(URI.create(
                "https://github.com/faze-security/Faze-BurpSuite-Extension/releases/download/v999.0.0/faze-burp-extension-999.0.0.jar"),
                false));
        assertTrue(UpdateHosts.isUpdateTraffic(
                "https://api.github.com/repos/faze-security/Faze-BurpSuite-Extension/releases/latest"));
        assertTrue(UpdateHosts.isUpdateTraffic(
                "https://api.github.com/repos/faze-security/Faze-BurpSuite-Extension/contents/VERSION?ref=master"));
        assertFalse(UpdateHosts.isUpdateTraffic("https://github.com/faze-security/Faze-BurpSuite-Extension"));
        assertFalse(UpdateHosts.isUpdateTraffic("https://release-assets.githubusercontent.com/github-production-release-asset/1"));
        assertFalse(UpdateHosts.isUpdateTraffic("https://objects.githubusercontent.com/github-production-release-asset/1"));
    }

    @Test
    void versionsCompareAndRejectLooseTags() {
        assertTrue(ExtensionVersion.parse("v999.0.0").orElseThrow()
                .compareTo(ExtensionVersion.parse("1.0.0").orElseThrow()) > 0);
        assertTrue(ExtensionVersion.parse("1.2").isEmpty());
        assertTrue(ExtensionVersion.parse("1.0.0-dev").isEmpty());
    }

    @Test
    void releaseWithoutChecksumIsRejected() {
        String json = releaseJson("999.0.0", 12).replace("faze-burp-extension-999.0.0.jar.sha256", "notes.txt");
        assertThrows(UpdateClient.UpdateException.class, () -> UpdateClient.parseRelease(json, true));
    }

    private UpdateClient client() {
        return new UpdateClient(
                URI.create("http://127.0.0.1:" + port + UpdateHosts.VERSION_PATH + "?ref=master"),
                URI.create("http://127.0.0.1:" + port + UpdateHosts.LATEST_PATH),
                true, true);
    }

    private static String versionJson(String version) {
        String encoded = java.util.Base64.getEncoder().encodeToString((version + "\n").getBytes(StandardCharsets.UTF_8));
        return "{\"encoding\":\"base64\",\"content\":\"" + encoded + "\"}";
    }

    private String releaseJson(String version, int size) {
        String base = "http://127.0.0.1:" + port + "/faze-security/Faze-BurpSuite-Extension/releases/download/v"
                + version + "/";
        return "{\"tag_name\":\"v" + version + "\",\"draft\":false,\"prerelease\":false,\"assets\":["
                + "{\"name\":\"faze-burp-extension-" + version + ".jar\",\"size\":" + size
                + ",\"browser_download_url\":\"" + base + "faze-burp-extension-" + version + ".jar\"},"
                + "{\"name\":\"faze-burp-extension-" + version + ".jar.sha256\",\"size\":80,"
                + "\"browser_download_url\":\"" + base + "faze-burp-extension-" + version + ".jar.sha256\"}]}";
    }

    private static byte[] jarBytes() {
        return new byte[]{'P', 'K', 3, 4, 1, 2, 3, 4};
    }
}
