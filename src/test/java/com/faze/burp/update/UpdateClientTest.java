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
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The whole check against a local stand-in for GitHub: find, download, verify, store, and what the tab is told. */
class UpdateClientTest {

    private static final byte[] JAR = "PK jar".getBytes(StandardCharsets.US_ASCII);

    @TempDir
    Path dir;
    private HttpServer server;
    private volatile int status = 200;
    private volatile String releases = "";
    private volatile String redirect;
    private final Map<String, byte[]> files = new ConcurrentHashMap<>();
    private final List<String> requested = new CopyOnWriteArrayList<>();
    private final List<Updates.View> views = new ArrayList<>();
    private UpdateStore store;

    @BeforeEach
    void start() throws IOException {
        store = new UpdateStore(dir, "prod", TestRelease.KEY.getPublic());
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", ex -> {
            String path = ex.getRequestURI().getPath();
            requested.add(path);
            byte[] body = path.equals("/releases") ? releases.getBytes(StandardCharsets.UTF_8) : files.get(path);
            int code = path.equals("/releases") ? status : body == null ? 404 : 200;
            if (redirect != null && path.endsWith(".jar")) {
                ex.getResponseHeaders().add("Location", redirect);
                code = 302;
                body = null;
            }
            ex.sendResponseHeaders(code, body == null || body.length == 0 ? -1 : body.length);
            if (body != null && body.length > 0) {
                ex.getResponseBody().write(body);
            }
            ex.close();
        });
        server.start();
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    private String base() {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    private String publish(String version, byte[] manifest) {
        String jar = "faze-burp-extension-" + version + ".jar";
        files.put("/" + jar, JAR);
        String assets = asset(jar);
        if (manifest != null) {
            files.put("/" + jar + ".update", manifest);
            assets += "," + asset(jar + ".update");
        }
        return "{\"tag_name\":\"v" + version + "\",\"draft\":false,\"assets\":[" + assets + "]}";
    }

    private String publish(String version) {
        return publish(version, TestRelease.manifest(version, 1, JAR, TestRelease.KEY.getPrivate()));
    }

    private String asset(String name) {
        return "{\"name\":\"" + name + "\",\"browser_download_url\":\"" + base() + "/" + name + "\"}";
    }

    private Updates.View check(String current, String channel) {
        UpdateClient client = new UpdateClient(channel, URI.create(base() + "/releases"), true);
        UpdateChecker checker = new UpdateChecker(ExtensionVersion.parse(current).orElseThrow(),
                new UpdateHost(1, dir, () -> { }), store, client, views::add);
        checker.check();
        checker.stop();
        return views.get(views.size() - 1);
    }

    private Updates.View check() {
        return check("1.0.2", "prod");
    }

    private long stored() throws IOException {
        try (Stream<Path> s = Files.list(dir)) {
            return s.filter(p -> !p.getFileName().toString().equals("state.properties")).count();
        }
    }

    @Test
    void aNewerReleaseIsDownloadedVerifiedAndReady() throws Exception {
        releases = publish("1.0.3");
        Updates.View view = check();
        assertEquals(Updates.State.READY, view.state());
        assertEquals("1.0.3", view.version().toString());
        assertEquals(2, stored());
        assertEquals(List.of("CHECKING", "DOWNLOADING", "READY"),
                views.stream().map(v -> v.state().name()).collect(Collectors.toList()));

        requested.clear();
        assertEquals(Updates.State.READY, check().state());
        assertEquals(List.of("/releases"), requested, "a stored version is not downloaded again");
        status = 500;
        assertEquals(Updates.State.READY, check().state(), "still ready when GitHub is unreachable");
    }

    @Test
    void theSameOrAnOlderReleaseChangesNothing() throws Exception {
        releases = publish("1.0.2");
        assertEquals(Updates.State.CURRENT, check().state());
        releases = publish("1.0.1");
        assertEquals(Updates.State.CURRENT, check().state());
        status = 404;
        assertEquals(Updates.State.CURRENT, check().state());
        assertEquals(0, stored());
    }

    @Test
    void theNewestReleaseOfTheChannelIsChosen() {
        store = new UpdateStore(dir, "dev", TestRelease.KEY.getPublic());
        releases = "[" + String.join(",", publish("2.0.0"), publish("1.0.3-dev.2"), publish("1.0.3-dev.10"),
                publish("1.0.4-staging.1"), "{\"tag_name\":\"nightly\"}") + "]";
        assertEquals("1.0.3-dev.10", check("1.0.3-dev.1", "dev").version().toString());
    }

    @Test
    void aForgedOrMislabelledReleaseIsRefusedBeforeItsJarIsFetched() throws Exception {
        for (byte[] manifest : new byte[][]{
                TestRelease.manifest("1.0.3", 1, JAR, TestRelease.newKey().getPrivate()),
                TestRelease.manifest("1.0.2", 1, JAR, TestRelease.KEY.getPrivate()),
                "nonsense".getBytes(StandardCharsets.US_ASCII), null}) {
            releases = publish("1.0.3", manifest);
            requested.clear();
            Updates.View view = check();
            assertEquals(Updates.State.FAILED, view.state());
            assertNull(view.version());
            assertFalse(requested.contains("/faze-burp-extension-1.0.3.jar"));
        }
        assertEquals(0, stored());
    }

    @Test
    void aDamagedJarIsNotStored() throws Exception {
        releases = publish("1.0.3");
        files.put("/faze-burp-extension-1.0.3.jar", "PK evil".getBytes(StandardCharsets.US_ASCII));
        assertEquals(Updates.State.FAILED, check().state());
        assertEquals(0, stored());
    }

    @Test
    void aRedirectToAnotherHostIsRefused() throws Exception {
        releases = publish("1.0.3");
        redirect = "https://evil.example/x.jar";
        Updates.View view = check();
        assertEquals(Updates.State.FAILED, view.state());
        assertTrue(view.message().contains("allowed GitHub hosts"), view.message());
        assertEquals(0, stored());
    }

    @Test
    void aVersionThatFailedHereIsNotDownloadedAgain() {
        releases = publish("1.0.3");
        store.block(ExtensionVersion.parse("1.0.3").orElseThrow());
        assertEquals(Updates.State.BLOCKED, check().state());
        assertEquals(List.of("/releases"), requested);
    }

    @Test
    void aReleaseForANewerLoaderAsksForAManualInstall() throws Exception {
        releases = publish("1.0.3", TestRelease.manifest("1.0.3", 2, JAR, TestRelease.KEY.getPrivate()));
        Updates.View view = check();
        assertEquals(Updates.State.MANUAL, view.state());
        assertEquals("1.0.3", view.version().toString());
        assertEquals(0, stored());
    }

    @Test
    void onlyGitHubReleaseAddressesAreAllowed() {
        for (String channel : List.of("prod", "staging", "dev")) {
            assertTrue(UpdateHosts.allowed(UpdateHosts.metadata(channel), true, false));
        }
        String release = "https://github.com/faze-security/Faze-BurpSuite-Extension/releases/download/";
        assertTrue(allowed(release + "v1.0.3/faze-burp-extension-1.0.3.jar"));
        assertTrue(allowed(release + "v1.0.3-dev.1/faze-burp-extension-1.0.3-dev.1.jar.update"));
        assertTrue(allowed("https://release-assets.githubusercontent.com/github-production-release-asset/1?x=y"));
        assertFalse(allowed(release + "v1.0.3/faze-burp-extension-1.0.4.jar"));
        assertFalse(allowed(release.replace("faze-security", "someone") + "v1.0.3/faze-burp-extension-1.0.3.jar"));
        assertFalse(allowed(release.replace("https", "http") + "v1.0.3/faze-burp-extension-1.0.3.jar"));
        assertFalse(allowed("https://evil.example/faze-burp-extension-1.0.3.jar"));
        assertFalse(allowed("http://127.0.0.1/faze-burp-extension-1.0.3.jar"));
    }

    private static boolean allowed(String url) {
        return UpdateHosts.allowed(URI.create(url), false, false);
    }

    @Test
    void onlyOurOwnUpdateTrafficIsLeftOutOfCapture() {
        for (String channel : List.of("prod", "dev")) {
            assertTrue(UpdateHosts.isUpdateTraffic(UpdateHosts.metadata(channel).toString()));
        }
        assertFalse(UpdateHosts.isUpdateTraffic("https://github.com/faze-security/Faze-BurpSuite-Extension"));
        assertFalse(UpdateHosts.isUpdateTraffic("https://release-assets.githubusercontent.com/github-production-release-asset/1"));
        assertFalse(UpdateHosts.isUpdateTraffic("https://objects.githubusercontent.com/github-production-release-asset/1"));
    }

    @Test
    void versionsAreTheirGitTags() {
        for (String tag : List.of("v1.0.3", "v1.0.3-dev.1", "v1.0.3-staging.12")) {
            assertEquals(tag, "v" + ExtensionVersion.parse(tag).orElseThrow());
        }
        for (String tag : List.of("1.2", "1.0.0-dev", "1.0.0-dev.0", "1.0.0-beta.1", "1.0.0.1", "01.0.0")) {
            assertTrue(ExtensionVersion.parse(tag).isEmpty(), tag);
        }
    }
}