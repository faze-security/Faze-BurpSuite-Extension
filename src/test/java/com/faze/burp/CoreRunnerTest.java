package com.faze.burp;

import com.faze.burp.loader.CoreRunner;
import com.faze.burp.update.TestRelease;
import com.faze.burp.update.UpdateStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The loader against the JAR this build produced, relabelled as newer versions. */
class CoreRunnerTest {

    private static final String PANEL = "com/faze/burp/ui/FazePanel.class";

    @TempDir
    Path dir;
    private final StubBurp burp = new StubBurp();
    private UpdateStore store;
    private CoreRunner runner;

    @BeforeEach
    void open() {
        store = new UpdateStore(dir, "prod", TestRelease.KEY.getPublic());
        runner = new CoreRunner(burp.api(), "1.0.0", 1, store);
    }

    @AfterEach
    void unload() throws Exception {
        runner.unload();
        assertTrue(StubBurp.threadsEnd(), "nothing keeps running after unload");
        assertEquals(burp.count("UserInterface.registerSuiteTab") + burp.count("Http.registerHttpHandler")
                + burp.count("Proxy.registerWebSocketCreationHandler"), burp.count("Registration.deregister"),
                "every registration is taken back");
    }

    /** A copy of the built JAR that calls itself {@code version}, optionally without one file. */
    private static byte[] jar(String version, String without) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (ZipFile in = new ZipFile(System.getProperty("extension.jar")); ZipOutputStream zip = new ZipOutputStream(out)) {
            for (ZipEntry e : (Iterable<ZipEntry>) in.stream().map(ZipEntry.class::cast)::iterator) {
                if (e.isDirectory() || e.getName().equals(without)) {
                    continue;
                }
                zip.putNextEntry(new ZipEntry(e.getName()));
                // release=false: the started version must not contact GitHub from a unit test.
                zip.write(e.getName().equals("faze-build.properties")
                        ? ("version=" + version + "\nchannel=prod\nrelease=false\n").getBytes(StandardCharsets.US_ASCII)
                        : in.getInputStream(e).readAllBytes());
            }
        }
        return out.toByteArray();
    }

    private void install(String version, String without) throws IOException {
        TestRelease.install(store, version, jar(version, without));
    }

    private String loaded() {
        return burp.output.get(burp.output.size() - 1);
    }

    @Test
    void withoutUpdatesTheInstalledJarRuns() {
        runner.start();
        assertSame(ExtensionLifecycleTest.class.getClassLoader(), burp.tab.getClass().getClassLoader());
        assertTrue(burp.errors.isEmpty(), burp.errors.toString());
    }

    @Test
    void theNewestDownloadedVersionRunsWithItsOwnClasses() throws Exception {
        install("999.0.1", null);
        install("999.0.2", null);
        runner.start();
        assertTrue(loaded().startsWith("FAZE 999.0.2 loaded"), loaded());
        assertNotSame(ExtensionLifecycleTest.class.getClassLoader(), burp.tab.getClass().getClassLoader());
        assertTrue(burp.errors.isEmpty(), burp.errors.toString());
        assertEquals(1, burp.count("UserInterface.registerSuiteTab"));
    }

    @Test
    void aVersionThatCannotStartIsReplacedByTheOneBeforeIt() throws Exception {
        install("999.0.1", null);
        install("999.0.2", PANEL);
        runner.start();
        assertTrue(loaded().startsWith("FAZE 999.0.1 loaded"), loaded());
        assertEquals(Set.of("999.0.2"), store.blocked());
        assertEquals(1, burp.errors.size(), burp.errors.toString());
    }

    @Test
    void withNoOtherVersionTheInstalledJarIsTheFallback() throws Exception {
        install("999.0.2", PANEL);
        runner.start();
        assertSame(ExtensionLifecycleTest.class.getClassLoader(), burp.tab.getClass().getClassLoader());
        assertEquals(Set.of("999.0.2"), store.blocked());
    }

    @Test
    void restartSwitchesToTheDownloadedVersionAndRemovesTheOldOne() throws Exception {
        runner.start();
        install("999.0.1", null);
        runner.restart();
        for (int i = 0; i < 100 && burp.output.size() < 2; i++) {
            Thread.sleep(50);
        }
        assertTrue(loaded().startsWith("FAZE 999.0.1 loaded"), loaded());
        assertEquals(2, burp.count("UserInterface.registerSuiteTab"));
        assertEquals(3, burp.count("Registration.deregister"), "the old tab and both handlers are gone");
        assertTrue(burp.errors.isEmpty(), burp.errors.toString());
    }

    @Test
    void unloadDuringARestartLeavesNothingRunning() throws Exception {
        install("999.0.1", null);
        runner.start();
        runner.restart();
        runner.unload();
    }
}