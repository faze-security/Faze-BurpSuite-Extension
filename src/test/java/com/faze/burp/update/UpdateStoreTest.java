package com.faze.burp.update;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class UpdateStoreTest {

    private static final byte[] JAR = "PK jar".getBytes(StandardCharsets.US_ASCII);

    @TempDir
    Path dir;
    private UpdateStore store;

    @BeforeEach
    void open() {
        store = new UpdateStore(dir, "prod", TestRelease.KEY.getPublic());
    }

    private static ExtensionVersion v(String version) {
        return ExtensionVersion.parse(version).orElseThrow();
    }

    private List<String> newerThan(String version) {
        return store.newerThan(v(version), 1).stream().map(r -> r.version().toString()).toList();
    }

    @Test
    void onlyNewerVersionsAreListedNewestFirst() throws Exception {
        assertEquals(List.of(), newerThan("1.0.0"));
        for (String version : List.of("1.0.2", "1.0.10", "1.0.9")) {
            TestRelease.install(store, version, JAR);
        }
        assertEquals(List.of("1.0.10", "1.0.9"), newerThan("1.0.2"));
    }

    @Test
    void aManifestIsRefusedWhenAnythingInItOrItsKeyChanged() {
        byte[] good = TestRelease.manifest("1.0.3", 1, JAR, TestRelease.KEY.getPrivate());
        assertTrue(store.verify(good).isPresent());
        String text = new String(good, StandardCharsets.US_ASCII);
        for (String[] change : new String[][]{{"version=1.0.3", "version=9.0.3"}, {"loader=1", "loader=2"},
                {"size=6", "size=7"}, {"faze-update=1", "faze-update=2"}, {"sha256=", "sha256=0"}, {"\n", "\r\n"}}) {
            assertFalse(store.verify(text.replace(change[0], change[1]).getBytes(StandardCharsets.US_ASCII)).isPresent(),
                    change[1]);
        }
        assertFalse(store.verify(TestRelease.manifest("1.0.3", 1, JAR, TestRelease.newKey().getPrivate())).isPresent());
        assertFalse(store.verify(new byte[0]).isPresent());
    }

    @Test
    void aTestChannelReleaseIsNeverAProductionUpdate() {
        byte[] dev = TestRelease.manifest("9.0.0-dev.1", 1, JAR, TestRelease.KEY.getPrivate());
        assertFalse(store.verify(dev).isPresent());
        assertTrue(new UpdateStore(dir, "dev", TestRelease.KEY.getPublic()).verify(dev).isPresent());
    }

    @Test
    void aChangedJarOrRenamedManifestIsNotUsed() throws Exception {
        TestRelease.install(store, "1.0.3", JAR);
        SignedRelease release = store.newerThan(v("1.0.0"), 1).get(0);
        assertTrue(store.jar(release).isPresent());
        Files.writeString(dir.resolve("faze-burp-extension-1.0.3.jar"), "PK evil");
        assertTrue(store.jar(release).isEmpty());

        Files.move(dir.resolve("faze-burp-extension-1.0.3.jar.update"), dir.resolve("faze-burp-extension-9.0.0.jar.update"));
        assertEquals(List.of(), newerThan("1.0.0"));
    }

    @Test
    void aVersionThatNeverFinishesStartingIsBlockedOnTheThirdTry() throws Exception {
        TestRelease.install(store, "1.0.3", JAR);
        assertTrue(store.beginStart(v("1.0.3")));
        assertTrue(store.beginStart(v("1.0.3")));
        assertFalse(store.beginStart(v("1.0.3")));
        assertEquals(Set.of("1.0.3"), store.blocked());
        assertEquals(List.of(), newerThan("1.0.0"));
    }

    @Test
    void aFinishedStartResetsTheCountAndKeepsOneOlderVersion() throws Exception {
        for (String version : List.of("1.0.3", "1.0.4", "1.0.5", "1.0.6")) {
            TestRelease.install(store, version, JAR);
        }
        store.block(v("1.0.6"));
        for (int i = 0; i < 4; i++) {
            assertTrue(store.beginStart(v("1.0.5")));
            store.started(v("1.0.5"));
        }
        assertEquals(List.of("1.0.5", "1.0.4"), newerThan("1.0.0"));
        assertFalse(Files.exists(dir.resolve("faze-burp-extension-1.0.6.jar")));
        assertEquals(Set.of("1.0.6"), store.blocked(), "still not downloaded again");
    }

    @Test
    void theBuiltInPublicKeyIsReadable() {
        assertEquals("EdDSA", SignedRelease.officialKey().getAlgorithm());
    }
}