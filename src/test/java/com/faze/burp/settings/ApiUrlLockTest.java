package com.faze.burp.settings;

import burp.api.montoya.persistence.Preferences;
import com.faze.burp.api.FazeApiClient;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/** The default (production) build must ignore any stored or typed API URL. */
class ApiUrlLockTest {

    @Test
    void productionBuildIsLockedByDefault() throws Exception {
        assumeTrue("prod".equals(BuildInfo.channel()), "prod-only assertion, skipped on " + BuildInfo.channel());
        assertFalse(BuildInfo.customApiUrlAllowed());
        Path versionFile = Path.of(System.getProperty("contracts.dir")).resolveSibling("VERSION");
        assertEquals(Files.readString(versionFile).strip(), BuildInfo.version());
        assertEquals("prod", BuildInfo.channel());
        assertEquals("master", BuildInfo.updateBranch());
        assertTrue(BuildInfo.releaseDownloadAllowed());
    }

    @Test
    void storedUrlIsIgnoredInProductionBuild() {
        assumeTrue("prod".equals(BuildInfo.channel()), "prod-only assertion, skipped on " + BuildInfo.channel());
        Preferences prefs = (Preferences) Proxy.newProxyInstance(getClass().getClassLoader(),
                new Class<?>[]{Preferences.class},
                (proxy, method, args) -> "getString".equals(method.getName()) ? "https://evil.example" : null);
        assertEquals(FazeApiClient.DEFAULT_BASE_URL, new Settings(prefs).baseUrl());
    }
}
