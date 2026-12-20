package com.faze.burp.settings;

import burp.api.montoya.persistence.Preferences;
import com.faze.burp.api.FazeApiClient;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The default (production) build must ignore any stored or typed API URL. */
class ApiUrlLockTest {

    @Test
    void productionBuildIsLockedByDefault() {
        assertFalse(BuildInfo.customApiUrlAllowed());
        assertEquals("1.0.0", BuildInfo.version());
        assertEquals("prod", BuildInfo.channel());
        assertEquals("master", BuildInfo.updateBranch());
        assertTrue(BuildInfo.releaseDownloadAllowed());
    }

    @Test
    void storedUrlIsIgnoredInProductionBuild() {
        Preferences prefs = (Preferences) Proxy.newProxyInstance(getClass().getClassLoader(),
                new Class<?>[]{Preferences.class},
                (proxy, method, args) -> "getString".equals(method.getName()) ? "https://evil.example" : null);
        assertEquals(FazeApiClient.DEFAULT_BASE_URL, new Settings(prefs).baseUrl());
    }
}
