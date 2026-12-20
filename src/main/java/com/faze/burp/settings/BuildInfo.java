package com.faze.burp.settings;

import java.io.IOException;
import java.io.InputStream;
import java.util.Properties;

/**
 * Build flavour, fixed when the JAR is built. The production JAR (the default) always talks to the
 * official FAZE API and shows no URL field, so a user cannot point credentials at another host.
 * Only a JAR built with {@code -PcustomApiUrl=true} (local testing) lets the URL be edited.
 */
public final class BuildInfo {

    private static final boolean CUSTOM_API_URL = load();

    private BuildInfo() {
    }

    public static boolean customApiUrlAllowed() {
        return CUSTOM_API_URL;
    }

    /** Anything unreadable or unexpected means production (locked). */
    private static boolean load() {
        try (InputStream in = BuildInfo.class.getResourceAsStream("/faze-build.properties")) {
            if (in == null) {
                return false;
            }
            Properties p = new Properties();
            p.load(in);
            return "true".equals(p.getProperty("customApiUrl", "false").strip());
        } catch (IOException | RuntimeException e) {
            return false;
        }
    }
}
