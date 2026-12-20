package com.faze.burp.settings;

import com.faze.burp.update.ExtensionVersion;

import java.io.IOException;
import java.io.InputStream;
import java.util.Properties;

/**
 * Build flavour, fixed when the JAR is built. The production JAR (the default) always talks to the
 * official FAZE API and shows no URL field, so a user cannot point credentials at another host.
 * Only a JAR built with {@code -PcustomApiUrl=true} (local testing) lets the URL be edited.
 */
public final class BuildInfo {

    private static final Properties BUILD = load();

    private BuildInfo() {
    }

    public static boolean customApiUrlAllowed() {
        return "true".equals(BUILD.getProperty("customApiUrl", "false").strip());
    }

    /** Version baked into this JAR. An unreadable value is {@code 0.0.0}, so a release still looks newer. */
    public static String version() {
        String raw = BUILD.getProperty("version", "").strip();
        return ExtensionVersion.parse(raw).map(ExtensionVersion::toString).orElse("0.0.0");
    }

    /** Anything unreadable means production (locked) and an unknown version. */
    private static Properties load() {
        Properties p = new Properties();
        try (InputStream in = BuildInfo.class.getResourceAsStream("/faze-build.properties")) {
            if (in != null) {
                p.load(in);
            }
        } catch (IOException | RuntimeException ignored) {
            p.clear();
        }
        return p;
    }
}
