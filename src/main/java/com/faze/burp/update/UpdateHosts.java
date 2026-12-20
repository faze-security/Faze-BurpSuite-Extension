package com.faze.burp.update;

import com.faze.burp.scope.Urls;

import java.net.URI;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Hosts the updater may contact. Release metadata comes from the GitHub API. The JAR download
 * starts on {@code github.com} and may redirect only to GitHub's release asset hosts.
 */
public final class UpdateHosts {

    public static final String OWNER = "faze-security";
    public static final String REPO = "Faze-BurpSuite-Extension";
    public static final String LATEST_PATH = "/repos/" + OWNER + "/" + REPO + "/releases/latest";
    public static final URI LATEST = URI.create("https://api.github.com" + LATEST_PATH);
    public static final String DOWNLOAD_PREFIX = "/" + OWNER + "/" + REPO + "/releases/download/";

    private static final Set<String> DOWNLOAD_HOSTS = Set.of(
            "github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com");
    private static final Pattern RELEASE_FILE = Pattern.compile(
            "^/" + OWNER + "/" + REPO + "/releases/download/v?(0|[1-9][0-9]{0,5})\\.(0|[1-9][0-9]{0,5})\\.(0|[1-9][0-9]{0,5})"
                    + "/faze-burp-extension-\\1\\.\\2\\.\\3\\.jar(\\.sha256)?$");

    private UpdateHosts() {
    }

    /** Production URLs: HTTPS, no user info, and a host this updater is allowed to use. */
    public static boolean allowed(URI uri, boolean metadata) {
        return allowed(uri, metadata, false);
    }

    static boolean allowed(URI uri, boolean metadata, boolean loopbackHttp) {
        if (uri == null || uri.getHost() == null || uri.getUserInfo() != null || uri.getFragment() != null) {
            return false;
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        String host = uri.getHost().toLowerCase(Locale.ROOT);
        if (loopbackHttp && scheme.equals("http") && loopback(host)) {
            return metadata || uri.getRawQuery() == null;
        }
        if (!scheme.equals("https")) {
            return false;
        }
        if (metadata) {
            return host.equals("api.github.com") && uri.getRawQuery() == null
                    && LATEST_PATH.equals(uri.getRawPath());
        }
        if (!DOWNLOAD_HOSTS.contains(host)) {
            return false;
        }
        if (host.equals("github.com")) {
            String path = uri.getRawPath() == null ? "" : uri.getRawPath();
            return uri.getRawQuery() == null && RELEASE_FILE.matcher(path).matches();
        }
        return true;
    }

    /**
     * The extension's own update traffic. Other requests to GitHub stay capturable when the ART
     * scope includes them.
     */
    public static boolean isUpdateTraffic(String url) {
        return Urls.parse(url).map(t -> {
            if (!"https".equals(t.scheme()) || t.port() != 443) {
                return false;
            }
            String host = t.host();
            String path = t.path() == null ? "" : t.path();
            if (host.equals("api.github.com")) {
                return LATEST_PATH.equals(path);
            }
            if (host.equals("github.com")) {
                return path.startsWith(DOWNLOAD_PREFIX);
            }
            return host.equals("objects.githubusercontent.com") || host.equals("release-assets.githubusercontent.com");
        }).orElse(false);
    }

    private static boolean loopback(String host) {
        return host.equals("localhost") || host.equals("127.0.0.1") || host.equals("[::1]");
    }
}
