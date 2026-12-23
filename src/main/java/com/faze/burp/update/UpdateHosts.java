package com.faze.burp.update;

import com.faze.burp.scope.Urls;

import java.net.URI;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Hosts the updater may contact. Release metadata comes from the GitHub API. A download starts on
 * {@code github.com} and may redirect only to GitHub's release asset hosts.
 */
public final class UpdateHosts {

    private static final String REPO = "/faze-security/Faze-BurpSuite-Extension";
    static final String RELEASES_PATH = "/repos" + REPO + "/releases";
    static final String LATEST_PATH = RELEASES_PATH + "/latest";
    private static final String RELEASES_QUERY = "per_page=50";
    private static final String DOWNLOAD_PREFIX = REPO + "/releases/download/";
    /** Shown to the user when an update has to be installed by hand. */
    public static final String RELEASES_PAGE = "https://github.com" + REPO + "/releases";

    private static final Set<String> DOWNLOAD_HOSTS = Set.of(
            "github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com");
    private static final Pattern RELEASE_FILE = Pattern.compile("^" + DOWNLOAD_PREFIX
            + "v(?<version>" + ExtensionVersion.PATTERN + ")/faze-burp-extension-\\k<version>\\.jar(\\.update)?$");

    private UpdateHosts() {
    }

    /** GitHub's "latest" is the newest production release; test channels are pre-releases and need the list. */
    static URI metadata(String channel) {
        return URI.create("https://api.github.com"
                + (channel.equals("prod") ? LATEST_PATH : RELEASES_PATH + "?" + RELEASES_QUERY));
    }

    /** HTTPS, no user info, and a host this updater is allowed to use. */
    static boolean allowed(URI uri, boolean metadata, boolean loopbackHttp) {
        if (uri == null || uri.getHost() == null || uri.getUserInfo() != null || uri.getFragment() != null) {
            return false;
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        String host = uri.getHost().toLowerCase(Locale.ROOT);
        if (loopbackHttp && scheme.equals("http") && host.equals("127.0.0.1")) {
            return true;
        }
        if (!scheme.equals("https") || (uri.getPort() != -1 && uri.getPort() != 443)) {
            return false;
        }
        String path = uri.getRawPath() == null ? "" : uri.getRawPath();
        String query = uri.getRawQuery();
        if (metadata) {
            return host.equals("api.github.com") && (LATEST_PATH.equals(path) && query == null
                    || RELEASES_PATH.equals(path) && RELEASES_QUERY.equals(query));
        }
        if (host.equals("github.com")) {
            return query == null && RELEASE_FILE.matcher(path).matches();
        }
        return DOWNLOAD_HOSTS.contains(host);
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
            String path = t.path() == null ? "" : t.path();
            return switch (t.host()) {
                case "api.github.com" -> LATEST_PATH.equals(path) || RELEASES_PATH.equals(path);
                case "github.com" -> path.startsWith(DOWNLOAD_PREFIX);
                default -> false;
            };
        }).orElse(false);
    }
}
