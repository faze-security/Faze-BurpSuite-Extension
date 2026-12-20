package com.faze.burp.api;

import java.util.Locale;
import java.util.regex.Pattern;

/**
 * The three values that together form the ART integration credential: the FAZE API key, the
 * tenant client token and the ART UUID. Held in memory only; never persisted or logged.
 */
public final class Credentials {

    private static final Pattern UUID_RE =
            Pattern.compile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$");
    private static final Pattern CLIENT_TOKEN_RE = Pattern.compile("^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$");

    private final String apiKey;
    private final String clientToken;
    private final String artUuid;

    private Credentials(String apiKey, String clientToken, String artUuid) {
        this.apiKey = apiKey;
        this.clientToken = clientToken;
        this.artUuid = artUuid;
    }

    /** Local format check only; the server decides. Returns null when anything is malformed. */
    public static Credentials of(char[] apiKey, String clientToken, String artUuid) {
        String key = apiKey == null ? "" : new String(apiKey).strip();
        String token = clientToken == null ? "" : clientToken.strip().toLowerCase(Locale.ROOT);
        String uuid = artUuid == null ? "" : artUuid.strip().toLowerCase(Locale.ROOT);
        if (key.isEmpty() || key.length() > 255) {
            return null;
        }
        if (token.length() < 3 || token.length() > 24 || !CLIENT_TOKEN_RE.matcher(token).matches()) {
            return null;
        }
        if (!UUID_RE.matcher(uuid).matches()) {
            return null;
        }
        return new Credentials(key, token, uuid);
    }

    String apiKey() {
        return apiKey;
    }

    public String clientToken() {
        return clientToken;
    }

    public String artUuid() {
        return artUuid;
    }

    @Override
    public String toString() {
        return "Credentials[redacted]";
    }
}
