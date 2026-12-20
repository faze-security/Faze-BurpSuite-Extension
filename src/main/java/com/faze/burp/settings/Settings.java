package com.faze.burp.settings;

import burp.api.montoya.persistence.Preferences;
import com.faze.burp.api.FazeApiClient;
import com.faze.burp.ui.theme.ThemeMode;

/**
 * Non-secret preferences only (survive extension reloads and Burp restarts). Credentials are
 * never stored here or in the project file.
 */
public final class Settings {

    private static final String BASE_URL = "faze.baseUrl";
    private static final String THEME = "faze.theme";
    private static final String WEBSOCKETS = "faze.captureWebSockets";

    private final Preferences preferences;

    public Settings(Preferences preferences) {
        this.preferences = preferences;
    }

    /** The official API in the production build, whatever an old preference says. */
    public String baseUrl() {
        if (!BuildInfo.customApiUrlAllowed()) {
            return FazeApiClient.DEFAULT_BASE_URL;
        }
        String value = preferences.getString(BASE_URL);
        return value == null || value.isBlank() ? FazeApiClient.DEFAULT_BASE_URL : value;
    }

    public void setBaseUrl(String value) {
        preferences.setString(BASE_URL, value);
    }

    /** On unless the user turned it off. */
    public boolean captureWebSockets() {
        return !"false".equals(preferences.getString(WEBSOCKETS));
    }

    public void setCaptureWebSockets(boolean on) {
        preferences.setString(WEBSOCKETS, on ? "true" : "false");
    }

    public ThemeMode theme() {
        return ThemeMode.parse(preferences.getString(THEME));
    }

    public void setTheme(ThemeMode mode) {
        preferences.setString(THEME, mode.name());
    }
}
