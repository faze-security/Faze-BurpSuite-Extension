package com.faze.burp.ui.theme;

public enum ThemeMode {
    SYSTEM("System"), LIGHT("Light"), DARK("Dark");

    private final String label;

    ThemeMode(String label) {
        this.label = label;
    }

    public static ThemeMode parse(String value) {
        if (value != null) {
            for (ThemeMode m : values()) {
                if (m.name().equalsIgnoreCase(value.strip())) {
                    return m;
                }
            }
        }
        return SYSTEM;
    }

    @Override
    public String toString() {
        return label;
    }
}
