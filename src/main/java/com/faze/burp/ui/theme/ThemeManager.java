package com.faze.burp.ui.theme;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

/** Resolves Light / Dark / System (System follows Burp's current theme) and notifies the UI. */
public final class ThemeManager {

    private final BooleanSupplier burpIsDark;
    private final List<Consumer<Palette>> listeners = new CopyOnWriteArrayList<>();
    private volatile ThemeMode mode;
    private volatile boolean lastBurpDark;

    public ThemeManager(ThemeMode mode, BooleanSupplier burpIsDark) {
        this.mode = mode;
        this.burpIsDark = burpIsDark;
        this.lastBurpDark = burpIsDark.getAsBoolean();
    }

    public ThemeMode mode() {
        return mode;
    }

    public Palette palette() {
        return switch (mode) {
            case LIGHT -> Palette.LIGHT;
            case DARK -> Palette.DARK;
            case SYSTEM -> burpIsDark.getAsBoolean() ? Palette.DARK : Palette.LIGHT;
        };
    }

    public void addListener(Consumer<Palette> listener) {
        listeners.add(listener);
    }

    public void setMode(ThemeMode next) {
        mode = next;
        fire();
    }

    /** Polled by the UI timer so System mode follows a Burp theme switch. */
    public void checkBurpTheme() {
        boolean dark = burpIsDark.getAsBoolean();
        if (dark != lastBurpDark) {
            lastBurpDark = dark;
            if (mode == ThemeMode.SYSTEM) {
                fire();
            }
        }
    }

    private void fire() {
        Palette p = palette();
        for (Consumer<Palette> l : listeners) {
            l.accept(p);
        }
    }
}
