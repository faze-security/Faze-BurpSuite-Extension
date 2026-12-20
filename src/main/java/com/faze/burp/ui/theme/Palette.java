package com.faze.burp.ui.theme;

import java.awt.Color;

/**
 * Fallback FAZE palette from the design spec (sampled / proposed values). Replace with the official
 * frontend tokens once they are available; every colour the UI uses comes from here.
 */
public record Palette(
        Color canvas, Color surface, Color inset, Color selected, Color border,
        Color textPrimary, Color textSecondary, Color accentText,
        Color primaryFill, Color primaryLabel,
        Color successTile, Color successText,
        Color warningTile, Color warningText,
        Color errorTile, Color errorText) {

    public static final Palette DARK = new Palette(
            hex("#222B43"), hex("#263249"), hex("#202A40"), hex("#293551"), hex("#8791A8"),
            hex("#F4F7FB"), hex("#A9B6C9"), hex("#75A6FF"),
            hex("#245ECC"), hex("#FFFFFF"),
            hex("#254851"), hex("#70E0B4"),
            hex("#3B3B47"), hex("#FFD080"),
            hex("#472B37"), hex("#FCA7B1"));

    public static final Palette LIGHT = new Palette(
            hex("#FAFCFE"), hex("#FFFFFF"), hex("#F9FBFC"), hex("#EFF3FF"), hex("#66738A"),
            hex("#1C2440"), hex("#4D5D78"), hex("#0756EA"),
            hex("#0756EA"), hex("#FFFFFF"),
            hex("#DDEDE8"), hex("#0B7251"),
            hex("#F8EDE8"), hex("#9B4710"),
            hex("#FCECEF"), hex("#9C2940"));

    private static Color hex(String value) {
        return Color.decode(value);
    }
}
