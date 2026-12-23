package com.faze.burp.update;

import java.util.Comparator;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * A release version, written exactly like its git tag without the {@code v}: {@code 1.0.3} for production,
 * {@code 1.0.3-dev.1} or {@code 1.0.3-staging.1} for the test channels.
 */
public record ExtensionVersion(int major, int minor, int patch, String channel, int build)
        implements Comparable<ExtensionVersion> {

    private static final String NUMBER = "(0|[1-9][0-9]{0,5})";
    static final String PATTERN = NUMBER + "\\." + NUMBER + "\\." + NUMBER + "(?:-(dev|staging)\\.([1-9][0-9]{0,5}))?";
    private static final Pattern VERSION = Pattern.compile("^v?" + PATTERN + "$");
    private static final Comparator<ExtensionVersion> ORDER = Comparator.comparingInt(ExtensionVersion::major)
            .thenComparingInt(ExtensionVersion::minor)
            .thenComparingInt(ExtensionVersion::patch)
            .thenComparingInt(ExtensionVersion::build);

    public static Optional<ExtensionVersion> parse(String text) {
        if (text == null) {
            return Optional.empty();
        }
        Matcher m = VERSION.matcher(text.strip());
        if (!m.matches()) {
            return Optional.empty();
        }
        return Optional.of(new ExtensionVersion(
                Integer.parseInt(m.group(1)), Integer.parseInt(m.group(2)), Integer.parseInt(m.group(3)),
                m.group(4) == null ? "prod" : m.group(4), m.group(5) == null ? 0 : Integer.parseInt(m.group(5))));
    }

    /** The file name published for this version. */
    public String jarName() {
        return "faze-burp-extension-" + this + ".jar";
    }

    /** The signed description of {@link #jarName()}, see {@link SignedRelease}. */
    public String manifestName() {
        return jarName() + ".update";
    }

    /** Meaningful within one channel; versions of different channels are never compared. */
    @Override
    public int compareTo(ExtensionVersion other) {
        return ORDER.compare(this, other);
    }

    @Override
    public String toString() {
        return major + "." + minor + "." + patch + (channel.equals("prod") ? "" : "-" + channel + "." + build);
    }
}
