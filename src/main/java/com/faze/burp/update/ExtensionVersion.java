package com.faze.burp.update;

import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** A release version {@code major.minor.patch}, with an optional leading {@code v} on the tag. */
public record ExtensionVersion(int major, int minor, int patch) implements Comparable<ExtensionVersion> {

    private static final Pattern VERSION = Pattern.compile("^v?(0|[1-9][0-9]{0,5})\\.(0|[1-9][0-9]{0,5})\\.(0|[1-9][0-9]{0,5})$");

    public static Optional<ExtensionVersion> parse(String text) {
        if (text == null) {
            return Optional.empty();
        }
        Matcher m = VERSION.matcher(text.strip());
        if (!m.matches()) {
            return Optional.empty();
        }
        return Optional.of(new ExtensionVersion(
                Integer.parseInt(m.group(1)), Integer.parseInt(m.group(2)), Integer.parseInt(m.group(3))));
    }

    /** The file name published for this version. The local {@code -dev} JAR is never a release. */
    public String jarName() {
        return "faze-burp-extension-" + this + ".jar";
    }

    public String sha256Name() {
        return jarName() + ".sha256";
    }

    @Override
    public int compareTo(ExtensionVersion other) {
        int c = Integer.compare(major, other.major);
        if (c != 0) {
            return c;
        }
        c = Integer.compare(minor, other.minor);
        return c != 0 ? c : Integer.compare(patch, other.patch);
    }

    @Override
    public String toString() {
        return major + "." + minor + "." + patch;
    }
}
