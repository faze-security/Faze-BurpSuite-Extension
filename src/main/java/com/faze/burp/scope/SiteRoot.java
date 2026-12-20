package com.faze.burp.scope;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Set;

/**
 * Registrable domain of a host, using the Mozilla Public Suffix List bundled as
 * {@code public_suffix_rules.txt}. A plain host asset covers this root and every name under it,
 * so {@code a.attackit.co.il} also covers {@code attackit.co.il} and {@code b.attackit.co.il}.
 * If the list cannot be read, the host itself is the root and scope does not widen.
 */
final class SiteRoot {

    private static final Set<String> RULES = new HashSet<>();
    private static final Set<String> EXCEPTIONS = new HashSet<>();
    private static final boolean LOADED = load();

    private SiteRoot() {
    }

    private static boolean load() {
        try (InputStream in = SiteRoot.class.getResourceAsStream("/public_suffix_rules.txt")) {
            if (in == null) {
                return false;
            }
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    String rule = line.strip();
                    if (rule.isEmpty()) {
                        continue;
                    }
                    if (rule.startsWith("!")) {
                        EXCEPTIONS.add(rule.substring(1));
                    } else {
                        RULES.add(rule);
                    }
                }
            }
            return !RULES.isEmpty();
        } catch (Exception e) {
            RULES.clear();
            EXCEPTIONS.clear();
            return false;
        }
    }

    /** The registrable domain, or {@code host} when it cannot be widened safely. */
    static String of(String host) {
        if (!LOADED || host == null || host.isEmpty() || host.indexOf('.') < 0) {
            return host;
        }
        String[] labels = host.split("\\.", -1);
        String exception = null;
        String best = null;
        int bestLabels = -1;
        for (int i = 0; i < labels.length; i++) {
            String suffix = join(labels, i);
            if (EXCEPTIONS.contains(suffix)) {
                exception = suffix;
            }
            if (RULES.contains(suffix) && labels.length - i > bestLabels) {
                best = suffix;
                bestLabels = labels.length - i;
            }
            if (i + 1 < labels.length) {
                String wild = "*." + join(labels, i + 1);
                if (RULES.contains(wild) && labels.length - i > bestLabels) {
                    best = suffix;
                    bestLabels = labels.length - i;
                }
            }
        }
        String suffix;
        if (exception != null) {
            int dot = exception.indexOf('.');
            suffix = dot < 0 ? exception : exception.substring(dot + 1);
        } else if (best != null) {
            suffix = best;
        } else {
            suffix = labels[labels.length - 1];
        }
        if (host.equals(suffix) || !host.endsWith("." + suffix)) {
            return host;
        }
        String head = host.substring(0, host.length() - suffix.length() - 1);
        int dot = head.lastIndexOf('.');
        String label = dot < 0 ? head : head.substring(dot + 1);
        if (label.isEmpty()) {
            return host;
        }
        return label + "." + suffix;
    }

    private static String join(String[] labels, int from) {
        StringBuilder out = new StringBuilder();
        for (int i = from; i < labels.length; i++) {
            if (i > from) {
                out.append('.');
            }
            out.append(labels[i]);
        }
        return out.toString();
    }
}
