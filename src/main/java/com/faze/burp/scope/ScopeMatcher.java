package com.faze.burp.scope;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

/**
 * Immutable scope snapshot from the Gateway. The server re-checks every record with the same
 * rules ({@code burp_capture/scope.py}); this copy only decides what is worth capturing.
 */
public final class ScopeMatcher {

    public enum Reason { MATCH, OUT_OF_SCOPE, EXCLUDED, INVALID_URL }

    public record Decision(Reason reason, ScopeAsset asset) {
        public boolean inScope() {
            return reason == Reason.MATCH;
        }
    }

    public static final ScopeMatcher EMPTY = new ScopeMatcher(List.of(), List.of(), "");

    private final List<ScopeAsset> assets;
    private final List<String> exclude;
    private final List<String> substrings = new ArrayList<>();
    private final List<Glob> globs = new ArrayList<>();
    private final String version;

    public ScopeMatcher(List<ScopeAsset> assets, List<String> exclude, String version) {
        this.assets = List.copyOf(assets);
        this.exclude = exclude.stream()
                .map(s -> s == null ? "" : s.strip())
                .filter(s -> !s.isEmpty())
                .toList();
        for (String entry : this.exclude) {
            String p = entry.toLowerCase(Locale.ROOT);
            if (p.contains("*")) {
                globs.add(Glob.compile(p));
                globs.add(Glob.compile("*" + p + "*"));
            } else {
                substrings.add(p);
            }
        }
        this.version = version == null ? "" : version;
    }

    public List<ScopeAsset> assets() {
        return assets;
    }

    public List<String> exclude() {
        return exclude;
    }

    public String version() {
        return version;
    }

    public boolean isEmpty() {
        return assets.isEmpty();
    }

    public Decision decide(String url) {
        Optional<Urls.Target> parsed = Urls.parse(url);
        if (parsed.isEmpty()) {
            return new Decision(Reason.INVALID_URL, null);
        }
        Urls.Target target = parsed.get();
        ScopeAsset best = null;
        long[] bestRank = null;
        for (ScopeAsset asset : assets) {
            if (asset.matches(target)) {
                long[] rank = asset.specificity(target);
                if (bestRank == null || Arrays.compare(rank, bestRank) > 0) {
                    best = asset;
                    bestRank = rank;
                }
            }
        }
        if (best == null) {
            return new Decision(Reason.OUT_OF_SCOPE, null);
        }
        String normalized = target.path() + (target.query().isEmpty() ? "" : "?" + target.query());
        if (isExcluded(url) || isExcluded(normalized)) {
            return new Decision(Reason.EXCLUDED, null);
        }
        return new Decision(Reason.MATCH, best);
    }

    /** Glob when the entry contains {@code *}, otherwise case-insensitive substring. Regex is never evaluated. */
    boolean isExcluded(String url) {
        String text = url == null ? "" : url.toLowerCase(Locale.ROOT);
        for (String s : substrings) {
            if (text.contains(s)) {
                return true;
            }
        }
        for (Glob g : globs) {
            if (g.matches(text)) {
                return true;
            }
        }
        return false;
    }
}
