package com.faze.burp.scope;

import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * One ART asset as returned by {@code BurpGetSession}, parsed into a matchable form.
 * Mirrors {@code burp_capture/scope.py::parse_asset} in Finder-host:
 * <ul>
 *   <li>Host assets ({@code example.com}, {@code *.example.com}, {@code example.com:8443/api}) match
 *       over http, https, ws and wss, on every port. A port or path on the asset does not narrow the host.
 *       A plain host covers its registrable domain and every name under that domain, so
 *       {@code a.example.com} also covers {@code example.com} and {@code b.example.com}.
 *       {@code *.host} covers only the subdomains of {@code host}. IP hosts match exactly.</li>
 *   <li>IPv4 CIDR / dash ranges (at most {@link #MAX_RANGE_ADDRESSES}) match URLs whose host is an IPv4
 *       literal inside the range, on any port. Host names are never resolved.</li>
 *   <li>{@code code} / {@code skills} assets and non-HTTP protocols never match.</li>
 * </ul>
 */
public record ScopeAsset(long assetId, String asset, String protocol, String type, Kind kind,
                         String host, int port, String path, boolean wildcard, boolean ip,
                         long start, long end) {

    public enum Kind { HOST, RANGE }

    /** A /16. Larger ranges are refused so a typo such as 0.0.0.0/0 cannot put everything in scope. */
    public static final long MAX_RANGE_ADDRESSES = 65536;

    private static final Pattern HOST_RE = Pattern.compile("^[a-z0-9.\\-_:\\[\\]]{1,253}$");
    private static final Pattern SCHEME_RE = Pattern.compile("^([A-Za-z][A-Za-z0-9+.\\-]*)://");
    private static final Pattern CIDR_RE = Pattern.compile("^([0-9.]+)/([0-9]{1,2})$");
    private static final Pattern DASH_RE = Pattern.compile("^([0-9.]+)[ \\t]*-[ \\t]*([0-9.]+)$");
    private static final Set<String> NON_HTTP_TYPES = Set.of("code", "skills");

    public static Optional<ScopeAsset> parse(long assetId, String asset, String protocol, String type) {
        String t = type == null ? "" : type.strip().toLowerCase(Locale.ROOT);
        String proto = protocol == null ? "" : protocol.strip().toLowerCase(Locale.ROOT);
        if (NON_HTTP_TYPES.contains(t) || !(proto.isEmpty() || Urls.isHttpScheme(proto))) {
            return Optional.empty();
        }
        String raw = asset == null ? "" : asset.strip();
        Matcher scheme = SCHEME_RE.matcher(raw);
        if (scheme.find()) {
            if (!Urls.isHttpScheme(scheme.group(1).toLowerCase(Locale.ROOT))) {
                return Optional.empty();
            }
            raw = raw.substring(scheme.end());
        }
        if (raw.isEmpty()) {
            return Optional.empty();
        }
        Matcher cidr = CIDR_RE.matcher(raw);
        Matcher dash = DASH_RE.matcher(raw);
        if (cidr.matches() || dash.matches()) {
            return parseRange(assetId, asset, protocol, type, cidr.matches() ? cidr : null, dash);
        }
        boolean wildcard = raw.startsWith("*.");
        if (wildcard) {
            raw = raw.substring(2);
        }
        if (raw.contains("*")) {
            return Optional.empty();
        }
        Optional<Urls.Parts> parts = Urls.split("http://" + raw);
        if (parts.isEmpty()) {
            return Optional.empty();
        }
        Urls.Parts p = parts.get();
        if (p.host().isEmpty() || !HOST_RE.matcher(p.host()).matches()) {
            return Optional.empty();
        }
        boolean ip = Urls.ipv4Value(p.host()) >= 0 || p.host().contains(":");
        if (wildcard && ip) {
            return Optional.empty();
        }
        String path = Urls.stripSlashes(Urls.normalizePath(p.path()));
        return Optional.of(new ScopeAsset(assetId, asset, protocol, type, Kind.HOST, p.host(), p.port(),
                path.isEmpty() ? "" : "/" + path, wildcard, ip, -1, -1));
    }

    /** Anything shaped like a range never falls back to host parsing ({@code 10.0.0.0/8} is not host 10.0.0.0). */
    private static Optional<ScopeAsset> parseRange(long assetId, String asset, String protocol, String type,
                                                   Matcher cidr, Matcher dash) {
        long start;
        long end;
        if (cidr != null) {
            long base = Urls.ipv4Value(cidr.group(1));
            int prefix = Integer.parseInt(cidr.group(2));
            if (base < 0 || prefix > 32) {
                return Optional.empty();
            }
            long mask = (0xFFFFFFFFL << (32 - prefix)) & 0xFFFFFFFFL;
            start = base & mask;
            end = start | (~mask & 0xFFFFFFFFL);
        } else {
            start = Urls.ipv4Value(dash.group(1));
            end = Urls.ipv4Value(dash.group(2));
            if (start < 0 || end < 0 || end < start) {
                return Optional.empty();
            }
        }
        if (end - start + 1 > MAX_RANGE_ADDRESSES) {
            return Optional.empty();
        }
        return Optional.of(new ScopeAsset(assetId, asset, protocol, type, Kind.RANGE, "", -1, "", false, false,
                start, end));
    }

    public boolean matches(Urls.Target target) {
        if (kind == Kind.RANGE) {
            return target.ipv4() >= 0 && target.ipv4() >= start && target.ipv4() <= end;
        }
        if (!hostMatches(target)) {
            return false;
        }
        // A port written on the asset (a.example.com:80) does not limit capture to that port.
        if (!path.isEmpty()) {
            if (target.ambiguous()) {
                return false;
            }
            String p = target.path();
            return p.equals(path) || p.startsWith(path + "/");
        }
        return true;
    }

    private boolean hostMatches(Urls.Target target) {
        String h = target.host();
        if (wildcard) {
            return !ip && target.ipv4() < 0 && !h.contains(":") && h.endsWith("." + host);
        }
        if (h.equals(host)) {
            return true;
        }
        if (ip || target.ipv4() >= 0 || h.contains(":")) {
            return false;
        }
        String root = SiteRoot.of(host);
        return h.equals(root) || h.endsWith("." + root);
    }

    /**
     * Higher wins when several assets match: host over range, exact host, a name under that host,
     * longer host, longer path; for ranges the smaller one. Mirrors {@code scope.py::specificity}.
     */
    long[] specificity(Urls.Target target) {
        if (kind == Kind.RANGE) {
            return new long[]{0, 0, 0, 0, 0, -(end - start)};
        }
        String h = target.host();
        boolean under = h.equals(host) || h.endsWith("." + host);
        return new long[]{1, h.equals(host) ? 1 : 0, under ? 1 : 0, host.length(), path.length()};
    }
}
