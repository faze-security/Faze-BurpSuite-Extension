package com.faze.burp.scope;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

/**
 * Lenient URL splitting that mirrors Python's {@code urlsplit} for the parts the scope rules use
 * (scheme, host, port, path, query). {@code java.net.URI} rejects many real-world URLs Burp carries.
 * Path handling mirrors {@code burp_capture/scope.py::normalize_path}.
 */
public final class Urls {

    private static final String UNRESERVED =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";

    private Urls() {
    }

    /** {@code port} is -1 when the URL has no explicit port. {@code path} and {@code query} are raw. */
    public record Parts(String scheme, String host, int port, String path, String query) {
    }

    /**
     * Port always resolved; {@code path} has dot-segments resolved; {@code ambiguous} marks encoded
     * or back-slash separators, which servers may treat as {@code /}.
     */
    public record Target(String scheme, String host, int port, String path, String query, boolean ambiguous,
                         long ipv4) {
    }

    /** Dotted-quad IPv4 (no leading zeros, no short forms) as an unsigned value, or -1. */
    public static long ipv4Value(String text) {
        if (text == null) {
            return -1;
        }
        String[] octets = text.split("\\.", -1);
        if (octets.length != 4) {
            return -1;
        }
        long value = 0;
        for (String o : octets) {
            if (o.isEmpty() || o.length() > 3 || (o.length() > 1 && o.charAt(0) == '0')) {
                return -1;
            }
            int n = 0;
            for (int i = 0; i < o.length(); i++) {
                char c = o.charAt(i);
                if (c < '0' || c > '9') {
                    return -1;
                }
                n = n * 10 + (c - '0');
            }
            if (n > 255) {
                return -1;
            }
            value = value * 256 + n;
        }
        return value;
    }

    public static boolean isHttpScheme(String scheme) {
        return "http".equals(scheme) || "https".equals(scheme) || "ws".equals(scheme) || "wss".equals(scheme);
    }

    public static int defaultPort(String scheme) {
        return "https".equals(scheme) || "wss".equals(scheme) ? 443 : 80;
    }

    static String stripSlashes(String path) {
        int start = 0;
        int end = path.length();
        while (start < end && path.charAt(start) == '/') {
            start++;
        }
        while (end > start && path.charAt(end - 1) == '/') {
            end--;
        }
        return path.substring(start, end);
    }

    /** Like Python: strip, drop leading C0/space, and remove every tab, CR and LF. */
    private static String clean(String url) {
        String s = url.strip();
        int start = 0;
        while (start < s.length() && s.charAt(start) <= 0x20) {
            start++;
        }
        StringBuilder out = new StringBuilder(s.length() - start);
        for (int i = start; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c != '\t' && c != '\r' && c != '\n') {
                out.append(c);
            }
        }
        return out.toString();
    }

    public static Optional<Parts> split(String url) {
        if (url == null) {
            return Optional.empty();
        }
        String s = clean(url);
        int sep = s.indexOf("://");
        if (sep <= 0) {
            return Optional.empty();
        }
        String scheme = s.substring(0, sep).toLowerCase(Locale.ROOT);
        String rest = s.substring(sep + 3);
        int end = rest.length();
        for (char c : new char[]{'/', '?', '#'}) {
            int i = rest.indexOf(c);
            if (i >= 0 && i < end) {
                end = i;
            }
        }
        String authority = rest.substring(0, end);
        String tail = rest.substring(end);
        int at = authority.lastIndexOf('@');
        if (at >= 0) {
            authority = authority.substring(at + 1);
        }
        String host;
        String portText = "";
        if (authority.startsWith("[")) {
            int close = authority.indexOf(']');
            if (close < 0) {
                return Optional.empty();
            }
            host = authority.substring(1, close);
            String after = authority.substring(close + 1);
            if (after.startsWith(":")) {
                portText = after.substring(1);
            } else if (!after.isEmpty()) {
                return Optional.empty();
            }
        } else {
            int colon = authority.lastIndexOf(':');
            if (colon >= 0) {
                host = authority.substring(0, colon);
                portText = authority.substring(colon + 1);
            } else {
                host = authority;
            }
        }
        int port = -1;
        if (!portText.isEmpty()) {
            if (!portText.chars().allMatch(c -> c >= '0' && c <= '9')) {
                return Optional.empty();
            }
            try {
                port = Integer.parseInt(portText);
            } catch (NumberFormatException e) {
                return Optional.empty();
            }
            if (port < 1 || port > 65535) {
                return Optional.empty();
            }
        }
        host = host.toLowerCase(Locale.ROOT);
        while (host.endsWith(".")) {
            host = host.substring(0, host.length() - 1);
        }
        int hash = tail.indexOf('#');
        String beforeHash = hash >= 0 ? tail.substring(0, hash) : tail;
        int q = beforeHash.indexOf('?');
        String path = q >= 0 ? beforeHash.substring(0, q) : beforeHash;
        String query = q >= 0 ? beforeHash.substring(q + 1) : "";
        return Optional.of(new Parts(scheme, host, port, path, query));
    }

    /** Captured request URL -> target, or empty when not http(s) or ws(s). */
    public static Optional<Target> parse(String url) {
        Optional<Parts> parts = split(url);
        if (parts.isEmpty()) {
            return Optional.empty();
        }
        Parts p = parts.get();
        if (!isHttpScheme(p.scheme()) || p.host().isEmpty()) {
            return Optional.empty();
        }
        int port = p.port() > 0 ? p.port() : defaultPort(p.scheme());
        String rawPath = p.path().isEmpty() ? "/" : p.path();
        return Optional.of(new Target(p.scheme(), p.host(), port, normalizePath(rawPath), p.query(),
                hasEncodedSeparator(rawPath), ipv4Value(p.host())));
    }

    static boolean hasEncodedSeparator(String path) {
        String lower = path.toLowerCase(Locale.ROOT);
        return lower.contains("%2f") || lower.contains("%5c") || lower.indexOf('\\') >= 0;
    }

    /** Decode only escapes of unreserved characters ({@code %2e} -> {@code .}, {@code %61} -> {@code a}). */
    static String decodeUnreserved(String path) {
        StringBuilder out = new StringBuilder(path.length());
        int i = 0;
        while (i < path.length()) {
            char c = path.charAt(i);
            if (c == '%' && i + 2 < path.length() && isHex(path.charAt(i + 1)) && isHex(path.charAt(i + 2))) {
                char decoded = (char) Integer.parseInt(path.substring(i + 1, i + 3), 16);
                if (UNRESERVED.indexOf(decoded) >= 0) {
                    out.append(decoded);
                    i += 3;
                    continue;
                }
            }
            out.append(c);
            i++;
        }
        return out.toString();
    }

    private static boolean isHex(char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    }

    /** RFC 3986 remove_dot_segments after decoding unreserved escapes. Always starts with {@code /}. */
    public static String normalizePath(String path) {
        String p = decodeUnreserved(path == null ? "" : path);
        String[] segments = p.split("/", -1);
        int first = p.startsWith("/") ? 1 : 0;
        List<String> out = new ArrayList<>();
        for (int i = first; i < segments.length; i++) {
            String seg = segments[i];
            boolean last = i == segments.length - 1;
            if (seg.equals(".")) {
                if (last) {
                    out.add("");
                }
                continue;
            }
            if (seg.equals("..")) {
                if (!out.isEmpty()) {
                    out.remove(out.size() - 1);
                }
                if (last) {
                    out.add("");
                }
                continue;
            }
            out.add(seg);
        }
        return "/" + String.join("/", out);
    }
}
