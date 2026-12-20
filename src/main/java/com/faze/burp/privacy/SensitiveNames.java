package com.faze.burp.privacy;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Which header and query-parameter names carry secrets, and query-value redaction. Mirrors
 * {@code burp_capture/scope.py::is_sensitive_name} / {@code redact_query}; locked by the shared
 * {@code contracts/scope_vectors.json}.
 */
public final class SensitiveNames {

    public static final String REDACTED = "REDACTED";

    public static final Set<String> HEADERS = Set.of(
            "authorization", "proxy-authorization", "cookie", "cookie2", "set-cookie", "set-cookie2",
            "x-api-key", "apikey", "x-auth-token", "x-access-token", "x-csrf-token", "x-xsrf-token",
            "x-amz-security-token", "x-goog-api-key", "private-token", "x-vault-token");

    private static final Pattern NAME_RE = Pattern.compile(
            "(?:^|[-_.])(?:[a-z0-9]*token|secret|password|passwd|pwd|api[-_]?key|session(?:[-_]?id)?"
                    + "|signature|credentials?)$");

    private SensitiveNames() {
    }

    public static boolean isSensitive(String name) {
        String n = name == null ? "" : name.strip().toLowerCase(Locale.ROOT);
        return HEADERS.contains(n) || NAME_RE.matcher(n).find();
    }

    private static final Pattern URL_PREFIX = Pattern.compile("^[A-Za-z][A-Za-z0-9+.\\-]*://");
    private static final Pattern JSON_PAIR = Pattern.compile(
            "\"((?:[^\"\\\\\\n]|\\\\[^\\n]){1,100})\"([ \\t\\r\\n]*:[ \\t\\r\\n]*)"
                    + "(\"(?:[^\"\\\\\\n]|\\\\[^\\n])*\"|[^ \\t\\r\\n,}\\]\"{\\[][^ \\t\\r\\n,}\\]\"]*)");
    private static final Pattern BEARER = Pattern.compile(
            "(?<![A-Za-z0-9])(bearer|basic)([ \\t]+)[A-Za-z0-9._~+/=\\-]{8,}", Pattern.CASE_INSENSITIVE);
    private static final Pattern PAIR = Pattern.compile(
            "(?<![A-Za-z0-9_.%\\-])([A-Za-z0-9_.\\-]{1,100})=([^&\\t\\r\\n ;\"]+)");

    /** {@code https://user:pw@host/} -> {@code https://REDACTED@host/}; the host after the last {@code @} is unchanged. */
    static String redactUserinfo(String text) {
        java.util.regex.Matcher m = URL_PREFIX.matcher(text);
        if (!m.find()) {
            return text;
        }
        String rest = text.substring(m.end());
        int end = rest.length();
        for (char c : new char[]{'/', '?', '#'}) {
            int i = rest.indexOf(c);
            if (i >= 0 && i < end) {
                end = i;
            }
        }
        int at = rest.substring(0, end).lastIndexOf('@');
        if (at < 0 || rest.substring(0, at).equals(REDACTED)) {
            return text;
        }
        return text.substring(0, m.end()) + REDACTED + rest.substring(at);
    }

    /**
     * Best-effort scrub of a WebSocket text frame: values of secret-named JSON keys, {@code name=value}
     * pairs and Bearer/Basic credentials become {@code REDACTED}. Mirrors {@code scope.py::redact_payload}.
     */
    public static String redactPayload(String text) {
        String in = text == null ? "" : text;
        java.util.regex.Matcher m = JSON_PAIR.matcher(in);
        StringBuilder out = new StringBuilder(in.length());
        while (m.find()) {
            String repl = isSensitive(m.group(1))
                    ? "\"" + m.group(1) + "\"" + m.group(2) + "\"" + REDACTED + "\""
                    : m.group(0);
            m.appendReplacement(out, java.util.regex.Matcher.quoteReplacement(repl));
        }
        m.appendTail(out);
        String bearer = BEARER.matcher(out).replaceAll("$1$2" + REDACTED);
        java.util.regex.Matcher p = PAIR.matcher(bearer);
        StringBuilder result = new StringBuilder(bearer.length());
        while (p.find()) {
            String repl = !p.group(2).equals(REDACTED) && isSensitive(p.group(1))
                    ? p.group(1) + "=" + REDACTED
                    : p.group(0);
            p.appendReplacement(result, java.util.regex.Matcher.quoteReplacement(repl));
        }
        p.appendTail(result);
        return result.toString();
    }

    /** Replace values of secret-looking query parameters ({@code ?token=...}) and URL userinfo with {@code REDACTED}. */
    public static String redactQuery(String targetIn) {
        if (targetIn == null) {
            return "";
        }
        String target = redactUserinfo(targetIn);
        int q = target.indexOf('?');
        if (q < 0) {
            return target;
        }
        int h = target.indexOf('#', q);
        int end = h >= 0 ? h : target.length();
        String[] parts = target.substring(q + 1, end).split("&", -1);
        for (int i = 0; i < parts.length; i++) {
            int eq = parts[i].indexOf('=');
            if (eq < 0) {
                continue;
            }
            String name = parts[i].substring(0, eq);
            String value = parts[i].substring(eq + 1);
            if (!value.isEmpty() && !value.equals(REDACTED) && isSensitive(unquotePlus(name))) {
                parts[i] = name + "=" + REDACTED;
            }
        }
        return target.substring(0, q + 1) + String.join("&", parts) + target.substring(end);
    }

    /** Python {@code unquote_plus}: invalid escapes stay as they are. */
    static String unquotePlus(String s) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(s.length());
        int i = 0;
        while (i < s.length()) {
            char c = s.charAt(i);
            if (c == '+') {
                out.write(' ');
                i++;
            } else if (c == '%' && i + 2 < s.length() && isHex(s.charAt(i + 1)) && isHex(s.charAt(i + 2))) {
                out.write(Integer.parseInt(s.substring(i + 1, i + 3), 16));
                i += 3;
            } else {
                int cp = s.codePointAt(i);
                out.writeBytes(new String(Character.toChars(cp)).getBytes(StandardCharsets.UTF_8));
                i += Character.charCount(cp);
            }
        }
        return out.toString(StandardCharsets.UTF_8);
    }

    private static boolean isHex(char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    }
}
