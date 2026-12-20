package com.faze.burp.privacy;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Set;

/**
 * Removes credential-bearing headers (name and value) and truncates bodies before anything is
 * queued. Mirrors {@code burp_capture/scope.py::strip_sensitive_headers}; the server applies the
 * same removal again, so this is defence in depth, not the only control.
 */
public final class RedactionPolicy {

    public static final int MAX_BODY_BYTES = 64 * 1024;
    public static final int MAX_HEADER_BYTES = 32 * 1024;

    /** Header values that are URLs and may carry a query secret or {@code user:password@}. */
    private static final Set<String> URL_HEADERS = Set.of("referer", "location", "content-location");

    public record Result(byte[] bytes, boolean truncated, int removedHeaders) {
    }

    private RedactionPolicy() {
    }

    private static int indexOf(byte[] data, byte[] needle) {
        outer:
        for (int i = 0; i + needle.length <= data.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (data[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return i;
        }
        return -1;
    }

    public static Result apply(byte[] raw) {
        if (raw == null || raw.length == 0) {
            return new Result(new byte[0], false, 0);
        }
        int headEnd = -1;
        int bodyStart = -1;
        // A message whose first line ends in CRLF ends its headers at the first CRLF CRLF, so a bare-LF
        // blank line smuggled in early cannot hide later Cookie lines in the "body" (same rule as scope.py).
        // A message whose first line ends in a bare CR ends its headers at the first CR CR.
        int firstLf = -1;
        int firstCr = -1;
        for (int i = 0; i < raw.length; i++) {
            if (firstCr < 0 && raw[i] == '\r') {
                firstCr = i;
            }
            if (raw[i] == '\n') {
                firstLf = i;
                break;
            }
        }
        boolean crlfMessage = firstLf > 0 && raw[firstLf - 1] == '\r';
        boolean bareCrMessage = firstCr >= 0 && (firstLf < 0 || firstCr < firstLf)
                && (firstCr + 1 >= raw.length || raw[firstCr + 1] != '\n');
        if (crlfMessage) {
            int i = indexOf(raw, new byte[]{'\r', '\n', '\r', '\n'});
            if (i >= 0) {
                headEnd = i;
                bodyStart = i + 4;
            }
        } else if (bareCrMessage) {
            int i = indexOf(raw, new byte[]{'\r', '\r'});
            if (i >= 0) {
                headEnd = i;
                bodyStart = i + 2;
            }
        }
        if (headEnd < 0) {
            int crlf = indexOf(raw, new byte[]{'\r', '\n', '\r', '\n'});
            int lf = indexOf(raw, new byte[]{'\n', '\n'});
            if (crlf >= 0 && (lf < 0 || crlf <= lf)) {
                headEnd = crlf;
                bodyStart = crlf + 4;
            } else if (lf >= 0) {
                headEnd = lf;
                bodyStart = lf + 2;
            }
        }
        if (headEnd < 0) {
            headEnd = raw.length;
            bodyStart = raw.length;
        }
        boolean truncated = false;
        int headLen = headEnd;
        if (headLen > MAX_HEADER_BYTES) {
            headLen = MAX_HEADER_BYTES;
            truncated = true;
        }
        // Lone CR is a line break too, so Cookie cannot hide behind another header on a bare-CR line.
        String head = new String(raw, 0, headLen, StandardCharsets.ISO_8859_1).replace("\r\n", "\n").replace('\r', '\n');
        String[] lines = head.split("\n", -1);
        StringBuilder kept = new StringBuilder(redactRequestLine(lines.length > 0 ? lines[0] : ""));
        int removed = 0;
        for (int i = 1; i < lines.length; i++) {
            String line = lines[i];
            int colon = line.indexOf(':');
            String name = colon >= 0 ? line.substring(0, colon) : line;
            if (line.startsWith(" ") || line.startsWith("\t") || SensitiveNames.isSensitive(name)) {
                removed++;
                continue;
            }
            if (colon >= 0 && URL_HEADERS.contains(name.strip().toLowerCase(Locale.ROOT))) {
                String value = line.substring(colon + 1);
                int lead = 0;
                while (lead < value.length() && (value.charAt(lead) == ' ' || value.charAt(lead) == '\t')) {
                    lead++;
                }
                line = name + ":" + value.substring(0, lead) + SensitiveNames.redactQuery(value.substring(lead));
            }
            kept.append("\r\n").append(line);
        }
        int bodyLen = raw.length - bodyStart;
        if (bodyLen > MAX_BODY_BYTES) {
            bodyLen = MAX_BODY_BYTES;
            truncated = true;
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream(kept.length() + 4 + bodyLen);
        out.writeBytes(kept.toString().getBytes(StandardCharsets.ISO_8859_1));
        out.writeBytes(new byte[]{'\r', '\n', '\r', '\n'});
        out.write(raw, bodyStart, bodyLen);
        return new Result(out.toByteArray(), truncated, removed);
    }

    /** {@code METHOD target VERSION}: secret query values in the target are replaced; status lines are kept. */
    static String redactRequestLine(String line) {
        String[] pieces = line.split(" ", -1);
        if (pieces.length < 3 || line.startsWith("HTTP/")) {
            return line;
        }
        pieces[1] = SensitiveNames.redactQuery(pieces[1]);
        return String.join(" ", pieces);
    }
}
