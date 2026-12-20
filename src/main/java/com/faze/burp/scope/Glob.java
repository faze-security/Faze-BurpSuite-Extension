package com.faze.burp.scope;

import java.util.ArrayList;
import java.util.List;

/**
 * Python {@code fnmatch.fnmatchcase} semantics ({@code *}, {@code ?}, {@code [...]}, {@code [!...]};
 * an unclosed {@code [} is literal) without regular expressions, so matching is O(text x pattern)
 * on attacker-influenced URLs.
 */
final class Glob {

    private enum Kind { LITERAL, ANY, STAR, CLASS }

    private record Token(Kind kind, char ch, List<char[]> ranges, boolean negated) {
        boolean matches(char c) {
            return switch (kind) {
                case LITERAL -> c == ch;
                case ANY -> true;
                case CLASS -> {
                    boolean in = false;
                    for (char[] r : ranges) {
                        if (c >= r[0] && c <= r[1]) {
                            in = true;
                            break;
                        }
                    }
                    yield in != negated;
                }
                case STAR -> false;
            };
        }
    }

    private final List<Token> tokens;

    private Glob(List<Token> tokens) {
        this.tokens = tokens;
    }

    static Glob compile(String pattern) {
        List<Token> out = new ArrayList<>();
        int n = pattern.length();
        int i = 0;
        while (i < n) {
            char c = pattern.charAt(i++);
            if (c == '*') {
                if (out.isEmpty() || out.get(out.size() - 1).kind() != Kind.STAR) {
                    out.add(new Token(Kind.STAR, '\0', null, false));
                }
            } else if (c == '?') {
                out.add(new Token(Kind.ANY, '\0', null, false));
            } else if (c == '[') {
                int j = i;
                if (j < n && pattern.charAt(j) == '!') {
                    j++;
                }
                if (j < n && pattern.charAt(j) == ']') {
                    j++;
                }
                while (j < n && pattern.charAt(j) != ']') {
                    j++;
                }
                if (j >= n) {
                    out.add(new Token(Kind.LITERAL, '[', null, false));
                    continue;
                }
                String stuff = pattern.substring(i, j);
                i = j + 1;
                boolean negated = stuff.startsWith("!");
                if (negated) {
                    stuff = stuff.substring(1);
                }
                List<char[]> ranges = new ArrayList<>();
                int k = 0;
                while (k < stuff.length()) {
                    if (k + 2 < stuff.length() && stuff.charAt(k + 1) == '-') {
                        char lo = stuff.charAt(k);
                        char hi = stuff.charAt(k + 2);
                        if (lo <= hi) {
                            ranges.add(new char[]{lo, hi});
                        }
                        k += 3;
                    } else {
                        ranges.add(new char[]{stuff.charAt(k), stuff.charAt(k)});
                        k++;
                    }
                }
                out.add(new Token(Kind.CLASS, '\0', ranges, negated));
            } else {
                out.add(new Token(Kind.LITERAL, c, null, false));
            }
        }
        return new Glob(out);
    }

    /** Whole-string match with single-star backtracking (linear in practice, never exponential). */
    boolean matches(String text) {
        int t = 0;
        int p = 0;
        int starP = -1;
        int starT = -1;
        while (t < text.length()) {
            if (p < tokens.size() && tokens.get(p).kind() == Kind.STAR) {
                starP = p++;
                starT = t;
            } else if (p < tokens.size() && tokens.get(p).matches(text.charAt(t))) {
                p++;
                t++;
            } else if (starP >= 0) {
                p = starP + 1;
                t = ++starT;
            } else {
                return false;
            }
        }
        while (p < tokens.size() && tokens.get(p).kind() == Kind.STAR) {
            p++;
        }
        return p == tokens.size();
    }
}
