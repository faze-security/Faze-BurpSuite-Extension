package com.faze.burp.update;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The signed description of one release JAR. The signature covers the version and channel as well as the
 * hash, so an old or test build cannot be passed off as a newer production one.
 *
 * <p>Installed loaders of every age read this format, so it must not change. Text, one field per line:
 * <pre>
 * faze-update=1
 * channel=prod
 * version=1.0.3
 * loader=1
 * size=1234567
 * sha256=64 lowercase hex digits
 * signature=Base64 Ed25519 signature of all bytes before this line
 * </pre>
 */
public record SignedRelease(ExtensionVersion version, int loader, int size, String sha256) {

    static final int MAX_BYTES = 4096;

    private static final Pattern FORMAT = Pattern.compile("(faze-update=1\n"
            + "channel=(prod|staging|dev)\n"
            + "version=(" + ExtensionVersion.PATTERN + ")\n"
            + "loader=(?<loader>[1-9][0-9]{0,3})\n"
            + "size=(?<size>[1-9][0-9]{0,8})\n"
            + "sha256=(?<sha>[0-9a-f]{64})\n)"
            + "signature=(?<signature>[A-Za-z0-9+/]{86}==)\n?");

    /** Private half: GitHub Actions secret {@code FAZE_UPDATE_SIGNING_KEY}. */
    private static final String PUBLIC_KEY = "MCowBQYDK2VwAyEARe91O1JTpb6pcZnbTqqNJqnhx4Mx6+cOU5cE1R+LJIk=";

    /** Empty unless the text is well formed, signed with {@code key} and made for {@code channel}. */
    static Optional<SignedRelease> verify(String text, String channel, PublicKey key) {
        Matcher m = FORMAT.matcher(text);
        if (!m.matches() || !m.group(2).equals(channel)) {
            return Optional.empty();
        }
        Optional<ExtensionVersion> version = ExtensionVersion.parse(m.group(3)).filter(v -> v.channel().equals(channel));
        if (version.isEmpty() || !signed(m.group(1), m.group("signature"), key)) {
            return Optional.empty();
        }
        return Optional.of(new SignedRelease(version.get(), Integer.parseInt(m.group("loader")),
                Integer.parseInt(m.group("size")), m.group("sha")));
    }

    private static boolean signed(String body, String signature, PublicKey key) {
        try {
            Signature check = Signature.getInstance("Ed25519");
            check.initVerify(key);
            check.update(body.getBytes(StandardCharsets.US_ASCII));
            return check.verify(Base64.getDecoder().decode(signature));
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            return false;
        }
    }

    boolean matches(byte[] jar) {
        return jar.length == size && sha256(jar).equals(sha256);
    }

    static PublicKey officialKey() {
        try {
            return KeyFactory.getInstance("Ed25519")
                    .generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(PUBLIC_KEY)));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    static String sha256(byte[] bytes) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
