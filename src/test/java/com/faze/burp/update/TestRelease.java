package com.faze.burp.update;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Signature;
import java.util.Base64;

/** Signs releases the way the release workflow does, with a throwaway key. */
public final class TestRelease {

    public static final KeyPair KEY = newKey();

    private TestRelease() {
    }

    static KeyPair newKey() {
        try {
            return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    static byte[] manifest(String version, int loader, byte[] jar, PrivateKey key) {
        String channel = ExtensionVersion.parse(version).orElseThrow().channel();
        String body = "faze-update=1\nchannel=" + channel + "\nversion=" + version + "\nloader=" + loader
                + "\nsize=" + jar.length + "\nsha256=" + SignedRelease.sha256(jar) + "\n";
        try {
            Signature s = Signature.getInstance("Ed25519");
            s.initSign(key);
            s.update(body.getBytes(StandardCharsets.US_ASCII));
            return (body + "signature=" + Base64.getEncoder().encodeToString(s.sign()) + "\n")
                    .getBytes(StandardCharsets.US_ASCII);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Stores a version as if it had been downloaded. */
    public static void install(UpdateStore store, String version, byte[] jar) throws IOException {
        byte[] manifest = manifest(version, 1, jar, KEY.getPrivate());
        store.save(store.verify(manifest).orElseThrow(), manifest, jar);
    }
}