package com.faze.burp.update;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.Properties;
import java.util.Set;
import java.util.TreeSet;

/**
 * The folder of downloaded versions, one per channel. Everything in it is treated as untrusted: a version is
 * listed only if its manifest is signed, and its JAR is handed out only as bytes that match that manifest.
 *
 * <p>Two FAZE versions use the same folder: the loader the user installed and the newer version it started.
 * File names and {@code state.properties} keys must therefore stay as they are.
 */
public final class UpdateStore {

    static final int MAX_JAR_BYTES = 16 * 1024 * 1024;
    /** A version that began to start this often without finishing took Burp down, or hung it. */
    private static final int MAX_UNFINISHED_STARTS = 2;
    private static final String STATE = "state.properties";
    private static final String BLOCKED = "blocked.";
    private static final String STARTING = "starting.";

    private final Path dir;
    private final String channel;
    private final PublicKey key;

    public UpdateStore(Path dir, String channel) {
        this(dir, channel, SignedRelease.officialKey());
    }

    /** Tests sign with their own key. */
    public UpdateStore(Path dir, String channel, PublicKey key) {
        this.dir = dir;
        this.channel = channel;
        this.key = key;
    }

    public static Path defaultDirectory(String channel) {
        return Path.of(System.getProperty("user.home", "."), ".faze", "burp-updates", channel);
    }

    public Path directory() {
        return dir;
    }

    public String channel() {
        return channel;
    }

    Optional<SignedRelease> verify(byte[] manifest) {
        return SignedRelease.verify(new String(manifest, StandardCharsets.US_ASCII), channel, key);
    }

    /** Signed versions newer than {@code current} that this loader can start, newest first. */
    public List<SignedRelease> newerThan(ExtensionVersion current, int loader) {
        Set<String> blocked = blocked();
        List<SignedRelease> found = new ArrayList<>();
        for (SignedRelease r : all()) {
            if (r.version().compareTo(current) > 0 && r.loader() <= loader && !blocked.contains(r.version().toString())) {
                found.add(r);
            }
        }
        return found;
    }

    private List<SignedRelease> all() {
        List<SignedRelease> found = new ArrayList<>();
        try (DirectoryStream<Path> files = Files.newDirectoryStream(dir, "*.jar.update")) {
            for (Path file : files) {
                read(file, SignedRelease.MAX_BYTES).flatMap(this::verify)
                        .filter(r -> r.version().manifestName().equals(file.getFileName().toString()))
                        .ifPresent(found::add);
            }
        } catch (IOException | RuntimeException e) {
            // no folder yet, or it cannot be read: there are no updates to start
        }
        found.sort(Comparator.comparing(SignedRelease::version).reversed());
        return found;
    }

    /** The JAR's bytes, or empty when the file is missing, damaged or changed. */
    public Optional<byte[]> jar(SignedRelease release) {
        return read(dir.resolve(release.version().jarName()), MAX_JAR_BYTES).filter(release::matches);
    }

    /** Stores a verified download. The manifest is written last, so a partial save is never listed. */
    void save(SignedRelease release, byte[] manifest, byte[] jar) throws IOException {
        if (!release.matches(jar)) {
            throw new IOException("JAR does not match its manifest");
        }
        Files.createDirectories(dir);
        if (jar(release).isEmpty()) {
            write(release.version().jarName(), jar);
        }
        write(release.version().manifestName(), manifest);
    }

    /** Versions that failed to start on this computer. They are neither started nor downloaded again. */
    public Set<String> blocked() {
        Set<String> versions = new TreeSet<>();
        for (String name : state().stringPropertyNames()) {
            if (name.startsWith(BLOCKED)) {
                versions.add(name.substring(BLOCKED.length()));
            }
        }
        return versions;
    }

    public void block(ExtensionVersion version) {
        Properties state = state();
        state.setProperty(BLOCKED + version, "true");
        state.remove(STARTING + version);
        save(state);
    }

    /** Call before starting a version. False when earlier starts never finished; the version is then blocked. */
    public boolean beginStart(ExtensionVersion version) {
        Properties state = state();
        int unfinished;
        try {
            unfinished = Integer.parseInt(state.getProperty(STARTING + version, "0"));
        } catch (NumberFormatException e) {
            unfinished = 0;
        }
        if (unfinished >= MAX_UNFINISHED_STARTS) {
            block(version);
            return false;
        }
        state.setProperty(STARTING + version, Integer.toString(unfinished + 1));
        save(state);
        return true;
    }

    /** The version runs: forget the attempt and keep only it and one older version to fall back to. */
    public void started(ExtensionVersion version) {
        Properties state = state();
        state.remove(STARTING + version);
        save(state);
        Set<String> blocked = blocked();
        int kept = 0;
        for (SignedRelease r : all()) {
            boolean usable = r.version().compareTo(version) <= 0 && !blocked.contains(r.version().toString());
            boolean newer = r.version().compareTo(version) > 0 && !blocked.contains(r.version().toString());
            if (newer || (usable && kept++ < 2)) {
                continue;
            }
            delete(r.version().manifestName());
            delete(r.version().jarName());
        }
    }

    private Properties state() {
        Properties p = new Properties();
        try (InputStream in = Files.newInputStream(dir.resolve(STATE))) {
            p.load(in);
        } catch (IOException | IllegalArgumentException e) {
            p.clear();
        }
        return p;
    }

    private void save(Properties state) {
        Path temp = null;
        try {
            Files.createDirectories(dir);
            temp = Files.createTempFile(dir, "state", ".tmp");
            try (OutputStream out = Files.newOutputStream(temp)) {
                state.store(out, null);
            }
            move(temp, dir.resolve(STATE));
        } catch (IOException e) {
            deleteQuietly(temp);
        }
    }

    private void write(String name, byte[] content) throws IOException {
        Path temp = Files.createTempFile(dir, "download", ".tmp");
        try {
            Files.write(temp, content);
            move(temp, dir.resolve(name));
        } catch (IOException e) {
            deleteQuietly(temp);
            throw e;
        }
    }

    private static void move(Path from, Path to) throws IOException {
        try {
            Files.move(from, to, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(from, to, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    private static Optional<byte[]> read(Path file, int limit) {
        try (InputStream in = Files.newInputStream(file)) {
            byte[] bytes = in.readNBytes(limit + 1);
            return bytes.length > limit ? Optional.empty() : Optional.of(bytes);
        } catch (IOException e) {
            return Optional.empty();
        }
    }

    private void delete(String name) {
        deleteQuietly(dir.resolve(name));
    }

    private static void deleteQuietly(Path file) {
        try {
            if (file != null) {
                Files.deleteIfExists(file);
            }
        } catch (IOException e) {
            // removed on a later start
        }
    }
}
