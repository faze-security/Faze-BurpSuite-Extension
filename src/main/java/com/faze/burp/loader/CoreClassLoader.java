package com.faze.burp.loader;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.HashMap;
import java.util.Map;
import java.util.jar.JarEntry;
import java.util.jar.JarInputStream;

/**
 * Runs a downloaded FAZE version from memory: the bytes that were verified are the bytes that run, and the file
 * is not locked. The version sees its own FAZE and Gson classes, never the installed JAR's; everything
 * else (the JDK and Burp's API) comes from Burp.
 */
final class CoreClassLoader extends ClassLoader {

    private static final int MAX_UNPACKED = 64 * 1024 * 1024;

    private final Map<String, byte[]> files = new HashMap<>();

    CoreClassLoader(byte[] jar, ClassLoader burp) throws IOException {
        super("faze-core", burp);
        long total = 0;
        try (JarInputStream in = new JarInputStream(new ByteArrayInputStream(jar))) {
            for (JarEntry entry; (entry = in.getNextJarEntry()) != null; ) {
                if (entry.isDirectory()) {
                    continue;
                }
                byte[] content = in.readNBytes(MAX_UNPACKED + 1);
                total += content.length;
                if (total > MAX_UNPACKED) {
                    throw new IOException("The JAR is too large.");
                }
                files.put(entry.getName(), content);
            }
        }
    }

    private static boolean own(String className) {
        return className.startsWith("com.faze.") || className.startsWith("com.google.");
    }

    @Override
    protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
        if (!own(name)) {
            return super.loadClass(name, resolve);
        }
        synchronized (getClassLoadingLock(name)) {
            Class<?> loaded = findLoadedClass(name);
            if (loaded == null) {
                byte[] code = files.get(name.replace('.', '/') + ".class");
                if (code == null) {
                    throw new ClassNotFoundException(name);
                }
                loaded = defineClass(name, code, 0, code.length);
            }
            if (resolve) {
                resolveClass(loaded);
            }
            return loaded;
        }
    }

    @Override
    public InputStream getResourceAsStream(String name) {
        byte[] content = files.get(name);
        return content == null ? super.getResourceAsStream(name) : new ByteArrayInputStream(content);
    }
}
