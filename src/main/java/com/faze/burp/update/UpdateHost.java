package com.faze.burp.update;

import java.nio.file.Path;
import java.util.Map;
import java.util.Optional;

/**
 * What the loader gives the version it starts. The two may be different FAZE versions with their own copies of
 * every class, so only JDK types cross over, in a map. Keys may be added; existing ones must keep their meaning.
 */
public record UpdateHost(int loader, Path directory, Runnable restart) {

    private static final String LOADER = "loader";
    private static final String DIRECTORY = "directory";
    private static final String RESTART = "restart";

    public Map<String, Object> toMap() {
        return Map.of(LOADER, loader, DIRECTORY, directory, RESTART, restart);
    }

    /** Empty when the loader runs without updates (a local build). */
    public static Optional<UpdateHost> from(Map<String, Object> map) {
        return map.get(LOADER) instanceof Integer loader && map.get(DIRECTORY) instanceof Path directory
                && map.get(RESTART) instanceof Runnable restart
                ? Optional.of(new UpdateHost(loader, directory, restart)) : Optional.empty();
    }
}
