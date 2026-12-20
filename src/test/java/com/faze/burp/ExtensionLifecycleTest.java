package com.faze.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.extension.ExtensionUnloadingHandler;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.ui.Theme;
import org.junit.jupiter.api.Test;

import java.awt.Component;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Runs {@link FazeBurpExtension#initialize} against a stub Montoya API: registrations and a clean unload. */
class ExtensionLifecycleTest {

    final List<String> calls = new ArrayList<>();
    final Map<String, String> prefs = new HashMap<>();
    final List<String> errors = new ArrayList<>();
    HttpHandler httpHandler;
    ExtensionUnloadingHandler unloading;
    Component tab;
    volatile boolean failSuiteTab;

    Object stub(Class<?> type) {
        return Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, (proxy, m, args) -> answer(m, args));
    }

    Object answer(Method m, Object[] args) {
        String name = m.getName();
        calls.add(m.getDeclaringClass().getSimpleName() + "." + name);
        switch (name) {
            case "registerHttpHandler" -> httpHandler = (HttpHandler) args[0];
            case "registerUnloadingHandler" -> unloading = (ExtensionUnloadingHandler) args[0];
            case "registerSuiteTab" -> {
                if (failSuiteTab) {
                    throw new IllegalStateException("no UI");
                }
                tab = (Component) args[1];
            }
            case "getString" -> {
                return prefs.get((String) args[0]);
            }
            case "setString" -> prefs.put((String) args[0], (String) args[1]);
            case "logToError" -> errors.add(String.valueOf(args[0]));
            case "toString" -> {
                return "stub";
            }
            case "hashCode" -> {
                return 0;
            }
            case "equals" -> {
                return false;
            }
            default -> {
            }
        }
        Class<?> r = m.getReturnType();
        if (r == void.class) {
            return null;
        }
        if (r == boolean.class) {
            return false;
        }
        if (r.isPrimitive()) {
            return 0;
        }
        if (r == Theme.class) {
            return Theme.DARK;
        }
        if (r.isInterface()) {
            return stub(r);
        }
        return null;
    }

    @Test
    void initializeRegistersEverythingAndUnloadStopsThreads() throws Exception {
        new FazeBurpExtension().initialize((MontoyaApi) stub(MontoyaApi.class));

        assertTrue(calls.contains("Extension.setName"));
        assertNotNull(httpHandler, "HTTP handler registered");
        assertNotNull(unloading, "unload handler registered");
        assertNotNull(tab, "suite tab registered");
        assertTrue(errors.isEmpty(), errors.toString());
        assertTrue(threadAlive("faze-uploader"));

        assertTrue(calls.indexOf("Extension.registerUnloadingHandler") < calls.indexOf("UserInterface.registerSuiteTab"),
                "unload handler registered before anything that can fail");

        unloadAndAwaitThreads();
        assertEquals(0, prefs.keySet().stream().filter(k -> k.toLowerCase().contains("key")
                || k.toLowerCase().contains("token") || k.toLowerCase().contains("uuid")).count(),
                "no credential is ever persisted");
    }

    @Test
    void uiFailureIsLoggedAndUnloadStillCleansUp() throws Exception {
        failSuiteTab = true;
        new FazeBurpExtension().initialize((MontoyaApi) stub(MontoyaApi.class));
        assertNotNull(httpHandler, "capture still wired (it stays idle until login)");
        assertTrue(errors.stream().anyMatch(e -> e.contains("could not build the UI")), errors.toString());
        unloadAndAwaitThreads();
    }

    @Test
    void periodicTaskSurvivesExceptions() {
        int[] runs = {0};
        Runnable task = FazeBurpExtension.guarded(() -> {
            runs[0]++;
            throw new IllegalStateException("boom");
        });
        task.run();
        task.run();
        assertEquals(2, runs[0]);
    }

    private void unloadAndAwaitThreads() throws InterruptedException {
        assertNotNull(unloading, "unload handler registered");
        unloading.extensionUnloaded();
        for (int i = 0; i < 100 && fazeThreadAlive(); i++) {
            Thread.sleep(50);
        }
        assertFalse(fazeThreadAlive(), "every faze-* thread stops on unload");
    }

    private static boolean threadAlive(String name) {
        return Thread.getAllStackTraces().keySet().stream().anyMatch(t -> t.getName().equals(name) && t.isAlive());
    }

    private static boolean fazeThreadAlive() {
        return Thread.getAllStackTraces().keySet().stream().anyMatch(t -> t.getName().startsWith("faze-") && t.isAlive());
    }
}
