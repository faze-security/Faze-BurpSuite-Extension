package com.faze.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.extension.ExtensionUnloadingHandler;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.ui.Theme;

import java.awt.Component;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

/** A Montoya API that records what an extension registers and does nothing else. */
final class StubBurp {

    final List<String> calls = new CopyOnWriteArrayList<>();
    final Map<String, String> prefs = new HashMap<>();
    final List<String> errors = new CopyOnWriteArrayList<>();
    final List<String> output = new CopyOnWriteArrayList<>();
    volatile HttpHandler httpHandler;
    volatile ExtensionUnloadingHandler unloading;
    volatile Component tab;
    volatile boolean failSuiteTab;

    MontoyaApi api() {
        return (MontoyaApi) stub(MontoyaApi.class);
    }

    long count(String call) {
        return calls.stream().filter(call::equals).count();
    }

    private Object stub(Class<?> type) {
        return Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, (proxy, m, args) -> answer(m, args));
    }

    private Object answer(Method m, Object[] args) {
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
            case "logToOutput" -> output.add(String.valueOf(args[0]));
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
        return r.isInterface() ? stub(r) : null;
    }

    static boolean threadAlive(String prefix) {
        return Thread.getAllStackTraces().keySet().stream().anyMatch(t -> t.getName().startsWith(prefix) && t.isAlive());
    }

    /** True once every FAZE thread has ended. */
    static boolean threadsEnd() throws InterruptedException {
        for (int i = 0; i < 100 && threadAlive("faze-"); i++) {
            Thread.sleep(50);
        }
        return !threadAlive("faze-");
    }
}
