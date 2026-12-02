package app.foxlogin;

import java.util.concurrent.ConcurrentHashMap;

/** Keeps the session in memory only: signed out when the process restarts. The default. */
public final class MemorySessionStorage implements SessionStorage {

    private final ConcurrentHashMap<String, String> map = new ConcurrentHashMap<>();

    @Override
    public String get(String key) {
        return map.get(key);
    }

    @Override
    public void set(String key, String value) {
        map.put(key, value);
    }

    @Override
    public void remove(String key) {
        map.remove(key);
    }
}
