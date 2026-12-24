package app.foxlogin;

/**
 * Where the session (refresh token and user) is kept between process/app restarts, and for 15
 * minutes the verifier of the magic links this client asked for. Implement
 * this to back it with the platform's secure storage (Keychain, Android Keystore / Encrypted
 * SharedPreferences, an encrypted file, ...). {@link MemorySessionStorage} is the safe default.
 */
public interface SessionStorage {

    /** Returns the stored value for {@code key}, or {@code null} if absent. */
    String get(String key);

    /** Stores {@code value} under {@code key}. */
    void set(String key, String value);

    /** Removes any value stored under {@code key}. */
    void remove(String key);
}
