package app.foxlogin;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * A strong factor for an identifier change or a dispute restore: an authenticator app code, a
 * recovery code, or a passkey (the token of {@code passkeyOptionsForChange} and the
 * authenticator's credential JSON).
 */
public final class StrongFactor {

    private final Map<String, Object> body;

    private StrongFactor(Map<String, Object> body) {
        this.body = body;
    }

    public static StrongFactor totp(String code) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("totp", code);
        return new StrongFactor(m);
    }

    public static StrongFactor recoveryCode(String code) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("recovery_code", code);
        return new StrongFactor(m);
    }

    /** {@code credential}: any value Jackson can serialise (a JsonNode, a Map). */
    public static StrongFactor passkey(String passkeyToken, Object credential) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("passkey_token", passkeyToken);
        m.put("credential", credential);
        return new StrongFactor(m);
    }

    /** The request body. */
    public Map<String, Object> toBody() {
        return new LinkedHashMap<>(body);
    }
}
