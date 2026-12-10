package app.foxlogin;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The change of {@link FoxLoginAdmin.Providers#update}: unset values stay as they are. Credentials
 * are write-only (never returned) and only used in mode {@code custom}: Apple takes
 * {@code servicesId}, {@code teamId}, {@code keyId} and {@code privateKey} (the text of the
 * {@code .p8} file); the others {@code clientId} and {@code clientSecret}. Read secrets from the
 * environment, never from source code.
 */
public final class ProviderUpdate {

    private final Boolean enabled;
    private final String mode;
    private final Map<String, String> credentials;

    private ProviderUpdate(Builder b) {
        this.enabled = b.enabled;
        this.mode = b.mode;
        this.credentials = b.credentials.isEmpty() ? null : Map.copyOf(b.credentials);
    }

    public static Builder builder() {
        return new Builder();
    }

    Map<String, Object> toBody() {
        Map<String, Object> body = new LinkedHashMap<>();
        if (enabled != null) {
            body.put("enabled", enabled);
        }
        if (mode != null) {
            body.put("mode", mode);
        }
        if (credentials != null) {
            body.put("credentials", credentials);
        }
        return body;
    }

    @Override
    public String toString() {
        return "ProviderUpdate{enabled=" + enabled + ", mode=" + mode + ", credentials="
                + (credentials == null ? "none" : credentials.keySet()) + "}";
    }

    /** Builder for {@link ProviderUpdate}. */
    public static final class Builder {
        private Boolean enabled;
        private String mode;
        private final Map<String, String> credentials = new LinkedHashMap<>();

        public Builder enabled(boolean enabled) {
            this.enabled = enabled;
            return this;
        }

        /** {@code platform} (Fox Login's own app) or {@code custom} (yours). */
        public Builder mode(String mode) {
            this.mode = mode;
            return this;
        }

        public Builder clientId(String clientId) {
            return credential("client_id", clientId);
        }

        public Builder clientSecret(String clientSecret) {
            return credential("client_secret", clientSecret);
        }

        public Builder servicesId(String servicesId) {
            return credential("services_id", servicesId);
        }

        public Builder teamId(String teamId) {
            return credential("team_id", teamId);
        }

        public Builder keyId(String keyId) {
            return credential("key_id", keyId);
        }

        public Builder privateKey(String privateKey) {
            return credential("private_key", privateKey);
        }

        private Builder credential(String name, String value) {
            if (value != null) {
                credentials.put(name, value);
            }
            return this;
        }

        public ProviderUpdate build() {
            return new ProviderUpdate(this);
        }
    }
}
