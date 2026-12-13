package app.foxlogin;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The change of {@link FoxLoginAdmin.Applications#update}: unset values stay as they are.
 *
 * <pre>{@code
 * admin.applications().update("app_...", ApplicationUpdate.builder().usernameSignIn(true).build());
 * }</pre>
 */
public final class ApplicationUpdate {

    private final Map<String, Object> body;

    private ApplicationUpdate(Builder b) {
        Map<String, Object> out = new LinkedHashMap<>(b.fields);
        if (b.usernameSignIn != null) {
            Object existing = out.get("sign_in");
            Map<String, Object> signIn = new LinkedHashMap<>();
            if (existing instanceof Map<?, ?> m) {
                m.forEach((k, v) -> signIn.put(String.valueOf(k), v));
            }
            signIn.put("username", b.usernameSignIn);
            out.put("sign_in", signIn);
        }
        this.body = out;
    }

    public static Builder builder() {
        return new Builder();
    }

    Map<String, Object> toBody() {
        return body;
    }

    @Override
    public String toString() {
        return "ApplicationUpdate" + body;
    }

    /** Builder for {@link ApplicationUpdate}. */
    public static final class Builder {
        private Boolean usernameSignIn;
        private final Map<String, Object> fields = new LinkedHashMap<>();

        /**
         * {@code sign_in.username}: whether users may sign in with their username. Turning it on
         * needs the {@code username} user field on ({@code 400 username_field_off} otherwise).
         */
        public Builder usernameSignIn(boolean on) {
            this.usernameSignIn = on;
            return this;
        }

        /**
         * Any other top-level field of {@code PATCH /v1/applications/{app_id}}, sent as given
         * (JSON-serializable), e.g. {@code field("name", "Anka")}.
         */
        public Builder field(String name, Object value) {
            fields.put(name, value);
            return this;
        }

        public ApplicationUpdate build() {
            return new ApplicationUpdate(this);
        }
    }
}
