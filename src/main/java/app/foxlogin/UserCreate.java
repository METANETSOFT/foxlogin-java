package app.foxlogin;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * A new user for {@link FoxLoginAdmin.Users#create(String, UserCreate)}: at least one of
 * {@code email}, {@code phone} (E.164) or {@code username}, and {@code country}. Owner-set
 * identifiers start unverified unless {@code emailVerified} / {@code phoneVerified} say otherwise.
 */
public final class UserCreate {

    private final Map<String, Object> body;

    private UserCreate(Map<String, Object> body) {
        this.body = body;
    }

    public static Builder builder(String country) {
        return new Builder(country);
    }

    /** The request body. */
    public Map<String, Object> toBody() {
        return new LinkedHashMap<>(body);
    }

    /** Builder for {@link UserCreate}. */
    public static final class Builder {
        private final Map<String, Object> body = new LinkedHashMap<>();

        private Builder(String country) {
            body.put("country", country);
        }

        public Builder email(String email) {
            body.put("email", email);
            return this;
        }

        public Builder emailVerified(boolean verified) {
            body.put("email_verified", verified);
            return this;
        }

        public Builder phone(String phone) {
            body.put("phone", phone);
            return this;
        }

        public Builder phoneVerified(boolean verified) {
            body.put("phone_verified", verified);
            return this;
        }

        public Builder username(String username) {
            body.put("username", username);
            return this;
        }

        public Builder name(String name) {
            body.put("name", name);
            return this;
        }

        public Builder password(String password) {
            body.put("password", password);
            return this;
        }

        /** Each value a string, a list of strings or a {@link LabelValue}. */
        public Builder labels(Map<String, ?> labels) {
            body.put("labels", LabelValue.mapOf(labels));
            return this;
        }

        public Builder profile(Map<String, Object> profile) {
            body.put("profile", profile);
            return this;
        }

        /**
         * @throws FoxLoginException {@code missing_identifier} (status 0) without an email, phone or username
         */
        public UserCreate build() {
            if (!body.containsKey("email") && !body.containsKey("phone") && !body.containsKey("username")) {
                throw new FoxLoginException(0, FoxLoginErrors.MISSING_IDENTIFIER, "Give an email, a phone number or a username.");
            }
            return new UserCreate(new LinkedHashMap<>(body));
        }
    }
}
