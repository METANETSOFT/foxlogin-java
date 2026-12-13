package app.foxlogin;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * A sign-up with flexible identifiers: at least one of {@code email}, {@code phone} (E.164) or
 * {@code username}, and {@code country}. {@code password}, {@code name} and {@code profile} are
 * optional. End users cannot pick labels at sign-up (the server answers
 * {@code 400 labels_not_allowed}); set them from your backend with the secret key
 * ({@code FoxLoginServer.users().setLabels}).
 *
 * <pre>{@code
 * SignUpOutcome out = fox.signUp(SignUpRequest.builder("TR").phone("+905321234567").password("s3cret!").build());
 * }</pre>
 */
public final class SignUpRequest {

    private final String email;
    private final String phone;
    private final String username;
    private final String password;
    private final String country;
    private final String name;
    private final Map<String, Object> profile;

    private SignUpRequest(Builder b) {
        this.email = b.email;
        this.phone = b.phone;
        this.username = b.username;
        this.password = b.password;
        this.country = b.country;
        this.name = b.name;
        this.profile = b.profile;
    }

    public static Builder builder(String country) {
        return new Builder(country);
    }

    public String email() {
        return email;
    }

    public String phone() {
        return phone;
    }

    public String username() {
        return username;
    }

    public String password() {
        return password;
    }

    public String country() {
        return country;
    }

    public String name() {
        return name;
    }

    public Map<String, Object> profile() {
        return profile;
    }

    /** The request body ({@code null} values left out). */
    public Map<String, Object> toBody() {
        Map<String, Object> body = new LinkedHashMap<>();
        putIf(body, "email", email);
        putIf(body, "phone", phone);
        putIf(body, "username", username);
        putIf(body, "password", password);
        putIf(body, "country", country);
        putIf(body, "name", name);
        if (profile != null) {
            body.put("profile", profile);
        }
        return body;
    }

    private static void putIf(Map<String, Object> body, String key, String value) {
        if (value != null && !value.isEmpty()) {
            body.put(key, value);
        }
    }

    /**
     * Checks the values before anything is sent: {@code missing_identifier}, {@code invalid_email},
     * {@code invalid_phone} or {@code invalid_username} (status 0).
     */
    public void validate() {
        boolean hasEmail = email != null && !email.isEmpty();
        boolean hasPhone = phone != null && !phone.isEmpty();
        boolean hasUsername = username != null && !username.isEmpty();
        if (!hasEmail && !hasPhone && !hasUsername) {
            throw new FoxLoginException(0, FoxLoginErrors.MISSING_IDENTIFIER, "Enter an email address, a phone number or a username.");
        }
        if (hasEmail && !Validators.isValidEmail(email)) {
            throw new FoxLoginException(0, FoxLoginErrors.INVALID_EMAIL, "Enter a valid email address.", false, null, null,
                    Map.of("field", "email"));
        }
        if (hasPhone && Validators.normalizePhone(phone) == null) {
            throw new FoxLoginException(0, FoxLoginErrors.INVALID_PHONE, "phone: an international number such as +905321234567.",
                    false, null, null, Map.of("field", "phone"));
        }
        if (hasUsername && !Validators.isValidUsername(username)) {
            throw new FoxLoginException(0, FoxLoginErrors.INVALID_USERNAME,
                    "username: 3 to 32 letters, digits, '_', '.' or '-'.", false, null, null, Map.of("field", "username"));
        }
    }

    /** Builder for {@link SignUpRequest}. */
    public static final class Builder {
        private String email;
        private String phone;
        private String username;
        private String password;
        private final String country;
        private String name;
        private Map<String, Object> profile;

        private Builder(String country) {
            this.country = country;
        }

        public Builder email(String email) {
            this.email = email;
            return this;
        }

        public Builder phone(String phone) {
            this.phone = phone;
            return this;
        }

        public Builder username(String username) {
            this.username = username;
            return this;
        }

        public Builder password(String password) {
            this.password = password;
            return this;
        }

        public Builder name(String name) {
            this.name = name;
            return this;
        }

        public Builder profile(Map<String, Object> profile) {
            this.profile = profile;
            return this;
        }

        public SignUpRequest build() {
            return new SignUpRequest(this);
        }
    }
}
