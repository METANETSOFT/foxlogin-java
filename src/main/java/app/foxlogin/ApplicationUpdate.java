package app.foxlogin;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The change of {@link FoxLoginAdmin.Applications#update} ({@code ApplicationUpdateInput} of the
 * API): only what is set is sent, unset values stay as they are.
 *
 * <pre>{@code
 * admin.applications().update("app_...", ApplicationUpdate.builder()
 *         .usernameSignIn(true)
 *         .passwordMinLength(12).passwordRequireSymbol(true)
 *         .lockoutMaxAttempts(5)
 *         .sessionIdleTimeoutMinutes(120)
 *         .blockDisposableEmail(true)
 *         .build());
 * }</pre>
 *
 * <p>Nested settings ({@code sign_in}, {@code identifiers}, {@code password}, {@code lockout},
 * {@code session}, {@code password_reset}, {@code sign_up}, {@code mfa}) have one method per key;
 * {@code user_fields}, {@code sign_in_redirects}, {@code sms}, {@code hosted},
 * {@code country_restriction}, {@code providers}, {@code captcha} and {@code passkeys} take a map
 * under the API's names.
 */
public final class ApplicationUpdate {

    private final Map<String, Object> body;

    private ApplicationUpdate(Builder b) {
        Map<String, Object> out = new LinkedHashMap<>(b.fields);
        b.nested.forEach((section, values) -> {
            Map<String, Object> merged = new LinkedHashMap<>();
            if (out.get(section) instanceof Map<?, ?> m) {
                m.forEach((k, v) -> merged.put(String.valueOf(k), v));
            }
            merged.putAll(values);
            out.put(section, merged);
        });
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
        private final Map<String, Object> fields = new LinkedHashMap<>();
        private final Map<String, Map<String, Object>> nested = new LinkedHashMap<>();

        private Builder set(String section, String key, Object value) {
            nested.computeIfAbsent(section, s -> new LinkedHashMap<>()).put(key, value);
            return this;
        }

        public Builder name(String name) {
            return field("name", name);
        }

        /** Shown on the application's card; an empty string removes it. */
        public Builder description(String description) {
            return field("description", description);
        }

        /** Must equal the application's entry region ({@code 422 region_immutable}). */
        public Builder region(String region) {
            return field("region", region);
        }

        public Builder sector(String sector) {
            return field("sector", sector);
        }

        /** {@code EdDSA} or {@code ML-DSA-44}. */
        public Builder tokenAlg(String tokenAlg) {
            return field("token_alg", tokenAlg);
        }

        /** {@code user_fields} ({@code fields}, {@code custom}); replaces the stored value. */
        public Builder userFields(Map<String, ?> userFields) {
            return field("user_fields", userFields);
        }

        /** Refuse addresses of disposable e-mail services ({@code 400 disposable_email}). */
        public Builder blockDisposableEmail(boolean on) {
            return field("block_disposable_email", on);
        }

        /** Replaces the whole list (at most 20). */
        public Builder redirectUrls(List<String> urls) {
            return field("redirect_urls", new ArrayList<>(urls));
        }

        /**
         * Browser origins allowed to use the publishable key (at most 20). Replaces the list; an
         * empty list allows every origin.
         */
        public Builder allowedOrigins(List<String> origins) {
            return field("allowed_origins", new ArrayList<>(origins));
        }

        /** {@code sign_in_redirects} ({@code default}, {@code providers}). */
        public Builder signInRedirects(Map<String, ?> value) {
            return field("sign_in_redirects", value);
        }

        /** {@code sms} ({@code AppSmsSettings}), merged. */
        public Builder sms(Map<String, ?> value) {
            return field("sms", value);
        }

        /** {@code hosted}: the look of the hosted sign-in pages, merged. */
        public Builder hosted(Map<String, ?> value) {
            return field("hosted", value);
        }

        /** {@code country_restriction} ({@code mode}, {@code countries}, {@code ip_check}). */
        public Builder countryRestriction(Map<String, ?> value) {
            return field("country_restriction", value);
        }

        /** {@code providers} ({@code google}: {@code enabled}, {@code mode}, {@code client_id}, {@code client_secret}). */
        public Builder providers(Map<String, ?> value) {
            return field("providers", value);
        }

        /** {@code captcha} ({@code CaptchaInput}), merged. */
        public Builder captcha(Map<String, ?> value) {
            return field("captcha", value);
        }

        /** {@code passkeys}, merged. */
        public Builder passkeys(Map<String, ?> value) {
            return field("passkeys", value);
        }

        // sign_in

        public Builder signInPassword(boolean on) {
            return set("sign_in", "password", on);
        }

        public Builder signInEmailCode(boolean on) {
            return set("sign_in", "email_code", on);
        }

        public Builder signInMagicLink(boolean on) {
            return set("sign_in", "magic_link", on);
        }

        /**
         * {@code sign_in.username}: whether users may sign in with their username. Turning it on
         * needs the {@code username} user field on ({@code 400 username_field_off} otherwise).
         */
        public Builder usernameSignIn(boolean on) {
            return set("sign_in", "username", on);
        }

        /** Chosen when the application is created; another value is {@code 400 immutable_setting}. */
        public Builder signInMergeSameEmail(boolean on) {
            return set("sign_in", "merge_same_email", on);
        }

        /** {@code foxlogin} or {@code api}. */
        public Builder signInEmailDelivery(String delivery) {
            return set("sign_in", "email_delivery", delivery);
        }

        public Builder signInSms(boolean on) {
            return set("sign_in", "sms", on);
        }

        /** {@code foxlogin} or {@code api}. */
        public Builder signInSmsDelivery(String delivery) {
            return set("sign_in", "sms_delivery", delivery);
        }

        // identifiers (the multi_* options need Pro or higher)

        public Builder multiEmail(boolean on) {
            return set("identifiers", "multi_email", on);
        }

        public Builder multiPhone(boolean on) {
            return set("identifiers", "multi_phone", on);
        }

        public Builder multiUsername(boolean on) {
            return set("identifiers", "multi_username", on);
        }

        /** Country calling code (digits, e.g. {@code "90"}); {@code null} removes it. */
        public Builder defaultCallingCode(String code) {
            return set("identifiers", "default_calling_code", code);
        }

        public Builder recoveryOptional(boolean on) {
            return set("identifiers", "recovery_optional", on);
        }

        // password policy

        /** 8 to 128. */
        public Builder passwordMinLength(int minLength) {
            return set("password", "min_length", minLength);
        }

        public Builder passwordRequireDigit(boolean on) {
            return set("password", "require_digit", on);
        }

        public Builder passwordRequireMixedCase(boolean on) {
            return set("password", "require_mixed_case", on);
        }

        public Builder passwordRequireSymbol(boolean on) {
            return set("password", "require_symbol", on);
        }

        /** Refuse passwords that appeared in a known data breach. */
        public Builder passwordLeakedCheck(boolean on) {
            return set("password", "leaked_check", on);
        }

        // lockout

        public Builder lockoutEnabled(boolean on) {
            return set("lockout", "enabled", on);
        }

        /** 3 to 20. */
        public Builder lockoutMaxAttempts(int attempts) {
            return set("lockout", "max_attempts", attempts);
        }

        /** 1 to 1440. */
        public Builder lockoutWindowMinutes(int minutes) {
            return set("lockout", "window_minutes", minutes);
        }

        /** 1 to 1440. */
        public Builder lockoutLockMinutes(int minutes) {
            return set("lockout", "lock_minutes", minutes);
        }

        // session

        /** 60 to 129600. */
        public Builder sessionLifetimeMinutes(int minutes) {
            return set("session", "lifetime_minutes", minutes);
        }

        /** 5 to 43200; {@code null}: no idle timeout. */
        public Builder sessionIdleTimeoutMinutes(Integer minutes) {
            return set("session", "idle_timeout_minutes", minutes);
        }

        // password_reset, sign_up, mfa

        /** {@code code} or {@code link}. */
        public Builder passwordResetMethod(String method) {
            return set("password_reset", "method", method);
        }

        /** One of {@code redirect_urls}; {@code null} removes it. */
        public Builder passwordResetRedirectUrl(String url) {
            return set("password_reset", "redirect_url", url);
        }

        /** {@code public} or {@code invitation_only}. */
        public Builder signUpMode(String mode) {
            return set("sign_up", "mode", mode);
        }

        /** {@code off}, {@code optional} or {@code required}. */
        public Builder mfaPolicy(String policy) {
            return set("mfa", "policy", policy);
        }

        public Builder mfaRecoveryCodes(boolean on) {
            return set("mfa", "recovery_codes", on);
        }

        public Builder mfaSms(boolean on) {
            return set("mfa", "sms", on);
        }

        public Builder mfaEmail(boolean on) {
            return set("mfa", "email", on);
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
