package app.foxlogin;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.List;
import java.util.Map;

/**
 * Public configuration of an application ({@code GET /v1/client/app}): which sign-in methods are
 * on, the providers, and the user fields the sign-up form should show. Returned by
 * {@link FoxLoginClient#getAppConfig()}.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record AppConfig(
        String id,
        String name,
        String region,
        @JsonProperty("sign_in") SignIn signIn,
        Providers providers,
        @JsonProperty("user_fields") UserFields userFields,
        @JsonProperty("country_restriction") CountryRestriction countryRestriction,
        /** Users live in their country's region: hosts per region and the country -> region map (may be {@code null}). */
        Regions regions,
        /** How people join; {@code null} from older servers. */
        @JsonProperty("sign_up") SignUpSettings signUp,
        /** How a password reset works; {@code null} from older servers. */
        @JsonProperty("password_reset") PasswordResetSettings passwordReset,
        /** Whether passkeys are on; {@code null} from older servers. */
        PasskeySettings passkeys) {

    /** An application configuration without {@link Regions} (the shape before 0.6.0). */
    public AppConfig(String id, String name, String region, SignIn signIn, Providers providers,
                     UserFields userFields, CountryRestriction countryRestriction) {
        this(id, name, region, signIn, providers, userFields, countryRestriction, null);
    }

    /** An application configuration without the 0.10.0 settings. */
    public AppConfig(String id, String name, String region, SignIn signIn, Providers providers,
                     UserFields userFields, CountryRestriction countryRestriction, Regions regions) {
        this(id, name, region, signIn, providers, userFields, countryRestriction, regions, null, null, null);
    }

    /**
     * {@code mode}: {@code public}, or {@code invitation_only} (hide the sign-up form; people join
     * with {@link FoxLoginClient#acceptInvitation}).
     */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record SignUpSettings(String mode) {
    }

    /** {@code method}: {@code code}, or {@code link} (the email links to your page with a {@code prt_} token). */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record PasswordResetSettings(String method) {
    }

    /** Whether passkeys are on, and the WebAuthn relying party id. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record PasskeySettings(boolean enabled, @JsonProperty("rp_id") String rpId) {
    }

    /**
     * Where users are stored: {@code hosts} maps a region ({@code EU}, {@code TR}) to its API host,
     * {@code countries} maps a country to its region ({@code TR -> TR}); every other country goes
     * to {@code defaultRegion}.
     */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record Regions(
            Map<String, String> hosts,
            Map<String, String> countries,
            @JsonProperty("default") String defaultRegion) {
    }

    /**
     * Which sign-in methods are on.
     *
     * @param username whether users may sign in with their username instead of the email
     *                 ({@link FoxLoginClient#signInWithIdentifier}); {@code false} from older servers
     */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record SignIn(boolean password, @JsonProperty("email_code") boolean emailCode,
                         @JsonProperty("magic_link") boolean magicLink, boolean username) {

        /** Without magic links (the shape before 0.10.0). */
        public SignIn(boolean password, boolean emailCode) {
            this(password, emailCode, false, false);
        }

        /** Without username sign-in (the shape before contract 0.11). */
        public SignIn(boolean password, boolean emailCode, boolean magicLink) {
            this(password, emailCode, magicLink, false);
        }
    }

    /** {@code {"google": {"enabled": true}, "microsoft": ..., "github": ..., "apple": ...}}; a missing provider is {@code null}. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record Providers(Provider google, Provider microsoft, Provider github, Provider apple) {

        /** Google only (the shape before 0.10.0). */
        public Providers(Provider google) {
            this(google, null, null, null);
        }
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record Provider(boolean enabled) {
    }

    /** Built-in fields keyed by name, and the application's custom fields. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record UserFields(Map<String, FieldRule> fields, List<CustomField> custom) {
    }

    /** {@code mode} is {@code off}, {@code optional} or {@code required}. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record FieldRule(String mode, boolean editable) {
    }

    /**
     * An application-defined field. {@code type} is {@code text}, {@code number}, {@code date},
     * {@code boolean}, {@code select} or {@code url}; {@code options} is set for {@code select}.
     */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record CustomField(String key, String label, String type, String mode, boolean editable, List<String> options) {
    }
}
