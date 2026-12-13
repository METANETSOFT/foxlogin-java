package app.foxlogin;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.List;
import java.util.Map;

/**
 * Claims of a verified Fox Login session token. Mirrors {@code server.ts}'s {@code SessionClaims}.
 *
 * <p>The authentication facts are absent from tokens issued by older servers: {@code amr} is then
 * empty, {@code authTime}, {@code mfaTime}, {@code email} and {@code emailVerified} are
 * {@code null} and {@code mfa} is {@code false}.
 *
 * @param amr           how the user authenticated, e.g. {@code ["pwd", "totp", "mfa"]}
 * @param authTime      when the user last authenticated (Unix seconds), or {@code null}
 * @param mfa           whether this session used a second factor
 * @param mfaTime       when the second factor was last used (Unix seconds), or {@code null}
 * @param email         the user's email address, or {@code null}
 * @param emailVerified whether the address is verified, or {@code null}
 * @param phoneNumber         the user's phone number (E.164) when the application puts identifiers
 *                            in tokens, or {@code null}
 * @param phoneNumberVerified whether the phone number is verified, or {@code null}
 * @param preferredUsername   the user's username, or {@code null}
 * @param req                 open requirements of a restricted (requirements) token; empty on a
 *                            normal session token. {@link TokenVerifier} refuses a token with
 *                            requirements ({@code requirements_pending}).
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record SessionClaims(
        String iss,
        String sub,
        String rgn,
        String app,
        /**
         * The application this token was issued for (fox-operations#3960). Absent on tokens
         * signed before this claim existed; {@link TokenVerifier} then falls back to {@code app}.
         */
        String aud,
        String sid,
        Map<String, LabelValue> labels,
        long iat,
        long exp,
        List<String> amr,
        @JsonProperty("auth_time") Long authTime,
        boolean mfa,
        @JsonProperty("mfa_time") Long mfaTime,
        String email,
        @JsonProperty("email_verified") Boolean emailVerified,
        @JsonProperty("phone_number") String phoneNumber,
        @JsonProperty("phone_number_verified") Boolean phoneNumberVerified,
        @JsonProperty("preferred_username") String preferredUsername,
        List<String> req) {

    public SessionClaims {
        amr = amr == null ? List.of() : List.copyOf(amr);
        req = req == null ? List.of() : List.copyOf(req);
    }

    /** The audience to compare against {@link VerifyOptions#applicationId()}: {@code aud}, or
     * {@code app} for a token signed before {@code aud} existed. */
    public String audienceOrApp() {
        return (aud != null && !aud.isEmpty()) ? aud : app;
    }

    /** Claims with no {@code aud} (the shape before fox-operations#3960). */
    public SessionClaims(String iss, String sub, String rgn, String app, String sid, Map<String, LabelValue> labels,
            long iat, long exp, List<String> amr, Long authTime, boolean mfa, Long mfaTime, String email,
            Boolean emailVerified, String phoneNumber, Boolean phoneNumberVerified, String preferredUsername,
            List<String> req) {
        this(iss, sub, rgn, app, null, sid, labels, iat, exp, amr, authTime, mfa, mfaTime, email, emailVerified,
                phoneNumber, phoneNumberVerified, preferredUsername, req);
    }

    /** Claims without the identifier claims (the shape before flexible sign-in identifiers). */
    public SessionClaims(String iss, String sub, String rgn, String app, String sid, Map<String, LabelValue> labels,
            long iat, long exp, List<String> amr, Long authTime, boolean mfa, Long mfaTime, String email,
            Boolean emailVerified) {
        this(iss, sub, rgn, app, null, sid, labels, iat, exp, amr, authTime, mfa, mfaTime, email, emailVerified, null,
                null, null, List.of());
    }

    /** Claims without the authentication facts (the shape before 0.10.0). */
    public SessionClaims(String iss, String sub, String rgn, String app, String sid, Map<String, LabelValue> labels,
            long iat, long exp) {
        this(iss, sub, rgn, app, sid, labels, iat, exp, List.of(), null, false, null, null, null);
    }
}
