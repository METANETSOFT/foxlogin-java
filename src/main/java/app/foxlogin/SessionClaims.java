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
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record SessionClaims(
        String iss,
        String sub,
        String rgn,
        String app,
        String sid,
        Map<String, LabelValue> labels,
        long iat,
        long exp,
        List<String> amr,
        @JsonProperty("auth_time") Long authTime,
        boolean mfa,
        @JsonProperty("mfa_time") Long mfaTime,
        String email,
        @JsonProperty("email_verified") Boolean emailVerified) {

    public SessionClaims {
        amr = amr == null ? List.of() : List.copyOf(amr);
    }

    /** Claims without the authentication facts (the shape before 0.10.0). */
    public SessionClaims(String iss, String sub, String rgn, String app, String sid, Map<String, LabelValue> labels,
            long iat, long exp) {
        this(iss, sub, rgn, app, sid, labels, iat, exp, List.of(), null, false, null, null, null);
    }
}
