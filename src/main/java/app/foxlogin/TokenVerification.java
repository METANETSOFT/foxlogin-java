package app.foxlogin;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The answer of {@link FoxLoginAdmin.Tokens#verify}: Fox Login checked the session token's
 * signature, expiry and issuer. An invalid token is a {@link FoxLoginException} ({@code 401}), so
 * {@code valid} is always {@code true} here. Session revocation is not checked (same as
 * {@link TokenVerifier}).
 *
 * @param valid  {@code true}
 * @param alg    the algorithm the token was signed with: {@code EdDSA} or {@code ML-DSA-44}
 * @param claims the token's claims as Fox Login returned them ({@code sub}, {@code app},
 *               {@code rgn}, {@code sid}, {@code labels}, {@code exp}…)
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record TokenVerification(boolean valid, String alg, Map<String, Object> claims) {

    public TokenVerification {
        claims = claims == null ? Map.of() : Collections.unmodifiableMap(new LinkedHashMap<>(claims));
    }
}
