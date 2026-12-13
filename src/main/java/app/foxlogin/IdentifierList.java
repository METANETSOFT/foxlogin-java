package app.foxlogin;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.List;

/**
 * {@code GET /v1/client/identifiers}: the signed-in user's identifiers, which strong factors they
 * have enrolled (an identifier change needs one: {@code strong_factor_required}), and whether
 * changes are frozen by a dispute ({@code identifiers_frozen}).
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record IdentifierList(List<Identifier> identifiers, Factors factors, boolean frozen) {

    public IdentifierList {
        identifiers = identifiers == null ? List.of() : List.copyOf(identifiers);
    }

    /** Strong factors the user has: an authenticator app, passkeys, recovery codes. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record Factors(boolean totp, boolean passkey, @JsonProperty("recovery_codes") boolean recoveryCodes) {

        /** Whether any strong factor is enrolled. */
        public boolean any() {
            return totp || passkey || recoveryCodes;
        }
    }
}
