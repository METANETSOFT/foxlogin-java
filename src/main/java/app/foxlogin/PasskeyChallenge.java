package app.foxlogin;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.databind.JsonNode;

/**
 * The start of a passkey ceremony. Hand {@code options} ({@code {"publicKey": {...}}}) to the
 * platform's WebAuthn API (in a browser {@code navigator.credentials.create} / {@code .get}) and
 * send the credential's JSON ({@code toJSON()}) back with {@code passkeyToken}, which works once,
 * for 5 minutes.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record PasskeyChallenge(
        @JsonProperty("passkey_token") String passkeyToken,
        JsonNode options,
        @JsonProperty("expires_in") long expiresIn) {
}
