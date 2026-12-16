package app.foxlogin;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * A WebAuthn passkey of a user.
 *
 * @param backedUp the passkey's provider syncs it to the user's other devices
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record Passkey(
        String id,
        String name,
        @JsonProperty("backed_up") boolean backedUp,
        @JsonProperty("created_at") String createdAt,
        @JsonProperty("last_used_at") String lastUsedAt) {
}
