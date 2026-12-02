package app.foxlogin;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.Map;

/** A Fox Login end user. Mirrors {@code types.ts}'s {@code User}. */
@JsonIgnoreProperties(ignoreUnknown = true)
public record User(
        String id,
        String region,
        String email,
        @JsonProperty("email_verified") boolean emailVerified,
        String name,
        String country,
        String status,
        Map<String, String> labels,
        @JsonProperty("created_at") String createdAt,
        @JsonProperty("last_sign_in_at") String lastSignInAt) {
}
