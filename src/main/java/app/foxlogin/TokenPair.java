package app.foxlogin;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

/** {@code session_id}, {@code access_token}, {@code refresh_token}, token type and lifetime. */
@JsonIgnoreProperties(ignoreUnknown = true)
public record TokenPair(
        @JsonProperty("session_id") String sessionId,
        @JsonProperty("access_token") String accessToken,
        @JsonProperty("refresh_token") String refreshToken,
        @JsonProperty("token_type") String tokenType,
        @JsonProperty("expires_in") long expiresIn) {
}
