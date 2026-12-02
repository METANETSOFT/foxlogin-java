package app.foxlogin;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

/** A {@link TokenPair} plus the signed-in {@link User}; returned by sign-up verification/sign-in. */
@JsonIgnoreProperties(ignoreUnknown = true)
public record Session(
        User user,
        @JsonProperty("session_id") String sessionId,
        @JsonProperty("access_token") String accessToken,
        @JsonProperty("refresh_token") String refreshToken,
        @JsonProperty("token_type") String tokenType,
        @JsonProperty("expires_in") long expiresIn) {

    public TokenPair toTokenPair() {
        return new TokenPair(sessionId, accessToken, refreshToken, tokenType, expiresIn);
    }
}
