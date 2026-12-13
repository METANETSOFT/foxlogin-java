package app.foxlogin;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * {@code POST /v1/links/verify}: a Fox Login link token (magic link, password reset,
 * verification, invitation) still points at the same user and value. A stale link is a
 * {@link FoxLoginException} {@code 410 link_stale}, so {@code valid} is {@code true} here.
 *
 * @param identifier the identifier the link is bound to, as the server sends it
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record LinkVerification(boolean valid, @JsonProperty("user_id") String userId, Object identifier) {
}
