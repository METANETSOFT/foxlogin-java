package app.foxlogin;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * A social login provider of an application. Secrets are never returned.
 *
 * @param provider    {@code google}, {@code microsoft}, {@code github} or {@code apple}
 * @param mode        {@code platform} (Fox Login's own app) or {@code custom} (yours)
 * @param secretSet   a client secret or private key is stored
 * @param status      {@code ready} or {@code not_configured}
 * @param redirectUrl the redirect URL to register at the provider (mode {@code custom})
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record SocialProvider(
        String provider,
        boolean enabled,
        String mode,
        @JsonProperty("client_id") String clientId,
        @JsonProperty("secret_set") boolean secretSet,
        @JsonProperty("team_id") String teamId,
        @JsonProperty("key_id") String keyId,
        String status,
        @JsonProperty("redirect_url") String redirectUrl,
        @JsonProperty("shown_name") String shownName) {
}
