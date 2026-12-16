package app.foxlogin;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.Map;

/**
 * An invitation for a person to become a user of an application.
 *
 * @param status {@code pending}, {@code accepted}, {@code revoked} or {@code expired}
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record UserInvitation(
        String id,
        String region,
        String email,
        String country,
        String name,
        Map<String, LabelValue> labels,
        Map<String, Object> profile,
        @JsonProperty("redirect_url") String redirectUrl,
        @JsonProperty("inviter_name") String inviterName,
        @JsonProperty("invited_by") String invitedBy,
        String status,
        @JsonProperty("created_at") String createdAt,
        @JsonProperty("expires_at") String expiresAt,
        @JsonProperty("sent_at") String sentAt,
        @JsonProperty("send_count") int sendCount,
        @JsonProperty("accepted_at") String acceptedAt,
        @JsonProperty("revoked_at") String revokedAt,
        @JsonProperty("user_id") String userId) {
}
