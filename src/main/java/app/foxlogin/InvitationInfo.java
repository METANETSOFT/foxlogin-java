package app.foxlogin;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.Map;

/**
 * What an invited person sees before accepting, from {@link FoxLoginClient#lookupInvitation}.
 *
 * @param status     {@code pending} (the only status that can be accepted)
 * @param password   whether accepting takes a password
 * @param userFields the application's user fields, to show the right form
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record InvitationInfo(
        String status,
        App application,
        String email,
        String country,
        String name,
        Map<String, Object> profile,
        @JsonProperty("inviter_name") String inviterName,
        Map<String, LabelValue> labels,
        @JsonProperty("redirect_url") String redirectUrl,
        @JsonProperty("expires_at") String expiresAt,
        Password password,
        @JsonProperty("user_fields") AppConfig.UserFields userFields) {

    /** The application an invitation is for. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record App(String id, String name) {
    }

    /** {@code allowed}: password sign-in is on; {@code required}: the account needs one. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record Password(boolean allowed, boolean required) {
    }
}
