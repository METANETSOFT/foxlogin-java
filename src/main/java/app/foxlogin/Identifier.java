package app.foxlogin;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * One sign-in identifier of a user (an email address, a phone number in E.164 or a username), as
 * the {@code identifiers} list of a {@link User} or {@code GET /v1/client/identifiers} returns it.
 *
 * @param id         {@code idn_…}
 * @param kind       {@code email}, {@code phone} or {@code username}
 * @param value      the value as the user gave it (phone: E.164)
 * @param verified   whether the value was proven with a code (a username needs no proof)
 * @param verifiedAt when it was proven (RFC 3339), or {@code null}
 * @param primary    whether it is the user's primary value of its kind
 * @param source     {@code user}, {@code owner}, {@code social}, {@code import} or {@code guest}
 * @param state      {@code active}, {@code pending} (given at sign-up, held 24 hours) or
 *                   {@code quarantined}
 * @param createdAt  RFC 3339, or {@code null}
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record Identifier(
        String id,
        String kind,
        String value,
        boolean verified,
        @JsonProperty("verified_at") String verifiedAt,
        boolean primary,
        String source,
        String state,
        @JsonProperty("created_at") String createdAt) {

    public static final String EMAIL = "email";
    public static final String PHONE = "phone";
    public static final String USERNAME = "username";
}
