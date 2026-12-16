package app.foxlogin;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.List;
import java.util.Map;

/**
 * A Fox Login end user. Mirrors {@code types.ts}'s {@code User}.
 *
 * <p>Since flexible sign-in identifiers a user signs in with an email, a phone number or a
 * username, so {@code email} may be {@code null}. {@code phone}, {@code username} and
 * {@code identifiers} are the primary values and the full list; {@code frozen} and
 * {@code identifierChange} come with the Management API's user.
 *
 * @param phone            the primary phone number (E.164), or {@code null}
 * @param phoneVerified    whether the primary phone number is verified
 * @param username         the primary username, or {@code null}
 * @param identifiers      every identifier of the user, or {@code null} when the answer has none
 * @param frozen           whether identifier changes are frozen (a dispute), or {@code null}
 * @param identifierChange a pending identifier change (summary, as the server sends it), or {@code null}
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record User(
        String id,
        String region,
        String email,
        @JsonProperty("email_verified") boolean emailVerified,
        String name,
        String country,
        String status,
        Map<String, LabelValue> labels,
        @JsonProperty("created_at") String createdAt,
        @JsonProperty("last_sign_in_at") String lastSignInAt,
        /** Values of the application's user fields (custom fields…), or {@code null}. */
        Map<String, Object> profile,
        String phone,
        @JsonProperty("phone_verified") boolean phoneVerified,
        String username,
        List<Identifier> identifiers,
        Boolean frozen,
        @JsonProperty("identifier_change") Map<String, Object> identifierChange) {

    /** A user without profile values (the shape before 0.4.0). */
    public User(String id, String region, String email, boolean emailVerified, String name, String country,
                String status, Map<String, LabelValue> labels, String createdAt, String lastSignInAt) {
        this(id, region, email, emailVerified, name, country, status, labels, createdAt, lastSignInAt, null);
    }

    /** A user without identifiers (the shape before flexible sign-in identifiers). */
    public User(String id, String region, String email, boolean emailVerified, String name, String country,
                String status, Map<String, LabelValue> labels, String createdAt, String lastSignInAt,
                Map<String, Object> profile) {
        this(id, region, email, emailVerified, name, country, status, labels, createdAt, lastSignInAt, profile,
                null, false, null, null, null, null);
    }

    /** Whether identifier changes are frozen (a dispute is open). */
    public boolean isFrozen() {
        return Boolean.TRUE.equals(frozen);
    }
}
