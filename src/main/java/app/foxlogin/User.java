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
        Map<String, LabelValue> labels,
        @JsonProperty("created_at") String createdAt,
        @JsonProperty("last_sign_in_at") String lastSignInAt,
        /** Values of the application's user fields (username, phone, custom fields…), or {@code null}. */
        Map<String, Object> profile) {

    /** A user without profile values (the shape before 0.4.0). */
    public User(String id, String region, String email, boolean emailVerified, String name, String country,
                String status, Map<String, LabelValue> labels, String createdAt, String lastSignInAt) {
        this(id, region, email, emailVerified, name, country, status, labels, createdAt, lastSignInAt, null);
    }
}
