package app.foxlogin;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

import java.util.List;
import java.util.Map;

/** The answer of {@link FoxLoginAdmin.Invitations#bulk}: one item per address. */
@JsonIgnoreProperties(ignoreUnknown = true)
public record BulkInvitationsResult(List<Item> data, int created, int failed) {
    public BulkInvitationsResult {
        data = data == null ? List.of() : List.copyOf(data);
    }

    /** {@code status} is {@code created} (with {@code invitation}) or {@code failed} (with {@code error}). */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record Item(String email, String status, UserInvitation invitation, Error error) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record Error(String code, String message, Map<String, Object> details) {
    }
}
