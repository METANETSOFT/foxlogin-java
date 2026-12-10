package app.foxlogin;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.List;
import java.util.Map;

/**
 * A page of {@link FoxLoginAdmin.Invitations#list}, newest first. Pass {@code nextCursor} as the
 * cursor for the next page ({@code null} on the last page); {@code counts} holds the number of
 * invitations per status.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record InvitationList(
        List<UserInvitation> data,
        @JsonProperty("next_cursor") String nextCursor,
        boolean partial,
        @JsonProperty("regions_unavailable") List<String> regionsUnavailable,
        Map<String, Integer> counts) {
    public InvitationList {
        data = data == null ? List.of() : List.copyOf(data);
        regionsUnavailable = regionsUnavailable == null ? List.of() : List.copyOf(regionsUnavailable);
        counts = counts == null ? Map.of() : Map.copyOf(counts);
    }
}
