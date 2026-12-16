package app.foxlogin;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.List;

/**
 * The answer of {@link FoxLoginAdmin.Users#batch}: the users found, the ids that belong to no
 * user of the application ({@code notFound}), and the regions that could not be asked
 * ({@code partial} is true then).
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record UserBatch(
        List<User> data,
        @JsonProperty("not_found") List<String> notFound,
        @JsonProperty("regions_unavailable") List<String> regionsUnavailable,
        boolean partial) {
    public UserBatch {
        data = data == null ? List.of() : List.copyOf(data);
        notFound = notFound == null ? List.of() : List.copyOf(notFound);
        regionsUnavailable = regionsUnavailable == null ? List.of() : List.copyOf(regionsUnavailable);
    }
}
