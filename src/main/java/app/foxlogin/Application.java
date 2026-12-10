package app.foxlogin;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.List;

/**
 * A Fox Login application (tenant project), as returned by the management API.
 *
 * @param tokenAlg the algorithm the application's session tokens are signed with:
 *                 {@code EdDSA} or {@code ML-DSA-44} ({@code null} from older servers). Pass it
 *                 to {@link VerifyOptions.Builder#algorithm(String)} so a token signed with the
 *                 other algorithm is refused.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record Application(
        String id,
        String name,
        String region,
        @JsonProperty("multi_region") boolean multiRegion,
        String block,
        String sector,
        @JsonProperty("user_countries") List<String> userCountries,
        @JsonProperty("country_restriction") CountryRestriction countryRestriction,
        @JsonProperty("publishable_key") String publishableKey,
        @JsonProperty("created_at") String createdAt,
        @JsonProperty("token_alg") String tokenAlg) {

    /** An application without {@code tokenAlg} (the shape before 0.10.0). */
    public Application(String id, String name, String region, boolean multiRegion, String block, String sector,
            List<String> userCountries, CountryRestriction countryRestriction, String publishableKey,
            String createdAt) {
        this(id, name, region, multiRegion, block, sector, userCountries, countryRestriction, publishableKey,
                createdAt, null);
    }
}
