package app.foxlogin;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.List;

/** A Fox Login application (tenant project), as returned by the management API. */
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
        @JsonProperty("created_at") String createdAt) {
}
