package app.foxlogin;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

import java.util.List;

/** {@code {"mode": "all" | "only_listed", "countries": [...]}} on an {@link Application}. */
@JsonIgnoreProperties(ignoreUnknown = true)
public record CountryRestriction(String mode, List<String> countries) {

    public static CountryRestriction all() {
        return new CountryRestriction("all", List.of());
    }

    public static CountryRestriction onlyListed(List<String> countries) {
        return new CountryRestriction("only_listed", countries);
    }
}
