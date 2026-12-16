package app.foxlogin;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.List;

/**
 * The facts of the fresh access token from {@link FoxLoginClient#stepUp(String, String)}: when
 * the user authenticated (Unix seconds), how, and whether a second factor was used.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record StepUpResult(@JsonProperty("auth_time") long authTime, List<String> amr, boolean mfa) {
    public StepUpResult {
        amr = amr == null ? List.of() : List.copyOf(amr);
    }
}
