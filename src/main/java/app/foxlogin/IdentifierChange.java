package app.foxlogin;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.List;

/**
 * An identifier change in progress ({@code POST /v1/client/identifiers/changes}): the steps to
 * finish, in order. {@code old_code}: a code sent to the value being changed (or a verified
 * channel); {@code factor}: a strong factor ({@code totp}, {@code passkey} or a recovery code;
 * SMS and email codes never count); {@code new_code}: the code sent to the new value, given to
 * {@code confirmIdentifierChange}.
 *
 * @param id        {@code idc_…}
 * @param action    {@code add}, {@code change} or {@code delete}
 * @param kind      {@code email}, {@code phone} or {@code username}
 * @param steps     the steps and whether each is done
 * @param factors   the strong factors the user may use for the {@code factor} step
 * @param expiresAt RFC 3339
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record IdentifierChange(String id, String action, String kind, List<Step> steps, List<String> factors,
        @JsonProperty("expires_at") String expiresAt) {

    public static final String STEP_OLD_CODE = "old_code";
    public static final String STEP_FACTOR = "factor";
    public static final String STEP_NEW_CODE = "new_code";

    public IdentifierChange {
        steps = steps == null ? List.of() : List.copyOf(steps);
        factors = factors == null ? List.of() : List.copyOf(factors);
    }

    /** The first step not done yet, or {@code null}. */
    public String nextStep() {
        return steps.stream().filter(s -> !s.done()).map(Step::step).findFirst().orElse(null);
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record Step(String step, boolean done) {
    }
}
