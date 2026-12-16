package app.foxlogin;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.List;

/**
 * An identifier change in progress ({@code POST /v1/client/identifiers/changes}): the steps to
 * finish, in order. {@code factor}: a strong factor ({@code totp}, {@code passkey} or a recovery
 * code; SMS and email codes never count); {@code new_code}: the code sent to the new value once
 * the factor is done, given to {@code confirmIdentifierChange}. Adding or changing an email or
 * phone runs {@code factor} then {@code new_code}; deleting any kind, or adding or changing a
 * username, runs {@code factor} only. No code goes to the old value: the strong factor proves the
 * account. The first email or phone of an account with no verified channel (or a kind the app
 * requires and the account lacks) needs only {@code new_code}.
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

    /**
     * Legacy step: only changes started before 2026-12-15 carry an {@code old_code} step (a code
     * sent to the old value); the server no longer creates it.
     */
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
