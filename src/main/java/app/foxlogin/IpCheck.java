package app.foxlogin;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * Answer of {@link FoxLoginClient#checkIp()}: the visitor's IP country ({@code null} when
 * unknown) and whether the application lets them sign up / sign in from there.
 * {@code ipCheck} is whether the application has the IP check on.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record IpCheck(
        String country,
        @JsonProperty("sign_up_allowed") boolean signUpAllowed,
        @JsonProperty("sign_in_allowed") boolean signInAllowed,
        @JsonProperty("ip_check") boolean ipCheck) {
}
