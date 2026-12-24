package app.foxlogin;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

/**
 * {@code {"status": ...}}: the answer of calls that only report a state, such as
 * {@code verification_sent} ({@link FoxLoginClient#startSignUp}), {@code code_valid}
 * ({@link FoxLoginClient#checkSignUpCode}), {@code valid}
 * ({@link FoxLoginClient#checkPasswordResetLink}), {@code link_sent}
 * ({@link FoxLoginClient#sendMagicLink(String, String)}) or {@code code_sent}.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record StatusResult(String status) {
}
