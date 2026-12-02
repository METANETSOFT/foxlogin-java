package app.foxlogin;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

/** {@code {"status": "code_sent"}}, returned by {@code sendSignInCode} and {@code startPasswordReset}. */
@JsonIgnoreProperties(ignoreUnknown = true)
public record CodeSentResult(String status) {
}
