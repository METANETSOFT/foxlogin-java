package app.foxlogin;

/**
 * The answer of a flexible-identifier sign-up: either a code was sent ({@code status}
 * {@code verification_sent}, {@code channel} {@code email} or {@code phone}; finish with
 * {@code verifySignUp}), or (a username-only sign-up) the sign-in result right away.
 *
 * @param status  {@code verification_sent}, or {@code signed_in} when {@code signIn} is set
 * @param channel where the code went ({@code email} or {@code phone}), or {@code null}
 * @param signIn  the sign-in result of an immediate sign-up, or {@code null}
 */
public record SignUpOutcome(String status, String channel, SignInResult signIn) {

    /** Whether a code was sent (finish with {@code verifySignUp}). */
    public boolean verificationSent() {
        return "verification_sent".equals(status);
    }
}
