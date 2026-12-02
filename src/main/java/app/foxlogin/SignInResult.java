package app.foxlogin;

/**
 * Result of a sign-in step ({@code signIn}, {@code verifySignUp}, {@code signInWithCode},
 * {@code confirmPasswordReset}): either the user signed in directly, or a second factor
 * ({@code verifyMfa}) is required to finish. Nothing is stored for {@link MfaRequired}.
 */
public sealed interface SignInResult {

    record SignedIn(User user) implements SignInResult {
    }

    record MfaRequired(String mfaToken) implements SignInResult {
    }
}
