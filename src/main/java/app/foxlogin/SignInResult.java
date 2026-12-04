package app.foxlogin;

/**
 * Result of a sign-in step ({@code signIn}, {@code verifySignUp}, {@code signInWithCode},
 * {@code signInWithSms}, {@code confirmPasswordReset}, Google): either the user signed in
 * directly, or a second factor is needed to finish. Nothing is stored until the sign-in finishes.
 *
 * <ul>
 *   <li>{@link SignedIn}: done.</li>
 *   <li>{@link MfaRequired}: ask for the 6-digit (or recovery) code, then {@code verifyMfa}.</li>
 *   <li>{@link MfaSetupRequired}: the application requires 2FA and this user has none yet: show
 *       the QR from {@code setupTotp(mfaToken)}, then {@code enableTotp(code, mfaToken)} signs in.</li>
 * </ul>
 */
public sealed interface SignInResult {

    record SignedIn(User user) implements SignInResult {
    }

    record MfaRequired(String mfaToken) implements SignInResult {
    }

    record MfaSetupRequired(String mfaToken) implements SignInResult {
    }
}
