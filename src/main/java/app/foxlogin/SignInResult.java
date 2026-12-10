package app.foxlogin;

import java.util.List;

/**
 * Result of a sign-in step ({@code signIn}, {@code completeSignUp}, {@code signInWithCode},
 * {@code signInWithSms}, {@code confirmPasswordReset}, a provider, a magic link, a passkey, an
 * invitation or a hosted page): either the user signed in directly, or a second factor is needed
 * to finish. Nothing is stored until the sign-in finishes.
 *
 * <ul>
 *   <li>{@link SignedIn}: done.</li>
 *   <li>{@link MfaRequired}: ask for a second factor, one of {@code factors()} ({@code totp},
 *       {@code sms}, {@code passkey}), then {@code verifyMfa} (or {@code sendMfaSmsCode} first
 *       for SMS, or {@code startPasskeyMfa} for a passkey).</li>
 *   <li>{@link MfaSetupRequired}: the application requires 2FA and this user has none yet: set up
 *       one of {@code factors()} with the {@code mfaToken} ({@code setupTotp(mfaToken)} and
 *       {@code enableTotp(code, mfaToken)}, or {@code setupSmsMfa} and {@code enableSmsMfa}),
 *       which signs in.</li>
 * </ul>
 */
public sealed interface SignInResult {

    record SignedIn(User user) implements SignInResult {
    }

    /** @param factors the second factors the user has; empty from older servers (then TOTP) */
    record MfaRequired(String mfaToken, List<String> factors) implements SignInResult {
        public MfaRequired {
            factors = factors == null ? List.of() : List.copyOf(factors);
        }

        /** Without factors (the shape before 0.10.0). */
        public MfaRequired(String mfaToken) {
            this(mfaToken, List.of());
        }
    }

    /** @param factors the factors the user may set up; empty from older servers (then TOTP) */
    record MfaSetupRequired(String mfaToken, List<String> factors) implements SignInResult {
        public MfaSetupRequired {
            factors = factors == null ? List.of() : List.copyOf(factors);
        }

        /** Without factors (the shape before 0.10.0). */
        public MfaSetupRequired(String mfaToken) {
            this(mfaToken, List.of());
        }
    }
}
