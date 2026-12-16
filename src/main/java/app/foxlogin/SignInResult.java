package app.foxlogin;

import java.util.List;
import java.util.Map;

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
 *   <li>{@link Requirements}: the password (or code) was right but the user still owes something
 *       ({@code data_required}: missing fields, {@code verification_required}: an identifier to
 *       verify, {@code mfa_setup_required}). Nothing is stored: use the
 *       {@code requirementsToken} for the profile and identifier calls that meet them, then
 *       {@code completeRequirements(requirementsToken)}.</li>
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

    /**
     * {@code {"status": "requirements", ...}}: the sign-in is restricted until the user meets
     * {@code requirements}. The {@code requirementsToken} is accepted only by the profile calls,
     * the identifier change calls (add / verify) and {@code completeRequirements}; everything else
     * (and every server-side verifier) answers {@code 403 requirements_pending}.
     *
     * @param requirements      {@code data_required}, {@code verification_required},
     *                          {@code mfa_setup_required}
     * @param details           {@code fields} (missing field keys), {@code identifiers} (missing
     *                          identifier kinds), {@code verify} (values to verify)
     * @param requirementsToken the restricted token
     * @param expiresIn         seconds the token lives
     * @param user              the user, when the server sent it
     */
    record Requirements(List<String> requirements, Map<String, Object> details, String requirementsToken,
            long expiresIn, User user) implements SignInResult {
        public static final String DATA_REQUIRED = "data_required";
        public static final String MFA_SETUP_REQUIRED = "mfa_setup_required";
        public static final String VERIFICATION_REQUIRED = "verification_required";

        public Requirements {
            requirements = requirements == null ? List.of() : List.copyOf(requirements);
            details = details == null ? Map.of() : java.util.Collections.unmodifiableMap(new java.util.LinkedHashMap<>(details));
        }

        /** Whether {@code requirement} is owed. */
        public boolean has(String requirement) {
            return requirements.contains(requirement);
        }

        /** {@code details.fields}: the user fields to fill in. */
        public List<Object> fields() {
            return listOf("fields");
        }

        /** {@code details.identifiers}: the identifier kinds to add. */
        public List<Object> identifiers() {
            return listOf("identifiers");
        }

        /** {@code details.verify}: the values to verify ({@code {id, kind, value}} each). */
        public List<Object> verify() {
            return listOf("verify");
        }

        @SuppressWarnings("unchecked")
        private List<Object> listOf(String key) {
            Object v = details.get(key);
            return v instanceof List<?> l ? (List<Object>) l : List.of();
        }
    }
}
