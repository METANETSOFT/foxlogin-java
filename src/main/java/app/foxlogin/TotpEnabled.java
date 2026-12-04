package app.foxlogin;

import java.util.List;

/**
 * Answer of {@link FoxLoginClient#enableTotp(String)}: the one-time recovery codes (empty when
 * the application turned them off; show them once) and, when enabled with an {@code mfaToken}
 * during a sign-in, the now signed-in user ({@code null} otherwise).
 */
public record TotpEnabled(List<String> recoveryCodes, User user) {
    public TotpEnabled {
        recoveryCodes = recoveryCodes == null ? List.of() : List.copyOf(recoveryCodes);
    }
}
