package app.foxlogin;

/**
 * The answer of {@link FoxLoginClient#enableSmsMfa(String, String)}: the phone number and, when
 * SMS two-factor was set up during a sign-in, the now signed-in user ({@code null} otherwise).
 */
public record SmsMfaEnabled(String phone, User user) {
}
