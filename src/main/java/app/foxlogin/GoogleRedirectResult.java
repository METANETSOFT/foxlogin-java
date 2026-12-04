package app.foxlogin;

import java.util.List;

/**
 * What {@link FoxLoginClient#handleRedirect(String, String)} found on the Google redirect URI.
 *
 * <ul>
 *   <li>{@link Completed}: the code was exchanged; {@code result()} is {@code SignedIn},
 *       {@code MfaRequired} or {@code MfaSetupRequired}, as from {@code signIn}.</li>
 *   <li>{@link CountryRequired}: a new user; ask the country, then
 *       {@code completeGoogleSignUp(ticket, country)}.</li>
 *   <li>{@link ProfileRequired}: a new user and the application requires fields Google does not
 *       give ({@code fields}, e.g. {@code ["username"]}); ask for them (and the country when
 *       {@code country} is {@code null}), then {@code completeGoogleSignUp(ticket, country, profile)}.</li>
 * </ul>
 */
public sealed interface GoogleRedirectResult {

    record Completed(SignInResult result) implements GoogleRedirectResult {
    }

    record CountryRequired(String ticket) implements GoogleRedirectResult {
    }

    record ProfileRequired(String ticket, List<String> fields, String country) implements GoogleRedirectResult {
        public ProfileRequired {
            fields = fields == null ? List.of() : List.copyOf(fields);
        }
    }
}
