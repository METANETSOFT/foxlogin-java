package app.foxlogin;

/**
 * A PKCE pair for the hosted pages, from {@link FoxLoginClient#createPkce()}: keep
 * {@code codeVerifier} (for example in the visitor's server-side session) until the return, and
 * put {@code codeChallenge} in {@link FoxLoginClient#hostedSignInUrl}.
 */
public record Pkce(String codeVerifier, String codeChallenge) {
    @Override
    public String toString() {
        return "Pkce{codeChallenge=" + codeChallenge + "}";
    }
}
