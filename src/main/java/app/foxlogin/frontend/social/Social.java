package app.foxlogin.frontend.social;

import app.foxlogin.FoxLoginException;
import app.foxlogin.FrontendEngine;
import app.foxlogin.GoogleRedirectResult;
import app.foxlogin.SignInResult;
import app.foxlogin.frontend.FoxLoginFrontend;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Sign-in with Google, Microsoft, GitHub and Apple, and the page the browser returns to. Static
 * functions that take the {@link FoxLoginFrontend} first:
 *
 * <pre>{@code
 * import static app.foxlogin.frontend.social.Social.*;
 *
 * String url = oauthSignInUrl(fox, "github", "https://your.app/cb", state, null);
 * // on https://your.app/cb:
 * GoogleRedirectResult r = handleRedirect(fox, fullUrl, state);
 * }</pre>
 *
 * <p>{@link #handleRedirect} handles social returns only; magic links have
 * {@code app.foxlogin.frontend.magiclink.MagicLink.handleMagicLinkRedirect}
 * ({@code FoxLoginClient.handleRedirect} does both).
 */
public final class Social {

    private static final List<String> SOCIAL_PROVIDERS = List.of("google", "microsoft", "github", "apple");

    private Social() {
    }

    /**
     * The URL that starts Google sign-in; redirect the browser to it. {@code redirectUri} must be
     * one of the application's redirect URLs.
     *
     * @param state   returned unchanged on the redirect URI ({@code null} to leave out)
     * @param country used when Google sign-in creates a new user ({@code null} to leave out)
     */
    public static String googleSignInUrl(FoxLoginFrontend fox, String redirectUri, String state, String country) {
        FrontendEngine e = fox.engine();
        StringBuilder url = new StringBuilder(e.entryHost()).append(e.op("oauth.google.start").path())
                .append("?publishable_key=").append(FrontendEngine.encode(e.publishableKey()))
                .append("&redirect_uri=").append(FrontendEngine.encode(redirectUri));
        if (state != null && !state.isEmpty()) {
            url.append("&state=").append(FrontendEngine.encode(state));
        }
        if (country != null && !country.isEmpty()) {
            url.append("&country=").append(FrontendEngine.encode(country));
        }
        return url.toString();
    }

    /** {@link #googleSignInUrl(FoxLoginFrontend, String, String, String)} without state and country. */
    public static String googleSignInUrl(FoxLoginFrontend fox, String redirectUri) {
        return googleSignInUrl(fox, redirectUri, null, null);
    }

    /**
     * The URL that starts sign-in with {@code provider} ({@code google}, {@code microsoft},
     * {@code github} or {@code apple}). Any other provider throws {@code invalid_provider}
     * (status 0).
     */
    public static String oauthSignInUrl(FoxLoginFrontend fox, String provider, String redirectUri, String state,
            String country) {
        if (!SOCIAL_PROVIDERS.contains(provider)) {
            throw new FoxLoginException(0, "invalid_provider", "Provider must be one of: google, microsoft, github, apple.",
                    false, null, null, Map.of("field", "provider"));
        }
        FrontendEngine e = fox.engine();
        List<String[]> query = new ArrayList<>();
        query.add(new String[] {"publishable_key", e.publishableKey()});
        query.add(new String[] {"redirect_uri", redirectUri});
        if (state != null && !state.isEmpty()) {
            query.add(new String[] {"state", state});
        }
        if (country != null && !country.isEmpty()) {
            query.add(new String[] {"country", country});
        }
        return FrontendEngine.url(e.entryHost() + e.op("oauth.start", Map.of("provider", provider)).path(), query);
    }

    /** Exchanges the {@code fox_code} of the return for a session (entry host). */
    public static SignInResult exchangeGoogleCode(FoxLoginFrontend fox, String code) {
        return exchangeGoogleCode(fox, code, null);
    }

    /** Exchanges {@code fox_code} at the region that issued it ({@code fox_region}; {@code null} = entry host). */
    public static SignInResult exchangeGoogleCode(FoxLoginFrontend fox, String code, String region) {
        FrontendEngine e = fox.engine();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("code", code);
        String host = e.hostOfOrEntry(region);
        return e.completeSignIn(e.op("client.oauth.token"), body, host);
    }

    /** New social-sign-in user: creates the account in the chosen country and signs in. */
    public static SignInResult completeGoogleSignUp(FoxLoginFrontend fox, String ticket, String country) {
        return completeGoogleSignUp(fox, ticket, country, null);
    }

    /**
     * New social-sign-in user: creates the account and signs in. {@code country} is needed unless
     * the redirect carried one; {@code profile} holds the required fields of
     * {@link GoogleRedirectResult.ProfileRequired}.
     */
    public static SignInResult completeGoogleSignUp(FoxLoginFrontend fox, String ticket, String country,
            Map<String, Object> profile) {
        FrontendEngine.checkProfilePhone(profile);
        FrontendEngine e = fox.engine();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("ticket", ticket);
        if (country != null) {
            body.put("country", country);
        }
        if (profile != null) {
            body.put("profile", profile);
        }
        return e.completeSignIn(e.op("client.oauth.complete"), body, e.entryHost());
    }

    /** {@link #handleRedirect(FoxLoginFrontend, String, String)} without a state check. */
    public static GoogleRedirectResult handleRedirect(FoxLoginFrontend fox, String url) {
        return handleRedirect(fox, url, null);
    }

    /**
     * Call with the full URL a social sign-in (Google, Microsoft, GitHub, Apple) returned to.
     * Returns {@code null} when the URL is not a social return (a magic link included: see
     * {@code MagicLink.handleMagicLinkRedirect}); otherwise exchanges {@code fox_code} at the
     * user's region, or, for a new user, returns {@link GoogleRedirectResult.CountryRequired} /
     * {@link GoogleRedirectResult.ProfileRequired}. Throws with the code of {@code fox_error}.
     *
     * @param expectedState the {@code state} the URL was built with; a different one throws
     *                      {@code invalid_state}. {@code null} skips the check.
     */
    public static GoogleRedirectResult handleRedirect(FoxLoginFrontend fox, String url, String expectedState) {
        Map<String, String> q = FrontendEngine.queryParams(url);
        if (!q.containsKey("fox_code") && !q.containsKey("fox_status") && !q.containsKey("fox_error")) {
            return null;
        }
        if (expectedState != null && !expectedState.isEmpty() && !expectedState.equals(q.get("state"))) {
            throw new FoxLoginException(400, "invalid_state", "The sign-in did not start in this browser. Start again.",
                    false, null, null, null);
        }
        String err = q.get("fox_error");
        if (err != null && !err.isEmpty()) {
            throw new FoxLoginException(400, err, "The sign-in did not finish (" + err + ").",
                    !"access_denied".equals(err) && !"email_not_verified".equals(err), null, null, null);
        }
        String status = q.get("fox_status");
        String ticket = q.getOrDefault("fox_ticket", "");
        if ("country_required".equals(status)) {
            return new GoogleRedirectResult.CountryRequired(ticket);
        }
        if ("profile_required".equals(status)) {
            List<String> fields = new ArrayList<>();
            for (String f : q.getOrDefault("fox_fields", "").split(",")) {
                if (!f.isEmpty()) {
                    fields.add(f);
                }
            }
            return new GoogleRedirectResult.ProfileRequired(ticket, fields, q.get("fox_country"));
        }
        // The code was issued by the user's region (`fox_region`), which may not be the entry one.
        return new GoogleRedirectResult.Completed(exchangeGoogleCode(fox, q.get("fox_code"), q.get("fox_region")));
    }
}
