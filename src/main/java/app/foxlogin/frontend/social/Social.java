package app.foxlogin.frontend.social;

import app.foxlogin.FoxLoginException;
import app.foxlogin.FrontendEngine;
import app.foxlogin.GoogleRedirectResult;
import app.foxlogin.SignInResult;
import app.foxlogin.frontend.FoxLoginFrontend;
import app.foxlogin.frontend.hosted.Hosted;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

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
 *
 * <p>{@code state} and PKCE (S256) are mandatory. Without a {@code codeChallenge} the SDK makes
 * both (or takes your {@code state}) and keeps them 15 minutes in the client's session storage;
 * {@link #handleRedirect} checks them. A web backend that serves several visitors keeps them per
 * visitor instead: make the pair with {@link Hosted#createPkce()}, pass {@code state} and
 * {@code codeChallenge} to the URL, then {@code expectedState} and {@code codeVerifier} on return.
 */
public final class Social {

    private static final List<String> SOCIAL_PROVIDERS = List.of("google", "microsoft", "github", "apple");

    private static final long LIFE_MILLIS = 15 * 60_000L;
    private static final String STORED_AS = "social";
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private Social() {
    }

    /**
     * The URL that starts Google sign-in; redirect the browser to it. {@code redirectUri} must be
     * one of the application's redirect URLs.
     *
     * @param state   returned unchanged on the redirect URI ({@code null}: the SDK makes one)
     * @param country used when Google sign-in creates a new user ({@code null} to leave out)
     */
    public static String googleSignInUrl(FoxLoginFrontend fox, String redirectUri, String state, String country) {
        return googleSignInUrl(fox, redirectUri, state, country, null);
    }

    /**
     * The same for an application that keeps the PKCE verifier itself: sends {@code state}
     * (required then) and {@code codeChallenge} and stores nothing. {@code null} lets the SDK make
     * and keep them.
     */
    public static String googleSignInUrl(FoxLoginFrontend fox, String redirectUri, String state, String country,
            String codeChallenge) {
        FrontendEngine e = fox.engine();
        StringBuilder url = new StringBuilder(e.entryHost()).append(e.op("oauth.google.start").path())
                .append("?publishable_key=").append(FrontendEngine.encode(e.publishableKey()))
                .append("&redirect_uri=").append(FrontendEngine.encode(redirectUri));
        Start pair = startPair(e, state, codeChallenge);
        url.append("&state=").append(FrontendEngine.encode(pair.state()))
                .append("&code_challenge=").append(FrontendEngine.encode(pair.challenge()))
                .append("&code_challenge_method=S256");
        if (country != null && !country.isEmpty()) {
            url.append("&country=").append(FrontendEngine.encode(country));
        }
        return url.toString();
    }

    /** {@link #googleSignInUrl(FoxLoginFrontend, String, String, String)} with the SDK's state and no country. */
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
        return oauthSignInUrl(fox, provider, redirectUri, state, country, null);
    }

    /** The same for an application that keeps the PKCE verifier itself. */
    public static String oauthSignInUrl(FoxLoginFrontend fox, String provider, String redirectUri, String state,
            String country, String codeChallenge) {
        if (!SOCIAL_PROVIDERS.contains(provider)) {
            throw new FoxLoginException(0, "invalid_provider", "Provider must be one of: google, microsoft, github, apple.",
                    false, null, null, Map.of("field", "provider"));
        }
        FrontendEngine e = fox.engine();
        List<String[]> query = new ArrayList<>();
        query.add(new String[] {"publishable_key", e.publishableKey()});
        query.add(new String[] {"redirect_uri", redirectUri});
        Start pair = startPair(e, state, codeChallenge);
        query.add(new String[] {"state", pair.state()});
        query.add(new String[] {"code_challenge", pair.challenge()});
        query.add(new String[] {"code_challenge_method", "S256"});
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
        return exchangeGoogleCode(fox, code, region, null);
    }

    /**
     * The same with the PKCE verifier the application kept ({@code null} uses the SDK's, which is
     * removed when the call succeeds).
     */
    public static SignInResult exchangeGoogleCode(FoxLoginFrontend fox, String code, String region,
            String codeVerifier) {
        FrontendEngine e = fox.engine();
        Kept kept = given(codeVerifier) ? null : kept(e);
        String verifier = kept != null ? kept.verifier() : codeVerifier;
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("code", code);
        if (given(verifier)) {
            body.put("code_verifier", verifier);
        }
        String host = e.hostOfOrEntry(region);
        SignInResult result = e.completeSignIn(e.op("client.oauth.token"), body, host);
        if (kept != null) {
            synchronized (e) {
                // Only the pair that was used: a sign-in started meanwhile keeps its own.
                if (kept.equals(kept(e))) {
                    e.storeValue(STORED_AS, null);
                }
            }
        }
        return result;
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

    /** {@link #handleRedirect(FoxLoginFrontend, String, String)} with the state the SDK kept. */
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
     * @param expectedState the {@code state} the URL was built with ({@code null}: the one the SDK
     *                      kept). A different one, or none to compare with, throws
     *                      {@code invalid_state}.
     */
    public static GoogleRedirectResult handleRedirect(FoxLoginFrontend fox, String url, String expectedState) {
        return handleRedirect(fox, url, expectedState, null);
    }

    /** The same with the PKCE verifier the application kept ({@code null} uses the SDK's). */
    public static GoogleRedirectResult handleRedirect(FoxLoginFrontend fox, String url, String expectedState,
            String codeVerifier) {
        Map<String, String> q = FrontendEngine.queryParams(url);
        if (!q.containsKey("fox_code") && !q.containsKey("fox_status") && !q.containsKey("fox_error")) {
            return null;
        }
        Kept kept = given(expectedState) ? null : kept(fox.engine());
        String expected = kept != null ? kept.state() : expectedState;
        if (given(expected) && !expected.equals(q.get("state"))) {
            throw invalidState();
        }
        String err = q.get("fox_error");
        // A provider's own error is reported as it is; nothing else passes without a state.
        if (!given(expected) && !given(err)) {
            throw invalidState();
        }
        if (given(err)) {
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
        return new GoogleRedirectResult.Completed(exchangeGoogleCode(fox, q.get("fox_code"), q.get("fox_region"), codeVerifier));
    }

    private record Start(String state, String challenge) {
    }

    private record Kept(String state, String verifier, long at) {
    }

    private static boolean given(String value) {
        return value != null && !value.isEmpty();
    }

    private static FoxLoginException invalidState() {
        return new FoxLoginException(400, "invalid_state", "The sign-in did not start in this browser. Start again.",
                false, null, null, null);
    }

    /**
     * The state and challenge to send. Without {@code codeChallenge} a live pair is reused, so one
     * URL per provider button stays valid.
     */
    private static Start startPair(FrontendEngine e, String state, String codeChallenge) {
        if (given(codeChallenge)) {
            if (!given(state)) {
                throw new FoxLoginException(0, "invalid_state", "Pass state together with codeChallenge.",
                        false, null, null, null);
            }
            return new Start(state, codeChallenge);
        }
        synchronized (e) {
            Kept live = kept(e);
            String sent = given(state) ? state : live != null ? live.state() : Hosted.createPkce().codeVerifier();
            String verifier = live != null ? live.verifier() : Hosted.createPkce().codeVerifier();
            Map<String, Object> value = new LinkedHashMap<>();
            value.put("s", sent);
            value.put("v", verifier);
            value.put("at", System.currentTimeMillis());
            try {
                e.storeValue(STORED_AS, MAPPER.writeValueAsString(value));
            } catch (JsonProcessingException ex) {
                throw new IllegalStateException(ex);
            }
            return new Start(sent, FrontendEngine.s256(verifier));
        }
    }

    /** The social sign-in started in the last 15 minutes; {@code null} when none is. */
    private static Kept kept(FrontendEngine e) {
        String raw = e.storedValue(STORED_AS);
        if (!given(raw)) {
            return null;
        }
        JsonNode node;
        try {
            node = MAPPER.readTree(raw);
        } catch (JsonProcessingException ex) {
            return null;
        }
        String state = node.path("s").asText("");
        String verifier = node.path("v").asText("");
        long at = node.path("at").asLong(0);
        boolean live = given(state) && given(verifier) && System.currentTimeMillis() - at < LIFE_MILLIS;
        return live ? new Kept(state, verifier, at) : null;
    }
}
