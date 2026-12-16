package app.foxlogin.frontend.hosted;

import app.foxlogin.FoxLoginException;
import app.foxlogin.FrontendEngine;
import app.foxlogin.Pkce;
import app.foxlogin.SignInResult;
import app.foxlogin.frontend.FoxLoginFrontend;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The sign-in pages Fox Login hosts for the application (with PKCE). Static functions that take the
 * {@link FoxLoginFrontend} first ({@code import static app.foxlogin.frontend.hosted.Hosted.*;}).
 */
public final class Hosted {

    private static final List<String> HOSTED_PAGES = List.of("sign-in", "sign-up", "reset-password");
    private static final SecureRandom RANDOM = new SecureRandom();

    private Hosted() {
    }

    /** A random PKCE code verifier (43 characters) and its S256 challenge. */
    public static Pkce createPkce() {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        Base64.Encoder b64 = Base64.getUrlEncoder().withoutPadding();
        String verifier = b64.encodeToString(bytes);
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII));
            return new Pkce(verifier, b64.encodeToString(digest));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is not available", e);
        }
    }

    /**
     * The URL of a hosted page; redirect the browser to it. {@code page} is {@code sign-in}
     * ({@code null} too), {@code sign-up} or {@code reset-password}; {@code locale} {@code en},
     * {@code tr} or {@code de} ({@code null} to leave out). {@code state} is required.
     */
    public static String hostedSignInUrl(FoxLoginFrontend fox, String redirectUri, String state, String codeChallenge,
            String page, String locale) {
        String p = page == null || page.isEmpty() ? "sign-in" : page;
        if (!HOSTED_PAGES.contains(p)) {
            throw new FoxLoginException(0, "invalid_field", "page must be sign-in, sign-up or reset-password.",
                    false, null, null, Map.of("field", "page"));
        }
        if (state == null || state.isEmpty()) {
            throw new FoxLoginException(0, "invalid_state", "state is required: keep it and compare it on return.");
        }
        FrontendEngine e = fox.engine();
        List<String[]> query = new ArrayList<>();
        query.add(new String[] {"publishable_key", e.publishableKey()});
        query.add(new String[] {"redirect_uri", redirectUri});
        query.add(new String[] {"state", state});
        query.add(new String[] {"code_challenge", codeChallenge});
        query.add(new String[] {"code_challenge_method", "S256"});
        if (locale != null && !locale.isEmpty()) {
            query.add(new String[] {"locale", locale});
        }
        return FrontendEngine.url(e.entryHost() + e.op("hosted." + p.replace('-', '_')).path(), query);
    }

    /** Exchanges the code a hosted page returned for a session at {@code region} ({@code null} = entry host). */
    public static SignInResult exchangeHostedCode(FoxLoginFrontend fox, String code, String codeVerifier,
            String redirectUri, String region) {
        FrontendEngine e = fox.engine();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("code", code);
        body.put("code_verifier", codeVerifier);
        body.put("redirect_uri", redirectUri);
        String host = e.hostOfOrEntry(region);
        return e.completeSignIn(e.op("client.hosted.token"), body, host);
    }

    /**
     * Call on the page a hosted page returns to. Returns {@code null} when the URL carries no
     * {@code code}; throws {@code invalid_state} (400) unless its {@code state} is {@code state};
     * otherwise exchanges the code at {@code fox_region} and signs the user in.
     */
    public static SignInResult handleHostedRedirect(FoxLoginFrontend fox, String url, String state, String codeVerifier,
            String redirectUri) {
        Map<String, String> q = FrontendEngine.queryParams(url);
        String code = q.get("code");
        if (code == null || code.isEmpty()) {
            return null;
        }
        String returned = q.get("state");
        if (state == null || state.isEmpty() || returned == null || !MessageDigest.isEqual(
                returned.getBytes(StandardCharsets.UTF_8), state.getBytes(StandardCharsets.UTF_8))) {
            throw new FoxLoginException(400, "invalid_state", "The sign-in did not start in this browser. Start again.",
                    false, null, null, null);
        }
        return exchangeHostedCode(fox, code, codeVerifier, redirectUri, q.get("fox_region"));
    }

    /**
     * The URL of the hosted sign-out page for the current session, at the user's region;
     * {@code null} when nobody is signed in or the stored session has no id.
     */
    public static String hostedSignOutUrl(FoxLoginFrontend fox, String redirectUri, String state, String locale) {
        FrontendEngine e = fox.engine();
        String sessionId = e.sessionId();
        if (sessionId == null) {
            return null;
        }
        List<String[]> query = new ArrayList<>();
        query.add(new String[] {"publishable_key", e.publishableKey()});
        query.add(new String[] {"redirect_uri", redirectUri});
        query.add(new String[] {"session_id", sessionId});
        if (state != null && !state.isEmpty()) {
            query.add(new String[] {"state", state});
        }
        if (locale != null && !locale.isEmpty()) {
            query.add(new String[] {"locale", locale});
        }
        return FrontendEngine.url(e.accountHost() + e.op("hosted.sign_out").path(), query);
    }
}
