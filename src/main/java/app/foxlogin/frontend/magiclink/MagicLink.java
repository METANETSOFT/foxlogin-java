package app.foxlogin.frontend.magiclink;

import app.foxlogin.FoxLoginErrors;
import app.foxlogin.FoxLoginException;
import app.foxlogin.FrontendEngine;
import app.foxlogin.SignInResult;
import app.foxlogin.StatusResult;
import app.foxlogin.frontend.FoxLoginFrontend;
import app.foxlogin.frontend.hosted.Hosted;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Magic links: a sign-in link by email, the page it returns to, and the six-digit code from the
 * same email for another device. Static functions that take the {@link FoxLoginFrontend} first
 * ({@code import static app.foxlogin.frontend.magiclink.MagicLink.*;}).
 *
 * <p>A link signs in only where it was asked for (PKCE, S256): {@code sendMagicLink} makes a
 * verifier, keeps it for 15 minutes in the client's {@link app.foxlogin.SessionStorage} and sends
 * its challenge; the sign-in calls send the verifier. An app that may restart before the link is
 * opened needs a persistent storage.
 *
 * <p><b>Web backends:</b> one client must not keep the verifier for several visitors. Make a pair
 * per visitor with {@link Hosted#createPkce()}, keep the verifier in the visitor's own server-side
 * session, and use the functions that take {@code codeChallenge} and {@code codeVerifier}; the
 * client then stores no verifier.
 */
public final class MagicLink {

    /** A magic link lives 15 minutes; its verifier is kept that long after the last request. */
    private static final long LIFE_MILLIS = 15 * 60_000L;
    private static final String STORED_AS = "magic";
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private MagicLink() {
    }

    /**
     * Emails a sign-in link to {@code redirectUri} (one of the application's redirect URLs) with
     * {@code fox_magic} and {@code fox_region} in the query. Always resolves to {@code link_sent}.
     * The link works once, for 15 minutes, and only with the verifier this call keeps in the
     * client's storage: pass the return URL to {@link #handleMagicLinkRedirect(FoxLoginFrontend, String)}
     * on a client with the same storage. Asking again keeps the verifier, so an earlier link still
     * works. The email also carries a six-digit code for
     * {@link #signInWithMagicLinkCode(FoxLoginFrontend, String, String)}.
     */
    public static StatusResult sendMagicLink(FoxLoginFrontend fox, String email, String redirectUri) {
        return sendMagicLink(fox, email, redirectUri, null);
    }

    /**
     * {@link #sendMagicLink(FoxLoginFrontend, String, String)} for an application that keeps the
     * verifier itself (a web backend): sends {@code codeChallenge} and stores nothing. Make the
     * pair with {@link Hosted#createPkce()} and pass the verifier to the sign-in call.
     *
     * @param codeChallenge {@code null} lets the client make and keep the verifier
     */
    public static StatusResult sendMagicLink(FoxLoginFrontend fox, String email, String redirectUri, String codeChallenge) {
        FrontendEngine e = fox.engine();
        String host = e.hostForEmail(email);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("email", email);
        body.put("redirect_uri", redirectUri);
        body.put("code_challenge", given(codeChallenge) ? codeChallenge : FrontendEngine.s256(keepVerifier(e)));
        StatusResult r = e.post(e.op("client.sign_in.magic_link"), body, StatusResult.class, host);
        return r != null ? r : new StatusResult("link_sent");
    }

    /**
     * Signs in with the token of a magic link ({@code fox_magic}) at the region it names
     * ({@code fox_region}; {@code null} uses the entry host), with the verifier
     * {@link #sendMagicLink(FoxLoginFrontend, String, String)} kept. The verifier is removed when
     * the call succeeds.
     *
     * @throws FoxLoginException {@code link_other_browser} (400) when this client did not ask for
     *     the link: nobody is signed in and the link stays usable where it was asked for;
     *     {@code invalid_link} (400) when it was used, has expired or is wrong
     */
    public static SignInResult signInWithMagicLink(FoxLoginFrontend fox, String token, String region) {
        return signInWithMagicLink(fox, token, region, null);
    }

    /**
     * {@link #signInWithMagicLink(FoxLoginFrontend, String, String)} with the verifier the
     * application kept.
     *
     * @param codeVerifier {@code null} uses the verifier the client kept
     */
    public static SignInResult signInWithMagicLink(FoxLoginFrontend fox, String token, String region, String codeVerifier) {
        FrontendEngine e = fox.engine();
        String verifier = given(codeVerifier) ? codeVerifier : storedVerifier(e);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("token", token);
        if (verifier != null) {
            body.put("code_verifier", verifier);
        }
        String host = e.hostOfOrEntry(region);
        SignInResult r = e.completeSignIn(e.op("client.sign_in.magic_link.verify"), body, host);
        if (!given(codeVerifier)) {
            e.storeValue(STORED_AS, null);
        }
        return r;
    }

    /**
     * For an email opened on another device: signs this client in with the six-digit code from the
     * magic-link email, with the verifier {@link #sendMagicLink(FoxLoginFrontend, String, String)}
     * kept. The verifier is removed when the call succeeds.
     *
     * @throws FoxLoginException {@code magic_link_not_started} (status 0, nothing is sent) when
     *     this client asked for no link in the last 15 minutes; {@code invalid_code} for a wrong
     *     code; {@code too_many_wrong_codes} (wait {@link FoxLoginException#getRetryAfter()}
     *     seconds; the link itself keeps working)
     */
    public static SignInResult signInWithMagicLinkCode(FoxLoginFrontend fox, String email, String code) {
        return signInWithMagicLinkCode(fox, email, code, null);
    }

    /**
     * {@link #signInWithMagicLinkCode(FoxLoginFrontend, String, String)} with the verifier the
     * application kept.
     *
     * @param codeVerifier {@code null} uses the verifier the client kept
     */
    public static SignInResult signInWithMagicLinkCode(FoxLoginFrontend fox, String email, String code, String codeVerifier) {
        FrontendEngine e = fox.engine();
        String verifier = given(codeVerifier) ? codeVerifier : storedVerifier(e);
        if (verifier == null) {
            throw new FoxLoginException(0, FoxLoginErrors.MAGIC_LINK_NOT_STARTED,
                    "This browser did not ask for a sign-in link, or asked more than 15 minutes ago. Send a new link.");
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("email", email);
        body.put("code", code);
        body.put("code_verifier", verifier);
        SignInResult r = e.completeSignIn(e.op("client.sign_in.magic_link.code"), body, e.hostForEmail(email));
        if (!given(codeVerifier)) {
            e.storeValue(STORED_AS, null);
        }
        return r;
    }

    /**
     * Call with the full URL a magic link returned to. Returns {@code null} when it carries no
     * {@code fox_magic}; otherwise signs in like
     * {@link #signInWithMagicLink(FoxLoginFrontend, String, String)} (also the same errors, such as
     * {@code link_other_browser}).
     */
    public static SignInResult handleMagicLinkRedirect(FoxLoginFrontend fox, String url) {
        return handleMagicLinkRedirect(fox, url, null);
    }

    /**
     * {@link #handleMagicLinkRedirect(FoxLoginFrontend, String)} with the verifier the application
     * kept.
     *
     * @param codeVerifier {@code null} uses the verifier the client kept
     */
    public static SignInResult handleMagicLinkRedirect(FoxLoginFrontend fox, String url, String codeVerifier) {
        Map<String, String> q = FrontendEngine.queryParams(url);
        String magic = q.get("fox_magic");
        return given(magic) ? signInWithMagicLink(fox, magic, q.get("fox_region"), codeVerifier) : null;
    }

    private static boolean given(String value) {
        return value != null && !value.isEmpty();
    }

    /** The live stored verifier, or a new one, stored with the time of this request. */
    private static String keepVerifier(FrontendEngine e) {
        synchronized (e) {
            String live = storedVerifier(e);
            String verifier = live != null ? live : Hosted.createPkce().codeVerifier();
            Map<String, Object> kept = new LinkedHashMap<>();
            kept.put("v", verifier);
            kept.put("at", System.currentTimeMillis());
            try {
                e.storeValue(STORED_AS, MAPPER.writeValueAsString(kept));
            } catch (JsonProcessingException ex) {
                throw new IllegalStateException(ex);
            }
            return verifier;
        }
    }

    /** The verifier of the links asked for in the last 15 minutes; {@code null} when none is live. */
    private static String storedVerifier(FrontendEngine e) {
        String raw = e.storedValue(STORED_AS);
        if (!given(raw)) {
            return null;
        }
        JsonNode kept;
        try {
            kept = MAPPER.readTree(raw);
        } catch (JsonProcessingException ex) {
            return null;
        }
        JsonNode v = kept.get("v");
        JsonNode at = kept.get("at");
        boolean live = v != null && v.isTextual() && !v.asText().isEmpty() && at != null && at.isNumber()
                && System.currentTimeMillis() - at.asLong() < LIFE_MILLIS;
        return live ? v.asText() : null;
    }
}
