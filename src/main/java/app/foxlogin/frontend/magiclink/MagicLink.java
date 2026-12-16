package app.foxlogin.frontend.magiclink;

import app.foxlogin.FrontendEngine;
import app.foxlogin.SignInResult;
import app.foxlogin.StatusResult;
import app.foxlogin.frontend.FoxLoginFrontend;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Magic links: a sign-in link by email and the page it returns to. Static functions that take the
 * {@link FoxLoginFrontend} first ({@code import static app.foxlogin.frontend.magiclink.MagicLink.*;}).
 */
public final class MagicLink {

    private MagicLink() {
    }

    /**
     * Emails a sign-in link to {@code redirectUri} (one of the application's redirect URLs) with
     * {@code fox_magic} and {@code fox_region} in the query. Always resolves to {@code link_sent}.
     */
    public static StatusResult sendMagicLink(FoxLoginFrontend fox, String email, String redirectUri) {
        FrontendEngine e = fox.engine();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("email", email);
        body.put("redirect_uri", redirectUri);
        StatusResult r = e.post(e.op("client.sign_in.magic_link"), body, StatusResult.class, e.hostForEmail(email));
        return r != null ? r : new StatusResult("link_sent");
    }

    /**
     * Signs in with the token of a magic link ({@code fox_magic}) at the region it names
     * ({@code fox_region}; {@code null} uses the entry host). No state check: the link may be
     * opened in another browser than the one that asked for it.
     */
    public static SignInResult signInWithMagicLink(FoxLoginFrontend fox, String token, String region) {
        FrontendEngine e = fox.engine();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("token", token);
        String host = e.hostOfOrEntry(region);
        return e.completeSignIn(e.op("client.sign_in.magic_link.verify"), body, host);
    }

    /**
     * Call with the full URL a magic link returned to. Returns {@code null} when it carries no
     * {@code fox_magic}; otherwise signs in like {@link #signInWithMagicLink}.
     */
    public static SignInResult handleMagicLinkRedirect(FoxLoginFrontend fox, String url) {
        Map<String, String> q = FrontendEngine.queryParams(url);
        String magic = q.get("fox_magic");
        return magic != null && !magic.isEmpty() ? signInWithMagicLink(fox, magic, q.get("fox_region")) : null;
    }
}
