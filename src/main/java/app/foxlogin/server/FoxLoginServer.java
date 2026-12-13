package app.foxlogin.server;

import app.foxlogin.FoxLoginAdmin;
import app.foxlogin.FreshAuthOptions;
import app.foxlogin.SessionClaims;
import app.foxlogin.TokenVerifier;
import app.foxlogin.VerifyOptions;

import java.net.http.HttpClient;
import java.util.List;

/**
 * The server entry point (secret {@code sk_live_…} or organization {@code fk_live_…} key; your
 * backend only): the Management API client and session token verification. Never ship it in a
 * browser, mobile or desktop app.
 *
 * <pre>{@code
 * import app.foxlogin.server.FoxLoginServer;
 *
 * SessionClaims claims = FoxLoginServer.verifyToken(bearer);
 * FoxLoginServer fox = FoxLoginServer.builder(System.getenv("FOXLOGIN_SECRET_KEY")).build();
 * User user = fox.users().get("app_…", claims.sub());
 * }</pre>
 *
 * <p>It is {@link FoxLoginAdmin} under its server name: every method is FoxLoginAdmin's, and a
 * {@code FoxLoginServer} can be used wherever a {@code FoxLoginAdmin} is expected.
 */
public final class FoxLoginServer extends FoxLoginAdmin {

    private static volatile TokenVerifier sharedVerifier;

    /** @param apiKey a secret key ({@code sk_live_…}) or an organization API key ({@code fk_live_…}) */
    public FoxLoginServer(String apiKey) {
        this(apiKey, null, null);
    }

    /** Same as {@link FoxLoginAdmin#FoxLoginAdmin(String, String, HttpClient)}. */
    public FoxLoginServer(String apiKey, String baseUrl, HttpClient httpClient) {
        super(apiKey, baseUrl, httpClient, null, null);
    }

    private FoxLoginServer(Builder b) {
        super(b.apiKey(), b.baseUrlOption(), b.httpClientOption(), b.discoveryUrlOption(), b.allowedHostsOption());
    }

    /** Starts a builder with a secret key ({@code sk_live_…}) or an organization API key ({@code fk_live_…}). */
    public static Builder builder(String apiKey) {
        return new Builder(apiKey);
    }

    /** Builder for {@link FoxLoginServer}: the options of {@link FoxLoginAdmin.Builder}. */
    public static final class Builder extends FoxLoginAdmin.Builder {
        private Builder(String apiKey) {
            super(apiKey);
        }

        @Override
        public Builder baseUrl(String baseUrl) {
            super.baseUrl(baseUrl);
            return this;
        }

        @Override
        public Builder httpClient(HttpClient httpClient) {
            super.httpClient(httpClient);
            return this;
        }

        @Override
        public Builder discoveryUrl(String discoveryUrl) {
            super.discoveryUrl(discoveryUrl);
            return this;
        }

        @Override
        public Builder allowedHosts(List<String> allowedHosts) {
            super.allowedHosts(allowedHosts);
            return this;
        }

        @Override
        public FoxLoginServer build() {
            return new FoxLoginServer(this);
        }

        String apiKey() {
            return apiKey;
        }

        String baseUrlOption() {
            return baseUrl;
        }

        HttpClient httpClientOption() {
            return httpClient;
        }

        String discoveryUrlOption() {
            return discoveryUrl;
        }

        List<String> allowedHostsOption() {
            return allowedHosts;
        }
    }

    // ---- token verification ----

    /**
     * The shared {@link TokenVerifier} the static {@code verifyToken} methods use (created on first
     * use; it caches the signing keys). Create your own {@code new TokenVerifier(httpClient)} for
     * a custom HTTP client.
     */
    public static TokenVerifier tokenVerifier() {
        TokenVerifier v = sharedVerifier;
        if (v == null) {
            synchronized (FoxLoginServer.class) {
                if (sharedVerifier == null) {
                    sharedVerifier = new TokenVerifier();
                }
                v = sharedVerifier;
            }
        }
        return v;
    }

    /** Verifies a session token (an end user's access token) locally; see {@link TokenVerifier#verify(String)}. */
    public static SessionClaims verifyToken(String token) {
        return tokenVerifier().verify(token);
    }

    /** {@link #verifyToken(String)} with options (application id, …); see {@link TokenVerifier#verify(String, VerifyOptions)}. */
    public static SessionClaims verifyToken(String token, VerifyOptions options) {
        return tokenVerifier().verify(token, options);
    }

    /** Throws {@code step_up_required} unless the claims are fresh enough; see {@link TokenVerifier#requireFreshAuth}. */
    public static void requireFreshAuth(SessionClaims claims, FreshAuthOptions options) {
        TokenVerifier.requireFreshAuth(claims, options);
    }
}
