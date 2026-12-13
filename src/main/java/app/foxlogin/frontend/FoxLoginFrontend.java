package app.foxlogin.frontend;

import app.foxlogin.AppConfig;
import app.foxlogin.AuthState;
import app.foxlogin.Availability;
import app.foxlogin.CodeSentResult;
import app.foxlogin.DiscoveryDocument;
import app.foxlogin.FoxLoginException;
import app.foxlogin.FrontendEngine;
import app.foxlogin.IpCheck;
import app.foxlogin.MemorySessionStorage;
import app.foxlogin.Session;
import app.foxlogin.SessionStorage;
import app.foxlogin.SignInResult;
import app.foxlogin.StatusResult;
import app.foxlogin.User;
import app.foxlogin.Validators;

import java.net.http.HttpClient;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

/**
 * The frontend core client (publishable key; browser, mobile or desktop app): configuration,
 * sign-up (one call and in steps), password and email-code sign-in, password reset, the second
 * sign-in step with a code ({@link #verifyMfa}), tokens and refresh, profile, sign-out, the
 * locate / availability / IP checks and the discovery document.
 *
 * <pre>{@code
 * import app.foxlogin.frontend.FoxLoginFrontend;
 * import static app.foxlogin.frontend.social.Social.oauthSignInUrl; // only if you use social sign-in
 *
 * FoxLoginFrontend fox = FoxLoginFrontend.builder("pk_live_eu_...").build();
 * fox.signIn("ada@example.com", "s3cret!");
 * String url = oauthSignInUrl(fox, "github", "https://your.app/cb", state, null);
 * }</pre>
 *
 * <p>Every other feature is its own package of static functions that take this client first, so
 * an application that does not use a feature does not carry it after R8/ProGuard shrinking:
 * {@code app.foxlogin.frontend.social} ({@code Social}), {@code .magiclink} ({@code MagicLink}),
 * {@code .passkeys} ({@code Passkeys}), {@code .mfa} ({@code Mfa}), {@code .sms} ({@code Sms}),
 * {@code .hosted} ({@code Hosted}), {@code .invitations} ({@code Invitations}).
 * {@link app.foxlogin.FoxLoginClient} is this client with every feature as a method.
 */
public final class FoxLoginFrontend {

    private final FrontendEngine engine;

    private FoxLoginFrontend(FrontendEngine engine) {
        this.engine = engine;
    }

    /** {@code pk_live_eu_...} -> {@code eu}. */
    public static String regionFromPublishableKey(String publishableKey) {
        return FrontendEngine.regionFromPublishableKey(publishableKey);
    }

    public static Builder builder(String publishableKey) {
        return new Builder(publishableKey);
    }

    /** Builder for {@link FoxLoginFrontend}. */
    public static final class Builder {
        private final String publishableKey;
        private String baseUrl;
        private SessionStorage storage;
        private HttpClient httpClient;
        private Map<String, String> regionHosts;
        private String discoveryUrl;
        private List<String> allowedHosts;

        private Builder(String publishableKey) {
            this.publishableKey = publishableKey;
        }

        /**
         * Override the entry region host (tests, self-hosting): the host of the publishable key's
         * region. Unless {@link #regionHosts(Map)} names that region too, it is also that
         * region's host.
         */
        public Builder baseUrl(String baseUrl) {
            this.baseUrl = baseUrl;
            return this;
        }

        /** Override region hosts (tests, self-hosting), e.g. {@code Map.of("EU", "http://localhost:8081")}. */
        public Builder regionHosts(Map<String, String> regionHosts) {
            this.regionHosts = regionHosts;
            return this;
        }

        /**
         * Where to read the discovery document from. Default: the entry host; without
         * {@code baseUrl} and this option, the {@code FOXLOGIN_BASE_URL} environment variable
         * (the deployment root) when set.
         */
        public Builder discoveryUrl(String discoveryUrl) {
            this.discoveryUrl = discoveryUrl;
            return this;
        }

        /** Hosts a discovery document may name besides {@code foxlogin.app} (self-hosting, tests). */
        public Builder allowedHosts(List<String> allowedHosts) {
            this.allowedHosts = allowedHosts;
            return this;
        }

        /** Where to persist the session. Defaults to {@link MemorySessionStorage}. */
        public Builder storage(SessionStorage storage) {
            this.storage = storage;
            return this;
        }

        /** Override the {@link HttpClient} used for requests (tests, custom timeouts/proxies). */
        public Builder httpClient(HttpClient httpClient) {
            this.httpClient = httpClient;
            return this;
        }

        public FoxLoginFrontend build() {
            return new FoxLoginFrontend(FrontendEngine.create(publishableKey, baseUrl, regionHosts, discoveryUrl,
                    allowedHosts, storage, httpClient));
        }
    }

    /**
     * <b>Internal</b>: the machinery the feature packages use (routing, requests, the stored
     * session). Not part of the public API.
     */
    public FrontendEngine engine() {
        return engine;
    }

    public String getBaseUrl() {
        return engine.baseUrl();
    }

    // ---- configuration, checks, discovery ----

    /**
     * The application's public configuration: name, region, which sign-in methods are on, the
     * providers, the user fields and the regions. Fetched once and cached.
     */
    public AppConfig getAppConfig() {
        return engine.appConfig();
    }

    /** Which region a country's users are stored in (the application's map, else TR / EU). */
    public String regionForCountry(String country) {
        return engine.regionForCountry(country);
    }

    /** The visitor's IP country and whether the application lets them sign up / sign in from there. */
    public IpCheck checkIp() {
        return engine.send(engine.entryHost(), engine.op("client.ip"), null, null, IpCheck.class);
    }

    /** Is this username or phone number valid and still free in the application (all regions)? */
    public Availability checkAvailability(String field, String value) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("field", field);
        body.put("value", value);
        return engine.post(engine.op("client.check"), body, Availability.class, engine.entryHost());
    }

    /** The host of the region the signed-in user's account lives in (the entry host when signed out). */
    public String accountHost() {
        return engine.accountHost();
    }

    /**
     * Calls any End-user API operation by its {@code operationId}, also one newer than this SDK:
     * with the signed-in user's token and host when signed in, the entry host otherwise.
     */
    public Object request(String operation, Map<String, ?> params, Map<String, ?> query, Object body) {
        return engine.request(operation, params, query, body);
    }

    /** {@link #request(String, Map, Map, Object)} without query and body. */
    public Object request(String operation, Map<String, ?> params) {
        return request(operation, params, null, null);
    }

    /** The full URL of a {@code region} or {@code hosted} operation at the user's region or the entry host. */
    public String operationUrl(String operation, Map<String, ?> params, Map<String, ?> query) {
        return engine.operationUrl(operation, params, query);
    }

    /** The discovery document in use, or {@code null} while the built-in defaults are used. */
    public DiscoveryDocument discoveryDocument() {
        return engine.discoveryDocument();
    }

    /** Fetches the discovery document now. Returns whether a usable copy is held afterwards. */
    public boolean refreshDiscovery() {
        return engine.refreshDiscovery();
    }

    // ---- state ----

    /** The current auth state: signed in with a user, or signed out. */
    public AuthState getState() {
        return engine.state();
    }

    /** The signed-in user, or {@code null}. */
    public User getUser() {
        return engine.user();
    }

    /** Called on sign-in, refresh and sign-out. Returns an unsubscribe action. */
    public Runnable onChange(Consumer<AuthState> listener) {
        return engine.onChange(listener);
    }

    // ---- sign-up ----

    /**
     * Sign-up in one call: always resolves to {@code verification_sent}, also when the address
     * already has an account. The request goes to the region of {@code country}; a malformed
     * email throws {@code invalid_email} (status 0) before anything is sent. {@code profile}
     * holds the application's user fields ({@code null} sends none).
     */
    public StatusResult signUp(String email, String password, String country, String name, Map<String, Object> profile) {
        if (!Validators.isValidEmail(email)) {
            throw invalidEmail();
        }
        FrontendEngine.checkProfilePhone(profile);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("email", email);
        body.put("password", password);
        body.put("country", country);
        body.put("name", name);
        if (profile != null) {
            body.put("profile", profile);
        }
        String host = engine.signUpHost(country);
        StatusResult result;
        try {
            result = engine.post(engine.op("client.sign_up"), body, StatusResult.class, host);
        } catch (FoxLoginException e) {
            String next = engine.wrongRegionHost(e);
            if (next == null) {
                throw e;
            }
            host = next;
            result = engine.post(engine.op("client.sign_up"), body, StatusResult.class, host);
        }
        engine.rememberEmailHost(email, host);
        return result != null ? result : new StatusResult("verification_sent");
    }

    /** {@link #signUp(String, String, String, String, Map)} without profile fields. */
    public StatusResult signUp(String email, String password, String country, String name) {
        return signUp(email, password, country, name, null);
    }

    /** Confirms a sign-up with the emailed code and signs in. */
    public SignInResult verifySignUp(String email, String code) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("email", email);
        body.put("code", code);
        return engine.completeSignIn(engine.op("client.sign_up.verify"), body, engine.hostForEmail(email));
    }

    /** Sign-up in steps, step 1: emails a code to the address. Always {@code verification_sent}. */
    public StatusResult startSignUp(String email, String country) {
        if (!Validators.isValidEmail(email)) {
            throw invalidEmail();
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("email", email);
        body.put("country", country);
        String host = engine.signUpHost(country);
        try {
            engine.post(engine.op("client.sign_up.start"), body, Void.class, host);
        } catch (FoxLoginException e) {
            String next = engine.wrongRegionHost(e);
            if (next == null) {
                throw e;
            }
            host = next;
            engine.post(engine.op("client.sign_up.start"), body, Void.class, host);
        }
        engine.rememberEmailHost(email, host);
        return new StatusResult("verification_sent");
    }

    /** Step 2 (optional): is the emailed code right? Resolves to {@code code_valid}. */
    public StatusResult checkSignUpCode(String email, String code) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("email", email);
        body.put("code", code);
        return FrontendEngine.orThrowEmpty(engine.post(engine.op("client.sign_up.code"), body, StatusResult.class,
                engine.hostForEmail(email)));
    }

    /** Step 3: creates the account with the code and the password (name and profile optional) and signs in. */
    public SignInResult completeSignUp(String email, String code, String password, String name, Map<String, Object> profile) {
        FrontendEngine.checkProfilePhone(profile);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("email", email);
        body.put("code", code);
        body.put("password", password);
        if (name != null) {
            body.put("name", name);
        }
        if (profile != null) {
            body.put("profile", profile);
        }
        return engine.completeSignIn(engine.op("client.sign_up.complete"), body, engine.hostForEmail(email));
    }

    // ---- sign-in ----

    public SignInResult signIn(String email, String password) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("email", email);
        body.put("password", password);
        return engine.completeSignIn(engine.op("client.sign_in"), body, engine.hostForEmail(email));
    }

    /**
     * Signs in with an email or, where the application's {@code sign_in.username} is on, a
     * username: sends {@code {identifier, password}}.
     */
    public SignInResult signInWithIdentifier(String identifier, String password) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("identifier", identifier);
        body.put("password", password);
        return engine.completeSignIn(engine.op("client.sign_in"), body, hostForIdentifier(identifier));
    }

    private String hostForIdentifier(String identifier) {
        if (identifier == null) {
            return engine.entryHost();
        }
        if (identifier.contains("@")) {
            return engine.hostForEmail(identifier);
        }
        AppConfig cfg;
        try {
            cfg = engine.appConfig();
        } catch (RuntimeException e) {
            cfg = null;
        }
        if (cfg != null && cfg.signIn() != null && cfg.signIn().username()) {
            return engine.hostForUsername(identifier);
        }
        return engine.entryHost();
    }

    /** Emails a sign-in code. Always resolves to {@code {"status": "code_sent"}}. */
    public CodeSentResult sendSignInCode(String email) {
        return engine.post(engine.op("client.sign_in.email_code"), Map.of("email", email), CodeSentResult.class,
                engine.hostForEmail(email));
    }

    /** Signs in with the emailed code (passwordless). */
    public SignInResult signInWithCode(String email, String code) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("email", email);
        body.put("code", code);
        return engine.completeSignIn(engine.op("client.sign_in.email_code.verify"), body, engine.hostForEmail(email));
    }

    // ---- password reset ----

    /** Emails a password reset code. Always resolves to {@code {"status": "code_sent"}}. */
    public CodeSentResult startPasswordReset(String email) {
        return startPasswordReset(email, null);
    }

    /** Emails a password reset; with {@code redirectUrl} the email links there (reset by link). */
    public CodeSentResult startPasswordReset(String email, String redirectUrl) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("email", email);
        if (redirectUrl != null && !redirectUrl.isEmpty()) {
            body.put("redirect_url", redirectUrl);
        }
        return engine.post(engine.op("client.password_reset"), body, CodeSentResult.class, engine.hostForEmail(email));
    }

    /** Sets the new password with the emailed code, ends all other sessions and signs in. */
    public SignInResult confirmPasswordReset(String email, String code, String password) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("email", email);
        body.put("code", code);
        body.put("password", password);
        return engine.completeSignIn(engine.op("client.password_reset.confirm"), body, engine.hostForEmail(email));
    }

    /** Whether the token of a password reset link ({@code prt_…}) is still usable: {@code valid}. */
    public StatusResult checkPasswordResetLink(String token) {
        return FrontendEngine.orThrowEmpty(engine.post(engine.op("client.password_reset.link.check"), Map.of("token", token),
                StatusResult.class, engine.hostOfToken(token, "prt")));
    }

    /** Sets the new password with the token of a reset link, ends all other sessions and signs in. */
    public SignInResult confirmPasswordResetLink(String token, String password) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("token", token);
        body.put("password", password);
        return engine.completeSignIn(engine.op("client.password_reset.link.confirm"), body, engine.hostOfToken(token, "prt"));
    }

    // ---- second step ----

    /** Second step when a sign-in returned {@link SignInResult.MfaRequired}: a TOTP or recovery code. */
    public User verifyMfa(String mfaToken, String code) {
        return verifyMfa(mfaToken, code, null);
    }

    /** {@link #verifyMfa(String, String)} naming the factor: {@code totp}, {@code recovery} or {@code sms}. */
    public User verifyMfa(String mfaToken, String code, String factor) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("mfa_token", mfaToken);
        body.put("code", code);
        if (factor != null && !factor.isEmpty()) {
            body.put("factor", factor);
        }
        String host = engine.mfaHost(mfaToken);
        Session s = engine.post(engine.op("client.sign_in.mfa"), body, Session.class, host);
        return engine.finishMfa(mfaToken, s, host);
    }

    // ---- tokens, profile, sign-out ----

    /** A valid access token, refreshing first when it expires within 60 seconds; {@code null} when signed out. */
    public String getToken() {
        return engine.getToken();
    }

    /** Forces a refresh. Signs out (and returns {@code null}) on an invalid refresh token. */
    public String refresh() {
        return engine.refresh();
    }

    /** The signed-in user, fresh from the server. Throws {@code signed_out} (401) when signed out. */
    public User getProfile() {
        User user = engine.authed(engine.op("client.profile.get"), null, User.class);
        engine.updateStoredUser(user);
        return user;
    }

    /** {@link #updateProfile(String, Map)} without a name change. */
    public User updateProfile(Map<String, Object> profile) {
        return updateProfile(null, profile);
    }

    /** The signed-in user changes their own name and editable fields. The stored user is updated. */
    public User updateProfile(String name, Map<String, Object> profile) {
        Map<String, Object> body = new LinkedHashMap<>();
        if (name != null) {
            body.put("name", name);
        }
        if (profile != null) {
            body.put("profile", profile);
        }
        User user = engine.authed(engine.op("client.profile.update"), body, User.class);
        engine.updateStoredUser(user);
        return user;
    }

    /** Ends the session on the server and locally (server call is best-effort). */
    public void signOut() {
        engine.signOut();
    }

    private static FoxLoginException invalidEmail() {
        return new FoxLoginException(0, "invalid_email", "Enter a valid email address.", false, null, null,
                Map.of("field", "email"));
    }
}
