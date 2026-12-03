package app.foxlogin;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * End-user client: sign-up, sign-in, sessions. One instance per application. Mirrors the
 * TypeScript reference SDK's {@code FoxLogin} class ({@code client.ts}).
 *
 * <pre>{@code
 * FoxLoginClient fox = FoxLoginClient.builder("pk_live_eu_...").build();
 * fox.signUp("a@b.com", "password", "TR", null);
 * fox.verifySignUp("a@b.com", "123456");
 * String token = fox.getToken(); // send to your backend as Bearer
 * }</pre>
 */
public final class FoxLoginClient {

    private static final Pattern PUBLISHABLE_KEY_PATTERN = Pattern.compile("^pk_(?:live|test)_([a-z]{2})_");
    private static final long EXPIRY_LEEWAY_MILLIS = 60_000L;

    private final String publishableKey;
    private final String baseUrl;
    private final SessionStorage storage;
    private final HttpClient httpClient;
    private final ObjectMapper mapper = new ObjectMapper();
    private final String storageKey;
    private final Set<Consumer<AuthState>> listeners = ConcurrentHashMap.newKeySet();
    private final ReentrantLock refreshLock = new ReentrantLock();

    private volatile StoredSession session;
    private CompletableFuture<String> inflightRefresh;

    /** {@code pk_live_eu_...} -> {@code eu}. */
    public static String regionFromPublishableKey(String publishableKey) {
        Matcher m = PUBLISHABLE_KEY_PATTERN.matcher(publishableKey == null ? "" : publishableKey);
        if (!m.find()) {
            throw new FoxLoginException(0, "invalid_publishable_key",
                    "The publishable key must look like pk_live_<region>_...", false, null, null, null);
        }
        return m.group(1);
    }

    public static Builder builder(String publishableKey) {
        return new Builder(publishableKey);
    }

    /** Builder for {@link FoxLoginClient}. */
    public static final class Builder {
        private final String publishableKey;
        private String baseUrl;
        private SessionStorage storage;
        private HttpClient httpClient;

        private Builder(String publishableKey) {
            this.publishableKey = publishableKey;
        }

        /** Override the region host (tests, self-hosting). */
        public Builder baseUrl(String baseUrl) {
            this.baseUrl = baseUrl;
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

        public FoxLoginClient build() {
            return new FoxLoginClient(this);
        }
    }

    private FoxLoginClient(Builder b) {
        this.publishableKey = b.publishableKey;
        String resolvedBaseUrl = b.baseUrl != null
                ? b.baseUrl
                : "https://" + regionFromPublishableKey(b.publishableKey) + ".auth.foxlogin.app";
        this.baseUrl = resolvedBaseUrl.endsWith("/") ? resolvedBaseUrl.substring(0, resolvedBaseUrl.length() - 1) : resolvedBaseUrl;
        this.storage = b.storage != null ? b.storage : new MemorySessionStorage();
        this.httpClient = b.httpClient != null ? b.httpClient : HttpClient.newHttpClient();
        this.storageKey = "foxlogin:" + publishableKey.substring(0, Math.min(24, publishableKey.length()));
        loadSession();
    }

    public String getBaseUrl() {
        return baseUrl;
    }

    private void loadSession() {
        String raw = storage.get(storageKey);
        if (raw == null) {
            return;
        }
        try {
            this.session = mapper.readValue(raw, StoredSession.class);
        } catch (Exception e) {
            storage.remove(storageKey);
        }
    }

    /** The current auth state: signed in with a user, or signed out. */
    public AuthState getState() {
        StoredSession s = session;
        return s == null ? new AuthState.SignedOut() : new AuthState.SignedIn(s.user());
    }

    /** The signed-in user, or {@code null}. */
    public User getUser() {
        StoredSession s = session;
        return s == null ? null : s.user();
    }

    /** Called on sign-in, refresh and sign-out. Returns an unsubscribe action. */
    public Runnable onChange(Consumer<AuthState> listener) {
        listeners.add(listener);
        return () -> listeners.remove(listener);
    }

    private void emit() {
        AuthState state = getState();
        for (Consumer<AuthState> listener : listeners) {
            listener.accept(state);
        }
    }

    private void saveSession(User user, TokenPair tokenPair) {
        long expiresAt = System.currentTimeMillis() + tokenPair.expiresIn() * 1000L;
        StoredSession s = new StoredSession(user, tokenPair.refreshToken(), tokenPair.accessToken(), expiresAt);
        this.session = s;
        try {
            storage.set(storageKey, mapper.writeValueAsString(s));
        } catch (Exception ignored) {
            // best effort; the in-memory session is still updated
        }
        emit();
    }

    private void clearSession() {
        boolean had = session != null;
        this.session = null;
        storage.remove(storageKey);
        if (had) {
            emit();
        }
    }

    /** Always resolves to a verification-sent result, also when the address already has an account. */
    public SignUpResult signUp(String email, String password, String country, String name) {
        return signUp(email, password, country, name, null);
    }

    /**
     * Same as {@link #signUp(String, String, String, String)} with {@code profile}: the values of
     * the application's user fields (see {@link #getAppConfig()}). {@code null} sends none.
     */
    public SignUpResult signUp(String email, String password, String country, String name, Map<String, Object> profile) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("email", email);
        body.put("password", password);
        body.put("country", country);
        body.put("name", name);
        if (profile != null) {
            body.put("profile", profile);
        }
        return post("/v1/client/sign_up", body, SignUpResult.class);
    }

    /**
     * The application's public configuration: name, region, which sign-in methods are on, the
     * providers and the user fields the sign-up form should show (off / optional / required).
     */
    public AppConfig getAppConfig() {
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(baseUrl + "/v1/client/app"))
                .header("X-Fox-Publishable-Key", publishableKey)
                .header("Accept", "application/json")
                .GET()
                .build();
        return HttpSupport.send(httpClient, mapper, request, AppConfig.class);
    }

    /**
     * The URL that starts Google sign-in; redirect the browser to it. {@code redirectUri} must be
     * one of the application's redirect URLs. Fox Login picks the Google app itself (its own, or
     * the application's own when set up in the dashboard), so the URL is the same in both modes.
     *
     * @param state   returned unchanged on the redirect URI; keep it in the user's session and
     *                compare it on return ({@code null} to leave out)
     * @param country ISO 3166-1 alpha-2 code used when Google sign-in creates a new user
     *                ({@code null} to leave out)
     */
    public String googleSignInUrl(String redirectUri, String state, String country) {
        StringBuilder url = new StringBuilder(baseUrl).append("/v1/oauth/google/start?publishable_key=")
                .append(encode(publishableKey)).append("&redirect_uri=").append(encode(redirectUri));
        if (state != null && !state.isEmpty()) {
            url.append("&state=").append(encode(state));
        }
        if (country != null && !country.isEmpty()) {
            url.append("&country=").append(encode(country));
        }
        return url.toString();
    }

    /** {@link #googleSignInUrl(String, String, String)} without state and country. */
    public String googleSignInUrl(String redirectUri) {
        return googleSignInUrl(redirectUri, null, null);
    }

    /**
     * On the redirect URI: exchanges the {@code fox_code} query parameter for a session, with the
     * same result as {@link #signIn}. When the return carries {@code fox_status=country_required}
     * and {@code fox_ticket} instead, ask the user's country and call
     * {@link #completeGoogleSignUp}; {@code fox_error} means the sign-in did not finish.
     */
    public SignInResult exchangeGoogleCode(String code) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("code", code);
        return completeSignIn("/v1/client/oauth/token", body);
    }

    /** New Google user: creates the account in the chosen country and signs in. */
    public SignInResult completeGoogleSignUp(String ticket, String country) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("ticket", ticket);
        body.put("country", country);
        return completeSignIn("/v1/client/oauth/complete", body);
    }

    private static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
    }

    public SignInResult verifySignUp(String email, String code) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("email", email);
        body.put("code", code);
        return completeSignIn("/v1/client/sign_up/verify", body);
    }

    public SignInResult signIn(String email, String password) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("email", email);
        body.put("password", password);
        return completeSignIn("/v1/client/sign_in", body);
    }

    /** Emails a sign-in code. Always resolves to {@code {"status": "code_sent"}}. */
    public CodeSentResult sendSignInCode(String email) {
        Map<String, Object> body = Map.of("email", email);
        return post("/v1/client/sign_in/email_code", body, CodeSentResult.class);
    }

    /** Signs in with the emailed code (passwordless). */
    public SignInResult signInWithCode(String email, String code) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("email", email);
        body.put("code", code);
        return completeSignIn("/v1/client/sign_in/email_code/verify", body);
    }

    /** Emails a password reset code. Always resolves to {@code {"status": "code_sent"}}. */
    public CodeSentResult startPasswordReset(String email) {
        Map<String, Object> body = Map.of("email", email);
        return post("/v1/client/password_reset", body, CodeSentResult.class);
    }

    /** Sets the new password with the emailed code, ends all other sessions and signs in. */
    public SignInResult confirmPasswordReset(String email, String code, String password) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("email", email);
        body.put("code", code);
        body.put("password", password);
        return completeSignIn("/v1/client/password_reset/confirm", body);
    }

    /** Second step when a sign-in returned {@link SignInResult.MfaRequired}: a TOTP or recovery code. */
    public User verifyMfa(String mfaToken, String code) {
        Map<String, Object> body = Map.of("mfa_token", mfaToken, "code", code);
        Session s = post("/v1/client/sign_in/mfa", body, Session.class);
        saveSession(s.user(), s.toTokenPair());
        return s.user();
    }

    /**
     * Posts a sign-in-shaped request and interprets the response: either a {@link Session}
     * (stored, {@link SignInResult.SignedIn} returned) or {@code {"status":"mfa_required",
     * "mfa_token"}} (nothing stored, {@link SignInResult.MfaRequired} returned).
     */
    private SignInResult completeSignIn(String path, Map<String, Object> body) {
        SignInResponse r = post(path, body, SignInResponse.class);
        if ("mfa_required".equals(r.status())) {
            return new SignInResult.MfaRequired(r.mfaToken());
        }
        TokenPair tokenPair = new TokenPair(r.sessionId(), r.accessToken(), r.refreshToken(), r.tokenType(), r.expiresIn());
        saveSession(r.user(), tokenPair);
        return new SignInResult.SignedIn(r.user());
    }

    /**
     * A valid access token, refreshing first when it expires within 60 seconds; {@code null} when
     * signed out. Concurrent calls near expiry share exactly one refresh.
     */
    public String getToken() {
        StoredSession s = session;
        if (s == null) {
            return null;
        }
        if (s.expiresAtMillis() - System.currentTimeMillis() > EXPIRY_LEEWAY_MILLIS) {
            return s.accessToken();
        }
        return refresh();
    }

    /** Forces a refresh. Signs out (and returns {@code null}) on an invalid refresh token. */
    public String refresh() {
        CompletableFuture<String> future = refreshFuture();
        try {
            return future.get();
        } catch (ExecutionException e) {
            Throwable cause = e.getCause();
            if (cause instanceof RuntimeException re) {
                throw re;
            }
            throw new RuntimeException(cause);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new RuntimeException(e);
        }
    }

    private CompletableFuture<String> refreshFuture() {
        refreshLock.lock();
        try {
            if (inflightRefresh == null) {
                inflightRefresh = CompletableFuture.supplyAsync(this::doRefresh);
                inflightRefresh.whenComplete((result, error) -> {
                    refreshLock.lock();
                    try {
                        inflightRefresh = null;
                    } finally {
                        refreshLock.unlock();
                    }
                });
            }
            return inflightRefresh;
        } finally {
            refreshLock.unlock();
        }
    }

    private String doRefresh() {
        StoredSession s = session;
        if (s == null) {
            return null;
        }
        try {
            Map<String, Object> body = Map.of("refresh_token", s.refreshToken());
            TokenPair t = post("/v1/client/token", body, TokenPair.class);
            saveSession(s.user(), t);
            return t.accessToken();
        } catch (FoxLoginException e) {
            if (e.getStatus() == 401) {
                clearSession();
                return null;
            }
            throw e;
        }
    }

    /** Ends the session on the server and locally (server call is best-effort). */
    public void signOut() {
        StoredSession s = session;
        clearSession();
        if (s != null) {
            try {
                Map<String, Object> body = Map.of("refresh_token", s.refreshToken());
                post("/v1/client/sign_out", body, Void.class);
            } catch (Exception ignored) {
                // already signed out locally; the server session expires on its own
            }
        }
    }

    private <T> T post(String path, Object body, Class<T> type) {
        try {
            String json = mapper.writeValueAsString(body);
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + path))
                    .header("X-Fox-Publishable-Key", publishableKey)
                    .header("Accept", "application/json")
                    .header("Content-Type", "application/json")
                    .method("POST", HttpRequest.BodyPublishers.ofString(json))
                    .build();
            return HttpSupport.send(httpClient, mapper, request, type);
        } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
            throw new RuntimeException(e);
        }
    }

    /** {@code {"status": "verification_sent"}} */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record SignUpResult(String status) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    record StoredSession(User user, String refreshToken, String accessToken, long expiresAtMillis) {
    }

    /** Either a full {@link Session} or {@code {"status":"mfa_required","mfa_token"}}. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    record SignInResponse(
            String status,
            User user,
            @JsonProperty("mfa_token") String mfaToken,
            @JsonProperty("session_id") String sessionId,
            @JsonProperty("access_token") String accessToken,
            @JsonProperty("refresh_token") String refreshToken,
            @JsonProperty("token_type") String tokenType,
            @JsonProperty("expires_in") long expiresIn) {
    }
}
