package app.foxlogin;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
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
 *
 * <p>Users are stored in their country's region (Türkiye -> TR, every other country -> EU). The
 * client sends each call to the right region: sign-up to the country's region, sign-in, codes and
 * password reset to the region that has the address ({@code /v1/client/locate}), session calls
 * (refresh, sign-out, 2FA, profile) to the signed-in user's region.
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
    /** Region (upper-case) -> host overrides from {@link Builder#regionHosts(Map)}. */
    private final Map<String, String> hostOverrides;
    /** Email (trimmed, lower-case) -> host of its region, from sign-up or {@code locate}. */
    private final Map<String, String> emailHosts = new ConcurrentHashMap<>();
    /** MFA token -> host that issued it. */
    private final Map<String, String> mfaHosts = new ConcurrentHashMap<>();
    private final Object configLock = new Object();
    private volatile AppConfig config;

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
        private Map<String, String> regionHosts;

        private Builder(String publishableKey) {
            this.publishableKey = publishableKey;
        }

        /**
         * Override the entry region host (tests, self-hosting): the host of the publishable key's
         * region, used for app config, locate and availability checks. Unless
         * {@link #regionHosts(Map)} names that region too, it also serves as that region's host.
         */
        public Builder baseUrl(String baseUrl) {
            this.baseUrl = baseUrl;
            return this;
        }

        /**
         * Override region hosts (tests, self-hosting), e.g.
         * {@code Map.of("EU", "http://localhost:8081", "TR", "http://localhost:8082")}. Keys are
         * regions (case-insensitive); overrides win over the hosts Fox Login reports.
         */
        public Builder regionHosts(Map<String, String> regionHosts) {
            this.regionHosts = regionHosts;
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
        Map<String, String> overrides = new HashMap<>();
        if (b.regionHosts != null) {
            b.regionHosts.forEach((region, host) -> overrides.put(region.toUpperCase(Locale.ROOT), stripSlash(host)));
        }
        if (b.baseUrl != null) {
            overrides.putIfAbsent(regionFromPublishableKey(b.publishableKey).toUpperCase(Locale.ROOT), this.baseUrl);
        }
        this.hostOverrides = Map.copyOf(overrides);
        loadSession();
    }

    public String getBaseUrl() {
        return baseUrl;
    }

    private static String stripSlash(String host) {
        return host.endsWith("/") ? host.substring(0, host.length() - 1) : host;
    }

    private AppConfig appConfigOrNull() {
        try {
            return getAppConfig();
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** Host of a region: an override, the application's map, or {@code https://<region>.auth.foxlogin.app}. */
    private String hostOf(String region) {
        String r = region.toUpperCase(Locale.ROOT);
        String override = hostOverrides.get(r);
        if (override != null) {
            return override;
        }
        AppConfig cfg = appConfigOrNull();
        if (cfg != null && cfg.regions() != null && cfg.regions().hosts() != null) {
            String host = cfg.regions().hosts().get(r);
            if (host != null) {
                return stripSlash(host);
            }
        }
        return "https://" + r.toLowerCase(Locale.ROOT) + ".auth.foxlogin.app";
    }

    /**
     * Which region a country's users are stored in, from the application's map
     * ({@link AppConfig#regions()}); without one, {@code TR} for Türkiye and {@code EU} for every
     * other country.
     *
     * @param country ISO 3166-1 alpha-2 code, any case
     * @return the region, e.g. {@code "TR"} or {@code "EU"}
     */
    public String regionForCountry(String country) {
        String c = country == null ? "" : country.strip().toUpperCase(Locale.ROOT);
        AppConfig cfg = appConfigOrNull();
        AppConfig.Regions regions = cfg != null ? cfg.regions() : null;
        if (regions != null) {
            if (regions.countries() != null && regions.countries().get(c) != null) {
                return regions.countries().get(c);
            }
            if (regions.defaultRegion() != null) {
                return regions.defaultRegion();
            }
        }
        return "TR".equals(c) ? "TR" : "EU";
    }

    /**
     * The region host where this address signs in (asks Fox Login once per address and caches
     * it). Fox Login answers without telling whether the address has an account. Older,
     * single-region servers: falls back to the entry host without caching.
     */
    private String hostForEmail(String email) {
        if (email == null) {
            return baseUrl;
        }
        String k = email.strip().toLowerCase(Locale.ROOT);
        String known = emailHosts.get(k);
        if (known != null) {
            return known;
        }
        Located located;
        try {
            located = post("/v1/client/locate", Map.of("email", email), Located.class);
        } catch (FoxLoginException e) {
            if ("rate_limited".equals(e.getCode()) || "invalid_publishable_key".equals(e.getCode())) {
                throw e;
            }
            return baseUrl;
        } catch (RuntimeException e) {
            return baseUrl;
        }
        if (located == null || located.region() == null || located.host() == null) {
            return baseUrl;
        }
        String override = hostOverrides.get(located.region().toUpperCase(Locale.ROOT));
        String host = override != null ? override : stripSlash(located.host());
        emailHosts.put(k, host);
        return host;
    }

    /**
     * The region host of the user with this phone number (SMS sign-in); asks Fox Login once per
     * number and caches it. Falls back to the entry host like {@link #hostForEmail(String)}.
     */
    private String hostForPhone(String phone) {
        String normalized = Validators.normalizePhone(phone);
        String k = "phone:" + (normalized != null ? normalized : phone.strip());
        String known = emailHosts.get(k);
        if (known != null) {
            return known;
        }
        Located located;
        try {
            located = post("/v1/client/locate", Map.of("phone", phone), Located.class);
        } catch (FoxLoginException e) {
            if ("rate_limited".equals(e.getCode()) || "invalid_publishable_key".equals(e.getCode())) {
                throw e;
            }
            return baseUrl;
        } catch (RuntimeException e) {
            return baseUrl;
        }
        if (located == null || located.region() == null || located.host() == null) {
            return baseUrl;
        }
        String override = hostOverrides.get(located.region().toUpperCase(Locale.ROOT));
        String host = override != null ? override : stripSlash(located.host());
        emailHosts.put(k, host);
        return host;
    }

    /** Host of the session's region: stored with the session, else derived from the user's region. */
    private String sessionHost(StoredSession s) {
        if (s == null) {
            return baseUrl;
        }
        if (s.host() != null) {
            return s.host();
        }
        if (s.user() != null && s.user().region() != null) {
            return hostOf(s.user().region());
        }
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

    /** Stores a session; {@code host} {@code null} keeps the current session's host. */
    private void saveSession(User user, TokenPair tokenPair, String host) {
        long expiresAt = System.currentTimeMillis() + tokenPair.expiresIn() * 1000L;
        StoredSession current = session;
        String h = host != null ? host : (current != null ? current.host() : null);
        persist(new StoredSession(h, user, tokenPair.refreshToken(), tokenPair.accessToken(), expiresAt));
    }

    private void persist(StoredSession s) {
        this.session = s;
        try {
            storage.set(storageKey, mapper.writeValueAsString(s));
        } catch (Exception ignored) {
            // best effort; the in-memory session is still updated
        }
        emit();
    }

    private void updateStoredUser(User user) {
        StoredSession s = session;
        if (s == null) {
            return;
        }
        persist(new StoredSession(s.host(), user, s.refreshToken(), s.accessToken(), s.expiresAtMillis()));
    }

    private void clearSession() {
        boolean had = session != null;
        this.session = null;
        storage.remove(storageKey);
        if (had) {
            emit();
        }
    }

    /**
     * Always resolves to a verification-sent result, also when the address already has an account.
     * The request goes to the region of {@code country}; a malformed email throws
     * {@code invalid_email} (status 0) before anything is sent.
     */
    public SignUpResult signUp(String email, String password, String country, String name) {
        return signUp(email, password, country, name, null);
    }

    /**
     * Same as {@link #signUp(String, String, String, String)} with {@code profile}: the values of
     * the application's user fields (see {@link #getAppConfig()}). {@code null} sends none. A
     * non-empty {@code phone} value that is not an international number throws
     * {@code invalid_field} (status 0, {@code details.field = "phone"}) before anything is sent.
     */
    public SignUpResult signUp(String email, String password, String country, String name, Map<String, Object> profile) {
        if (!Validators.isValidEmail(email)) {
            throw new FoxLoginException(0, "invalid_email", "Enter a valid email address.", false, null, null,
                    Map.of("field", "email"));
        }
        Object phone = profile != null ? profile.get("phone") : null;
        if (phone instanceof String p && !p.isBlank() && Validators.normalizePhone(p) == null) {
            throw new FoxLoginException(0, "invalid_field", "phone: an international number such as +905321234567.",
                    false, null, null, Map.of("field", "phone"));
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("email", email);
        body.put("password", password);
        body.put("country", country);
        body.put("name", name);
        if (profile != null) {
            body.put("profile", profile);
        }
        // The user is stored in their country's region: send the sign-up to that region's host.
        String host = hostOf(regionForCountry(country));
        SignUpResult result;
        try {
            result = post("/v1/client/sign_up", body, SignUpResult.class, host);
        } catch (FoxLoginException e) {
            if (!"wrong_region".equals(e.getCode()) || !(e.getDetails().get("host") instanceof String wrongRegionHost)) {
                throw e;
            }
            Object region = e.getDetails().get("region");
            String override = region != null ? hostOverrides.get(region.toString().toUpperCase(Locale.ROOT)) : null;
            host = override != null ? override : stripSlash(wrongRegionHost);
            result = post("/v1/client/sign_up", body, SignUpResult.class, host);
        }
        emailHosts.put(email.strip().toLowerCase(Locale.ROOT), host);
        return result != null ? result : new SignUpResult("verification_sent");
    }

    /**
     * The application's public configuration: name, region, which sign-in methods are on, the
     * providers, the user fields the sign-up form should show (off / optional / required) and the
     * regions. Fetched once and cached; a failed fetch is not cached.
     */
    public AppConfig getAppConfig() {
        AppConfig cached = config;
        if (cached != null) {
            return cached;
        }
        synchronized (configLock) {
            if (config == null) {
                config = fetchAppConfig();
            }
            return config;
        }
    }

    private AppConfig fetchAppConfig() {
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
        return exchangeGoogleCode(code, null);
    }

    /**
     * {@link #exchangeGoogleCode(String)} at the region that issued the code: pass the
     * {@code fox_region} query parameter of the redirect URI ({@code eu}, {@code tr}; {@code null}
     * uses the entry host).
     */
    public SignInResult exchangeGoogleCode(String code, String region) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("code", code);
        String host = region != null && !region.isBlank() ? hostOf(region) : baseUrl;
        return completeSignIn("/v1/client/oauth/token", body, host);
    }

    /**
     * The visitor's IP country and whether the application lets them sign up / sign in from
     * there (dashboard: Login settings › General › only listed countries + IP check). Use it to
     * explain before the form; the server enforces it anyway ({@code ip_country_not_allowed},
     * 403). {@code country} is {@code null} when unknown.
     */
    public IpCheck checkIp() {
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(baseUrl + "/v1/client/ip"))
                .header("X-Fox-Publishable-Key", publishableKey)
                .header("Accept", "application/json")
                .GET()
                .build();
        return HttpSupport.send(httpClient, mapper, request, IpCheck.class);
    }

    /**
     * Is this username or phone number valid and still free in the application (all regions)?
     * Use it while the user types in a sign-up or profile form. Email addresses can't be checked
     * (that would reveal which addresses have accounts): the server answers {@code invalid_field}.
     *
     * @param field {@code "username"} or {@code "phone"}
     * @param value the value to check
     */
    public Availability checkAvailability(String field, String value) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("field", field);
        body.put("value", value);
        return post("/v1/client/check", body, Availability.class);
    }

    /** The signed-in user, fresh from the server, with their profile. Throws {@code signed_out} (401) when signed out. */
    public User getProfile() {
        return profileRequest("GET", null);
    }

    /** {@link #updateProfile(String, Map)} without a name change. */
    public User updateProfile(Map<String, Object> profile) {
        return updateProfile(null, profile);
    }

    /**
     * The signed-in user changes their own details: {@code name} and the application's user fields
     * marked "user can edit". {@code name} {@code null} leaves the name unchanged, {@code ""}
     * removes it; a {@code null} value in {@code profile} removes that field unless it is
     * required. Errors: {@code field_not_editable}, {@code missing_field}, {@code invalid_field}
     * (400), {@code field_taken} (409), see {@code getDetails().get("field")}; {@code signed_out}
     * (401) when signed out. The stored user is updated.
     */
    public User updateProfile(String name, Map<String, Object> profile) {
        Map<String, Object> body = new LinkedHashMap<>();
        if (name != null) {
            body.put("name", name);
        }
        if (profile != null) {
            body.put("profile", profile);
        }
        return profileRequest("PATCH", body);
    }

    private User profileRequest(String method, Map<String, Object> body) {
        String token = getToken();
        if (token == null) {
            throw new FoxLoginException(401, "signed_out", "Sign in first.");
        }
        HttpRequest.BodyPublisher publisher;
        try {
            publisher = body == null ? HttpRequest.BodyPublishers.noBody()
                    : HttpRequest.BodyPublishers.ofString(mapper.writeValueAsString(body));
        } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
            throw new RuntimeException(e);
        }
        HttpRequest.Builder request = HttpRequest.newBuilder()
                .uri(URI.create(sessionHost(session) + "/v1/client/profile"))
                .header("Authorization", "Bearer " + token)
                .header("Accept", "application/json")
                .method(method, publisher);
        if (body != null) {
            request.header("Content-Type", "application/json");
        }
        User user = HttpSupport.send(httpClient, mapper, request.build(), User.class);
        updateStoredUser(user);
        return user;
    }

    /** New Google user: creates the account in the chosen country and signs in. */
    public SignInResult completeGoogleSignUp(String ticket, String country) {
        return completeGoogleSignUp(ticket, country, null);
    }

    /**
     * New Google user: creates the account and signs in. {@code country} is needed unless the
     * redirect carried one ({@code null} leaves it out); {@code profile} holds the required fields
     * from {@link GoogleRedirectResult.ProfileRequired} (and optional ones; {@code null} sends
     * none). A non-empty {@code phone} value that is not an international number throws
     * {@code invalid_field} (status 0) before anything is sent. Field errors
     * ({@code missing_field}, {@code invalid_field}, {@code field_taken}) can be fixed and sent
     * again with the same ticket.
     */
    public SignInResult completeGoogleSignUp(String ticket, String country, Map<String, Object> profile) {
        Object phone = profile != null ? profile.get("phone") : null;
        if (phone instanceof String p && !p.isBlank() && Validators.normalizePhone(p) == null) {
            throw new FoxLoginException(0, "invalid_field", "phone: an international number such as +905321234567.",
                    false, null, null, Map.of("field", "phone"));
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("ticket", ticket);
        if (country != null) {
            body.put("country", country);
        }
        if (profile != null) {
            body.put("profile", profile);
        }
        return completeSignIn("/v1/client/oauth/complete", body, baseUrl);
    }

    /** {@link #handleRedirect(String, String)} without a state check. */
    public GoogleRedirectResult handleRedirect(String url) {
        return handleRedirect(url, null);
    }

    /**
     * Call with the full URL Google sign-in returned to. Returns {@code null} when the URL is not
     * a Fox Login return; otherwise exchanges {@code fox_code} at the user's region
     * ({@link GoogleRedirectResult.Completed}), or, for a new user, asks first:
     * {@link GoogleRedirectResult.CountryRequired} or {@link GoogleRedirectResult.ProfileRequired}
     * (the application's required fields, plus the country when it is {@code null}); then call
     * {@link #completeGoogleSignUp(String, String, Map)}. Throws {@code FoxLoginException} with
     * the code from {@code fox_error} when the sign-in did not finish.
     *
     * @param expectedState the {@code state} passed to {@link #googleSignInUrl(String, String, String)}
     *                      (kept in the user's session); a different {@code state} throws
     *                      {@code invalid_state}. {@code null} skips the check.
     */
    public GoogleRedirectResult handleRedirect(String url, String expectedState) {
        Map<String, String> q = queryParams(url);
        if (!q.containsKey("fox_code") && !q.containsKey("fox_status") && !q.containsKey("fox_error")) {
            return null;
        }
        if (expectedState != null && !expectedState.isEmpty() && !expectedState.equals(q.get("state"))) {
            throw new FoxLoginException(400, "invalid_state", "The sign-in did not start in this browser. Start again.",
                    false, null, null, null);
        }
        String err = q.get("fox_error");
        if (err != null && !err.isEmpty()) {
            throw new FoxLoginException(400, err, "Google sign-in did not finish (" + err + ").",
                    !"access_denied".equals(err), null, null, null);
        }
        String status = q.get("fox_status");
        String ticket = q.getOrDefault("fox_ticket", "");
        if ("country_required".equals(status)) {
            return new GoogleRedirectResult.CountryRequired(ticket);
        }
        if ("profile_required".equals(status)) {
            List<String> fields = new java.util.ArrayList<>();
            for (String f : q.getOrDefault("fox_fields", "").split(",")) {
                if (!f.isEmpty()) {
                    fields.add(f);
                }
            }
            String country = q.get("fox_country");
            return new GoogleRedirectResult.ProfileRequired(ticket, fields, country);
        }
        // The code was issued by the user's region (`fox_region`), which may not be the entry one.
        return new GoogleRedirectResult.Completed(exchangeGoogleCode(q.get("fox_code"), q.get("fox_region")));
    }

    /** Query parameters of a URL (first value of each name, decoded). */
    private static Map<String, String> queryParams(String url) {
        Map<String, String> out = new LinkedHashMap<>();
        String query = URI.create(url).getRawQuery();
        if (query == null || query.isEmpty()) {
            return out;
        }
        for (String part : query.split("&")) {
            if (part.isEmpty()) {
                continue;
            }
            int eq = part.indexOf('=');
            String name = java.net.URLDecoder.decode(eq < 0 ? part : part.substring(0, eq), StandardCharsets.UTF_8);
            String value = eq < 0 ? "" : java.net.URLDecoder.decode(part.substring(eq + 1), StandardCharsets.UTF_8);
            out.putIfAbsent(name, value);
        }
        return out;
    }

    private static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
    }

    public SignInResult verifySignUp(String email, String code) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("email", email);
        body.put("code", code);
        return completeSignIn("/v1/client/sign_up/verify", body, hostForEmail(email));
    }

    public SignInResult signIn(String email, String password) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("email", email);
        body.put("password", password);
        return completeSignIn("/v1/client/sign_in", body, hostForEmail(email));
    }

    /** Emails a sign-in code. Always resolves to {@code {"status": "code_sent"}}. */
    public CodeSentResult sendSignInCode(String email) {
        Map<String, Object> body = Map.of("email", email);
        return post("/v1/client/sign_in/email_code", body, CodeSentResult.class, hostForEmail(email));
    }

    /** Signs in with the emailed code (passwordless). */
    public SignInResult signInWithCode(String email, String code) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("email", email);
        body.put("code", code);
        return completeSignIn("/v1/client/sign_in/email_code/verify", body, hostForEmail(email));
    }

    /** Emails a password reset code. Always resolves to {@code {"status": "code_sent"}}. */
    public CodeSentResult startPasswordReset(String email) {
        Map<String, Object> body = Map.of("email", email);
        return post("/v1/client/password_reset", body, CodeSentResult.class, hostForEmail(email));
    }

    /** Sets the new password with the emailed code, ends all other sessions and signs in. */
    public SignInResult confirmPasswordReset(String email, String code, String password) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("email", email);
        body.put("code", code);
        body.put("password", password);
        return completeSignIn("/v1/client/password_reset/confirm", body, hostForEmail(email));
    }

    /** Second step when a sign-in returned {@link SignInResult.MfaRequired}: a TOTP or recovery code. */
    public User verifyMfa(String mfaToken, String code) {
        Map<String, Object> body = Map.of("mfa_token", mfaToken, "code", code);
        String host = mfaHosts.getOrDefault(mfaToken, baseUrl);
        Session s = post("/v1/client/sign_in/mfa", body, Session.class, host);
        mfaHosts.remove(mfaToken);
        saveSession(s.user(), s.toTokenPair(), host);
        return s.user();
    }

    /**
     * Starts two-factor setup for the signed-in user: returns the secret and an
     * {@code otpauth://} URL to show as a QR code. Not active until {@link #enableTotp(String)}.
     * Throws {@code signed_out} (401) when signed out.
     */
    public TotpSetup setupTotp() {
        return setupTotp(null);
    }

    /**
     * {@link #setupTotp()} during a sign-in that returned {@link SignInResult.MfaSetupRequired}
     * (application policy "required"): pass its {@code mfaToken}. {@code null} uses the session.
     */
    public TotpSetup setupTotp(String mfaToken) {
        return mfaCall("/v1/client/mfa/totp/setup", new LinkedHashMap<>(), mfaToken, TotpSetup.class);
    }

    /**
     * Turns 2FA on for the signed-in user with the first code from the authenticator app. Returns
     * the one-time recovery codes (empty when the application turned them off) — show them once.
     */
    public TotpEnabled enableTotp(String code) {
        return enableTotp(code, null);
    }

    /**
     * {@link #enableTotp(String)} with the {@code mfaToken} of {@link SignInResult.MfaSetupRequired}:
     * the waiting sign-in finishes too, the session is stored and {@link TotpEnabled#user()} is the
     * signed-in user. {@code null} uses the session.
     */
    public TotpEnabled enableTotp(String code, String mfaToken) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("code", code);
        TotpEnableResponse r = mfaCall("/v1/client/mfa/totp/enable", body, mfaToken, TotpEnableResponse.class);
        if (r == null) {
            return new TotpEnabled(List.of(), null);
        }
        User user = null;
        if (mfaToken != null && r.user() != null && r.accessToken() != null) {
            String host = mfaHosts.getOrDefault(mfaToken, baseUrl);
            mfaHosts.remove(mfaToken);
            TokenPair tokenPair = new TokenPair(r.sessionId(), r.accessToken(), r.refreshToken(), r.tokenType(), r.expiresIn());
            saveSession(r.user(), tokenPair, host);
            user = r.user();
        }
        return new TotpEnabled(r.recoveryCodes(), user);
    }

    /** Turns 2FA off for the signed-in user; needs a current code (or a recovery code). */
    public void disableTotp(String code) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("code", code);
        mfaCall("/v1/client/mfa/totp/disable", body, null, Void.class);
    }

    /** A 2FA call with the access token, or (during a sign-in) with the setup {@code mfaToken}. */
    private <T> T mfaCall(String path, Map<String, Object> body, String mfaToken, Class<T> type) {
        if (mfaToken != null) {
            body.put("mfa_token", mfaToken);
            return post(path, body, type, mfaHosts.getOrDefault(mfaToken, baseUrl));
        }
        String token = getToken();
        if (token == null) {
            throw new FoxLoginException(401, "signed_out", "Sign in first.");
        }
        try {
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(sessionHost(session) + path))
                    .header("X-Fox-Publishable-Key", publishableKey)
                    .header("Authorization", "Bearer " + token)
                    .header("Accept", "application/json")
                    .header("Content-Type", "application/json")
                    .method("POST", HttpRequest.BodyPublishers.ofString(mapper.writeValueAsString(body)))
                    .build();
            return HttpSupport.send(httpClient, mapper, request, type);
        } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
            throw new RuntimeException(e);
        }
    }

    /**
     * SMS sign-in, step 1: sends a 6-digit code to the user with this phone number (international
     * format, e.g. {@code "+905321234567"}), at that user's region. Always returns
     * {@code {"status": "code_sent"}}, also when no account has the number. Needs SMS sign-in
     * turned on for the application. A number that is not international throws
     * {@code invalid_field} (status 0, {@code details.field = "phone"}) before anything is sent.
     */
    public CodeSentResult sendSmsCode(String phone) {
        String normalized = phone != null ? Validators.normalizePhone(phone) : null;
        if (normalized == null) {
            throw new FoxLoginException(0, "invalid_field", "phone: an international number such as +905321234567.",
                    false, null, null, Map.of("field", "phone"));
        }
        CodeSentResult r = post("/v1/client/sign_in/sms", Map.of("phone", normalized), CodeSentResult.class,
                hostForPhone(normalized));
        return r != null ? r : new CodeSentResult("code_sent");
    }

    /** SMS sign-in, step 2: the code from the SMS signs the user in (or asks for 2FA). */
    public SignInResult signInWithSms(String phone, String code) {
        String normalized = Validators.normalizePhone(phone);
        String p = normalized != null ? normalized : phone;
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("phone", p);
        body.put("code", code);
        return completeSignIn("/v1/client/sign_in/sms/verify", body, hostForPhone(p));
    }

    /**
     * Posts a sign-in-shaped request and interprets the response: either a {@link Session}
     * (stored, {@link SignInResult.SignedIn} returned) or {@code {"status":"mfa_required",
     * "mfa_token"}} (nothing stored, {@link SignInResult.MfaRequired} returned).
     */
    private SignInResult completeSignIn(String path, Map<String, Object> body, String host) {
        SignInResponse r = post(path, body, SignInResponse.class, host);
        if ("mfa_required".equals(r.status())) {
            mfaHosts.put(r.mfaToken(), host);
            return new SignInResult.MfaRequired(r.mfaToken());
        }
        if ("mfa_setup_required".equals(r.status())) {
            mfaHosts.put(r.mfaToken(), host);
            return new SignInResult.MfaSetupRequired(r.mfaToken());
        }
        TokenPair tokenPair = new TokenPair(r.sessionId(), r.accessToken(), r.refreshToken(), r.tokenType(), r.expiresIn());
        // The session belongs to the user's region (a Google sign-up may be created elsewhere).
        String sessionHost = r.user() != null && r.user().region() != null ? hostOf(r.user().region()) : host;
        saveSession(r.user(), tokenPair, sessionHost);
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
            TokenPair t = post("/v1/client/token", body, TokenPair.class, sessionHost(s));
            saveSession(s.user(), t, null);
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
        String host = s != null ? sessionHost(s) : baseUrl;
        clearSession();
        if (s != null) {
            try {
                Map<String, Object> body = Map.of("refresh_token", s.refreshToken());
                post("/v1/client/sign_out", body, Void.class, host);
            } catch (Exception ignored) {
                // already signed out locally; the server session expires on its own
            }
        }
    }

    private <T> T post(String path, Object body, Class<T> type) {
        return post(path, body, type, baseUrl);
    }

    private <T> T post(String path, Object body, Class<T> type, String host) {
        try {
            String json = mapper.writeValueAsString(body);
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(host + path))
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
    record StoredSession(String host, User user, String refreshToken, String accessToken, long expiresAtMillis) {
    }

    /** {@code POST /v1/client/locate}: the region (and its host) where an address signs in. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    record Located(String region, String host) {
    }

    /** {@code POST /v1/client/mfa/totp/enable}: recovery codes, plus a session when finishing a sign-in. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    record TotpEnableResponse(
            @JsonProperty("recovery_codes") List<String> recoveryCodes,
            User user,
            @JsonProperty("session_id") String sessionId,
            @JsonProperty("access_token") String accessToken,
            @JsonProperty("refresh_token") String refreshToken,
            @JsonProperty("token_type") String tokenType,
            @JsonProperty("expires_in") long expiresIn) {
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
