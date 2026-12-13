package app.foxlogin;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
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
    /**
     * {@code FOXLOGIN_BASE_URL} when it is in effect (no {@code baseUrl} or {@code discoveryUrl}
     * option): the document is read there and the entry host comes from the document.
     */
    private final String envBase;
    private final SessionStorage storage;
    private final HttpClient httpClient;
    private final ObjectMapper mapper = new ObjectMapper();
    private final String storageKey;
    private final Set<Consumer<AuthState>> listeners = ConcurrentHashMap.newKeySet();
    private final ReentrantLock refreshLock = new ReentrantLock();
    /** Region (upper-case) -> host overrides from {@link Builder#regionHosts(Map)}. */
    private final Map<String, String> hostOverrides;
    /** The region of the publishable key ({@code EU} for {@code pk_live_eu_…}). */
    private final String entryRegion;
    /** Email (trimmed, lower-case) -> host of its region, from sign-up or {@code locate}. */
    private final Map<String, String> emailHosts = new ConcurrentHashMap<>();
    /** MFA token -> host that issued it. */
    private final Map<String, String> mfaHosts = new ConcurrentHashMap<>();
    private final Object configLock = new Object();
    private volatile AppConfig config;
    /** Where the deployment's servers are and which one answers which operation. */
    private final Discovery discovery;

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
        private String discoveryUrl;
        private List<String> allowedHosts;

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

        /**
         * Where to read the discovery document from: a host ({@code /.well-known/foxlogin-configuration}
         * is added) or the document's full URL. Default: the entry host (the publishable key's
         * region, or {@link #baseUrl(String)}); without either option, the {@code FOXLOGIN_BASE_URL}
         * environment variable (the deployment root, e.g. {@code https://api-staging.foxlogin.app})
         * when set. Its host is trusted for the host check.
         */
        public Builder discoveryUrl(String discoveryUrl) {
            this.discoveryUrl = discoveryUrl;
            return this;
        }

        /**
         * Hosts a discovery document may name besides {@code foxlogin.app} and its subdomains
         * (self-hosting, tests): {@code "auth.example.com"} (https, and names under it) or
         * {@code "http://localhost"}. {@code http} is accepted only for {@code localhost} and
         * {@code 127.0.0.1}. A document naming any other host is not used.
         */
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
        Matcher entry = Pattern.compile("^pk_(?:live|test)_([a-z]{2})_").matcher(publishableKey);
        this.entryRegion = entry.find() ? entry.group(1).toUpperCase(Locale.ROOT) : "";
        List<String> trusted = new java.util.ArrayList<>(overrides.values());
        if (b.baseUrl != null) {
            trusted.add(this.baseUrl);
        }
        if (b.discoveryUrl != null) {
            trusted.add(b.discoveryUrl);
        }
        // FOXLOGIN_BASE_URL names the deployment root, where the document is read; region hosts
        // then come from the document. Explicit options win.
        this.envBase = b.baseUrl == null && b.discoveryUrl == null ? Discovery.envBaseUrl() : null;
        if (envBase != null) {
            trusted.add(envBase);
        }
        this.discovery = new Discovery(Discovery.documentUrl(
                b.discoveryUrl != null ? b.discoveryUrl : envBase != null ? envBase : this.baseUrl),
                httpClient, mapper, new HostPolicy(b.allowedHosts, trusted), storage, BuiltinOperations.CLIENT,
                TokenVerifier.ISSUER);
        loadSession();
    }

    public String getBaseUrl() {
        return baseUrl;
    }

    /**
     * The host signed-out calls go to: the {@code baseUrl} option or the publishable key's
     * region host; with {@code FOXLOGIN_BASE_URL} in effect, the entry region's host from the
     * discovery document read there.
     */
    private String entryHost() {
        if (envBase != null) {
            DiscoveryDocument.Region r = discovery.region(entryRegion);
            if (r != null && r.host() != null) {
                return r.host();
            }
        }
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

    /**
     * Host of a region: an override, the discovery document's, the application's map, or
     * {@code https://<region>.auth.foxlogin.app}.
     */
    private String hostOf(String region) {
        String r = region.toUpperCase(Locale.ROOT);
        String override = hostOverrides.get(r);
        if (override != null) {
            return override;
        }
        DiscoveryDocument.Region known = discovery.region(r);
        if (known != null) {
            return known.host();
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
     * Where a new account of {@code country} signs up: its region's host, or the entry host when
     * the discovery document marks that region with a status other than {@code active} (no new
     * sign-ins there).
     */
    private String signUpHost(String country) {
        String region = regionForCountry(country);
        DiscoveryDocument.Region known = discovery.region(region);
        if (known != null && !known.active() && hostOverrides.get(region.toUpperCase(Locale.ROOT)) == null) {
            return entryHost();
        }
        return hostOf(region);
    }

    /** An operation of the discovery document with its path parameters ({@code name, value, …}) filled in. */
    private Discovery.Resolved op(String id, String... params) {
        return discovery.resolve(id, Discovery.params(params), null);
    }

    /**
     * Calls any operation of the End-user API by its {@code operationId} (see the discovery
     * document), also one newer than this SDK: with the publishable key, the signed-in user's
     * access token and host (following one {@code 409 wrong_region}) when signed in, the entry
     * host otherwise. Errors are {@link FoxLoginException}s like the typed methods'.
     *
     * @param operation an {@code operationId}, e.g. {@code client.sessions.list}
     * @param params    path parameters ({@code {name}} placeholders), or {@code null}
     * @param query     query parameters, or {@code null}
     * @param body      a JSON-serializable body, or {@code null}
     * @return the decoded JSON answer (maps, lists, strings, numbers, booleans), {@code null} when empty
     * @throws FoxLoginException {@code unknown_operation} when the operation is not known,
     *     {@code operation_not_callable} for an operation that is not an API call of a region
     *     (a hosted page: use {@link #operationUrl}), {@code invalid_request} for a missing path
     *     parameter
     */
    public Object request(String operation, Map<String, ?> params, Map<String, ?> query, Object body) {
        Discovery.Resolved resolved = discovery.resolve(operation, params, query);
        if (!"region".equals(resolved.server())) {
            throw notCallable(resolved);
        }
        String token = getToken();
        if (token == null) {
            return sendTo(entryHost(), resolved, body, null, Object.class);
        }
        return atAccountHost(resolved, body, token, Object.class);
    }

    /** {@link #request(String, Map, Map, Object)} without query and body. */
    public Object request(String operation, Map<String, ?> params) {
        return request(operation, params, null, null);
    }

    /**
     * The full URL of an operation of a region (a {@code hosted} page to open in the browser, or
     * a {@code region} call), at the signed-in user's region or the entry host.
     *
     * @throws FoxLoginException {@code operation_not_callable} for a Management API or callback operation
     */
    public String operationUrl(String operation, Map<String, ?> params, Map<String, ?> query) {
        Discovery.Resolved resolved = discovery.resolve(operation, params, query);
        if (!"region".equals(resolved.server()) && !"hosted".equals(resolved.server())) {
            throw notCallable(resolved);
        }
        return sessionHost(session) + resolved.path();
    }

    static FoxLoginException notCallable(Discovery.Resolved op) {
        return new FoxLoginException(0, "operation_not_callable", "The operation " + op.id() + " is served by the "
                + op.server() + " server, which this client does not call.", false, null, null,
                Map.of("operation", op.id(), "server", op.server()));
    }

    /**
     * The discovery document in use (fetching it on first use), or {@code null} while the built-in
     * defaults are used because none could be fetched.
     */
    public DiscoveryDocument discoveryDocument() {
        return discovery.current();
    }

    /** Fetches the discovery document now. Returns whether a usable copy is held afterwards. */
    public boolean refreshDiscovery() {
        return discovery.refresh();
    }

    /** For tests: the discovery engine. */
    Discovery discovery() {
        return discovery;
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
            return entryHost();
        }
        String k = email.strip().toLowerCase(Locale.ROOT);
        String known = emailHosts.get(k);
        if (known != null) {
            return known;
        }
        return locateHost("email", email, k);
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
        return locateHost("phone", phone, k);
    }

    /**
     * The region host of the user with this username ({@code POST /v1/client/locate} with
     * {@code {username}}); asks once per username and caches it. Falls back to the entry host like
     * {@link #hostForEmail(String)}.
     */
    private String hostForUsername(String username) {
        String k = "username:" + username.strip().toLowerCase(Locale.ROOT);
        String known = emailHosts.get(k);
        if (known != null) {
            return known;
        }
        return locateHost("username", username, k);
    }

    /**
     * Asks {@code POST /v1/client/locate} with {@code {field: value}} and caches the host under
     * {@code cacheKey}. Only {@code rate_limited} and {@code invalid_publishable_key} fail; anything
     * else (an older single-region server, a network error) gives the entry host, not cached.
     */
    private String locateHost(String field, String value, String cacheKey) {
        Located located;
        try {
            located = post(op("client.locate"), Map.of(field, value), Located.class);
        } catch (FoxLoginException e) {
            if ("rate_limited".equals(e.getCode()) || "invalid_publishable_key".equals(e.getCode())) {
                throw e;
            }
            return entryHost();
        } catch (RuntimeException e) {
            return entryHost();
        }
        if (located == null || located.region() == null || located.host() == null) {
            return entryHost();
        }
        String override = hostOverrides.get(located.region().toUpperCase(Locale.ROOT));
        String host = override != null ? override : stripSlash(located.host());
        emailHosts.put(cacheKey, host);
        return host;
    }

    /**
     * Host of the region the signed-in account lives in: every call after sign-in (refresh,
     * sign-out, profile, password, sessions, MFA, step-up, passkeys, SMS) goes there, whichever
     * host the sign-in went to. A host learned from {@code 409 wrong_region} wins. The entry host
     * when signed out.
     */
    private String sessionHost(StoredSession s) {
        if (s == null) {
            return entryHost();
        }
        if (s.host() != null && s.hostRegion() != null) {
            return s.host();
        }
        String region = accountRegion(s);
        if (region == null) {
            return s.host() != null ? s.host() : entryHost();
        }
        String override = hostOverrides.get(region);
        if (override != null) {
            return override;
        }
        // The entry region's host is the entry host (tests and self-hosting may override it).
        if (region.equals(entryRegion)) {
            return entryHost();
        }
        return hostOf(region);
    }

    /**
     * The host of the region the signed-in user's account lives in (the entry host when signed
     * out). For your own calls to the end-user API with {@link #getToken()}.
     */
    public String accountHost() {
        return sessionHost(session);
    }

    private static final Pattern USER_REGION_PATTERN = Pattern.compile("^usr_([a-z]{2})_");

    /**
     * The region the signed-in account lives in: the user's {@code region}, else the {@code rgn}
     * claim of the access token, else the region in the user id ({@code usr_tr_…}). {@code null}
     * when none names one.
     */
    private String accountRegion(StoredSession s) {
        User u = s.user();
        if (u != null && u.region() != null && !u.region().isBlank()) {
            return u.region().toUpperCase(Locale.ROOT);
        }
        String rgn = rgnOfToken(s.accessToken());
        if (rgn != null) {
            return rgn;
        }
        Matcher m = USER_REGION_PATTERN.matcher(u != null && u.id() != null ? u.id() : "");
        return m.find() ? m.group(1).toUpperCase(Locale.ROOT) : null;
    }

    /** The {@code rgn} claim of a JWT (read, not verified); {@code null} when it has none. */
    private String rgnOfToken(String token) {
        if (token == null) {
            return null;
        }
        String[] parts = token.split("\\.");
        if (parts.length < 2) {
            return null;
        }
        try {
            String payload = parts[1].replace("=", "");
            com.fasterxml.jackson.databind.JsonNode claims = mapper.readTree(Base64.getUrlDecoder().decode(payload));
            com.fasterxml.jackson.databind.JsonNode rgn = claims != null ? claims.get("rgn") : null;
            return rgn != null && rgn.isTextual() && !rgn.asText().isBlank() ? rgn.asText().toUpperCase(Locale.ROOT) : null;
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * A call after sign-in at the account's host ({@code token} {@code null} sends no
     * Authorization); follows one {@code 409 wrong_region} and remembers the host it names.
     */
    private <T> T atAccountHost(Discovery.Resolved op, Object body, String token, Class<T> type) {
        try {
            return sendTo(sessionHost(session), op, body, token, type);
        } catch (FoxLoginException e) {
            String next = wrongRegionHost(e);
            if (next == null) {
                throw e;
            }
            Object region = e.getDetails().get("region");
            String r = region != null ? region.toString().toUpperCase(Locale.ROOT) : "";
            StoredSession s = session;
            if (s != null) {
                persist(new StoredSession(next, s.user(), s.refreshToken(), s.accessToken(), s.expiresAtMillis(),
                        s.sessionId(), r.isEmpty() ? "?" : r));
            }
            return sendTo(next, op, body, token, type);
        }
    }

    private <T> T sendTo(String host, Discovery.Resolved op, Object body, String token, Class<T> type) {
        String method = op.method();
        try {
            HttpRequest.Builder request = HttpRequest.newBuilder()
                    .uri(URI.create(host + op.path()))
                    .header("X-Fox-Publishable-Key", publishableKey)
                    .header("Accept", "application/json");
            if (token != null) {
                request.header("Authorization", "Bearer " + token);
            }
            if (body != null) {
                request.header("Content-Type", "application/json")
                        .method(method, HttpRequest.BodyPublishers.ofString(mapper.writeValueAsString(body)));
            } else {
                request.method(method, HttpRequest.BodyPublishers.noBody());
            }
            return HttpSupport.send(httpClient, mapper, request.build(), type);
        } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
            throw new RuntimeException(e);
        }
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

    /**
     * Stores a session; {@code host} {@code null} keeps the current session's host. A new sign-in
     * ({@code host} given) drops a host learned from {@code wrong_region}.
     */
    private void saveSession(User user, TokenPair tokenPair, String host) {
        long expiresAt = System.currentTimeMillis() + tokenPair.expiresIn() * 1000L;
        StoredSession current = session;
        String h = host != null ? host : (current != null ? current.host() : null);
        String hostRegion = host == null && current != null ? current.hostRegion() : null;
        // A token pair without a session id (older servers) keeps the id the session had.
        String sessionId = tokenPair.sessionId() != null && !tokenPair.sessionId().isEmpty()
                ? tokenPair.sessionId()
                : (current != null ? current.sessionId() : null);
        persist(new StoredSession(h, user, tokenPair.refreshToken(), tokenPair.accessToken(), expiresAt, sessionId, hostRegion));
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
        persist(new StoredSession(s.host(), user, s.refreshToken(), s.accessToken(), s.expiresAtMillis(), s.sessionId(),
                s.hostRegion()));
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
        String host = signUpHost(country);
        SignUpResult result;
        try {
            result = post(op("client.sign_up"), body, SignUpResult.class, host);
        } catch (FoxLoginException e) {
            if (!"wrong_region".equals(e.getCode()) || !(e.getDetails().get("host") instanceof String wrongRegionHost)) {
                throw e;
            }
            Object region = e.getDetails().get("region");
            String override = region != null ? hostOverrides.get(region.toString().toUpperCase(Locale.ROOT)) : null;
            host = override != null ? override : stripSlash(wrongRegionHost);
            result = post(op("client.sign_up"), body, SignUpResult.class, host);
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
        return sendTo(entryHost(), op("client.app"), null, null, AppConfig.class);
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
        StringBuilder url = new StringBuilder(entryHost()).append(op("oauth.google.start").path()).append("?publishable_key=")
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
        String host = region != null && !region.isBlank() ? hostOf(region) : entryHost();
        return completeSignIn(op("client.oauth.token"), body, host);
    }

    /**
     * The visitor's IP country and whether the application lets them sign up / sign in from
     * there (dashboard: Login settings › General › only listed countries + IP check). Use it to
     * explain before the form; the server enforces it anyway ({@code ip_country_not_allowed},
     * 403). {@code country} is {@code null} when unknown.
     */
    public IpCheck checkIp() {
        return sendTo(entryHost(), op("client.ip"), null, null, IpCheck.class);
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
        return post(op("client.check"), body, Availability.class);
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
        User user = atAccountHost(op("PATCH".equals(method) ? "client.profile.update" : "client.profile.get"), body, token, User.class);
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
        return completeSignIn(op("client.oauth.complete"), body, entryHost());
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
        if (!q.containsKey("fox_code") && !q.containsKey("fox_status") && !q.containsKey("fox_error")
                && !q.containsKey("fox_magic")) {
            return null;
        }
        String magic = q.get("fox_magic");
        if (magic != null && !magic.isEmpty()) {
            // A magic link may be opened in another browser than the one that asked for it: no state check.
            return new GoogleRedirectResult.Completed(signInWithMagicLink(magic, q.get("fox_region")));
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
        return completeSignIn(op("client.sign_up.verify"), body, hostForEmail(email));
    }

    public SignInResult signIn(String email, String password) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("email", email);
        body.put("password", password);
        return completeSignIn(op("client.sign_in"), body, hostForEmail(email));
    }

    /**
     * Signs in with an email or, where the application's {@code sign_in.username} is on
     * ({@link AppConfig.SignIn#username()}), a username: sends {@code {identifier, password}}. An
     * identifier without {@code @} is located by username when username sign-in is on. A wrong or
     * unknown username fails like a wrong password ({@code 401 invalid_credentials}).
     * {@link #signIn(String, String)} keeps sending {@code email}.
     */
    public SignInResult signInWithIdentifier(String identifier, String password) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("identifier", identifier);
        body.put("password", password);
        return completeSignIn(op("client.sign_in"), body, hostForIdentifier(identifier));
    }

    private String hostForIdentifier(String identifier) {
        if (identifier == null) {
            return entryHost();
        }
        if (identifier.contains("@")) {
            return hostForEmail(identifier);
        }
        AppConfig cfg = appConfigOrNull();
        if (cfg != null && cfg.signIn() != null && cfg.signIn().username()) {
            return hostForUsername(identifier);
        }
        return entryHost();
    }

    /** Emails a sign-in code. Always resolves to {@code {"status": "code_sent"}}. */
    public CodeSentResult sendSignInCode(String email) {
        Map<String, Object> body = Map.of("email", email);
        return post(op("client.sign_in.email_code"), body, CodeSentResult.class, hostForEmail(email));
    }

    /** Signs in with the emailed code (passwordless). */
    public SignInResult signInWithCode(String email, String code) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("email", email);
        body.put("code", code);
        return completeSignIn(op("client.sign_in.email_code.verify"), body, hostForEmail(email));
    }

    /** Emails a password reset code. Always resolves to {@code {"status": "code_sent"}}. */
    public CodeSentResult startPasswordReset(String email) {
        return startPasswordReset(email, null);
    }

    /**
     * Emails a password reset. When the application resets by link
     * ({@link AppConfig#passwordReset()} {@code method} {@code link}), the email links to
     * {@code redirectUrl} (one of the application's redirect URLs) with a {@code prt_…} token:
     * read it there and call {@link #confirmPasswordResetLink(String, String)}. {@code null}
     * leaves it out. Always resolves to {@code {"status": "code_sent"}}.
     */
    public CodeSentResult startPasswordReset(String email, String redirectUrl) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("email", email);
        if (redirectUrl != null && !redirectUrl.isEmpty()) {
            body.put("redirect_url", redirectUrl);
        }
        return post(op("client.password_reset"), body, CodeSentResult.class, hostForEmail(email));
    }

    /** Sets the new password with the emailed code, ends all other sessions and signs in. */
    public SignInResult confirmPasswordReset(String email, String code, String password) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("email", email);
        body.put("code", code);
        body.put("password", password);
        return completeSignIn(op("client.password_reset.confirm"), body, hostForEmail(email));
    }

    /** Second step when a sign-in returned {@link SignInResult.MfaRequired}: a TOTP or recovery code. */
    public User verifyMfa(String mfaToken, String code) {
        return verifyMfa(mfaToken, code, null);
    }

    /**
     * {@link #verifyMfa(String, String)} naming the factor: {@code totp}, {@code recovery} or
     * {@code sms} (after {@link #sendMfaSmsCode(String)}). {@code null} lets the server decide.
     */
    public User verifyMfa(String mfaToken, String code, String factor) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("mfa_token", mfaToken);
        body.put("code", code);
        if (factor != null && !factor.isEmpty()) {
            body.put("factor", factor);
        }
        String host = mfaHosts.getOrDefault(mfaToken, entryHost());
        Session s = post(op("client.sign_in.mfa"), body, Session.class, host);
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
        return mfaCall(op("client.mfa.totp.setup"), new LinkedHashMap<>(), mfaToken, TotpSetup.class);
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
        TotpEnableResponse r = mfaCall(op("client.mfa.totp.enable"), body, mfaToken, TotpEnableResponse.class);
        if (r == null) {
            return new TotpEnabled(List.of(), null);
        }
        User user = null;
        if (mfaToken != null && r.user() != null && r.accessToken() != null) {
            String host = mfaHosts.getOrDefault(mfaToken, entryHost());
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
        mfaCall(op("client.mfa.totp.disable"), body, null, Void.class);
    }

    /** A 2FA call with the access token, or (during a sign-in) with the setup {@code mfaToken}. */
    private <T> T mfaCall(Discovery.Resolved op, Map<String, Object> body, String mfaToken, Class<T> type) {
        if (mfaToken != null) {
            body.put("mfa_token", mfaToken);
            return post(op, body, type, mfaHosts.getOrDefault(mfaToken, entryHost()));
        }
        String token = getToken();
        if (token == null) {
            throw new FoxLoginException(401, "signed_out", "Sign in first.");
        }
        return atAccountHost(op, body, token, type);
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
        CodeSentResult r = post(op("client.sign_in.sms"), Map.of("phone", normalized), CodeSentResult.class,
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
        return completeSignIn(op("client.sign_in.sms.verify"), body, hostForPhone(p));
    }

    /**
     * Posts a sign-in-shaped request and interprets the response: either a {@link Session}
     * (stored, {@link SignInResult.SignedIn} returned) or {@code {"status":"mfa_required",
     * "mfa_token"}} (nothing stored, {@link SignInResult.MfaRequired} returned).
     */
    private SignInResult completeSignIn(Discovery.Resolved op, Map<String, Object> body, String host) {
        SignInResponse r = post(op, body, SignInResponse.class, host);
        if ("mfa_required".equals(r.status())) {
            mfaHosts.put(r.mfaToken(), host);
            return new SignInResult.MfaRequired(r.mfaToken(), r.factors());
        }
        if ("mfa_setup_required".equals(r.status())) {
            mfaHosts.put(r.mfaToken(), host);
            return new SignInResult.MfaSetupRequired(r.mfaToken(), r.factors());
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
            TokenPair t = atAccountHost(op("client.token.refresh"), body, null, TokenPair.class);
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
        String host = s != null ? sessionHost(s) : entryHost();
        clearSession();
        if (s != null) {
            try {
                Map<String, Object> body = Map.of("refresh_token", s.refreshToken());
                post(op("client.sign_out"), body, Void.class, host);
            } catch (Exception ignored) {
                // already signed out locally; the server session expires on its own
            }
        }
    }

    // ---- contract 0.10: sign-up in steps, reset links, step-up, invitations, other providers,
    // magic links, SMS as a second factor, passkeys and hosted pages ----

    private static final List<String> SOCIAL_PROVIDERS = List.of("google", "microsoft", "github", "apple");
    private static final List<String> HOSTED_PAGES = List.of("sign-in", "sign-up", "reset-password");
    private static final Pattern TOKEN_REGION_PATTERN = Pattern.compile("^(prt|fit)_([a-z]{2})_");
    private static final java.security.SecureRandom RANDOM = new java.security.SecureRandom();

    private static FoxLoginException emptyResponse() {
        return new FoxLoginException(0, "empty_response", "The server returned an empty response.");
    }

    private static FoxLoginException invalidPhone() {
        return new FoxLoginException(0, "invalid_field", "phone: an international number such as +905321234567.",
                false, null, null, Map.of("field", "phone"));
    }

    private static void checkProfilePhone(Map<String, Object> profile) {
        Object phone = profile != null ? profile.get("phone") : null;
        if (phone instanceof String p && !p.isBlank() && Validators.normalizePhone(p) == null) {
            throw invalidPhone();
        }
    }

    private static <T> T orThrowEmpty(T value) {
        if (value == null) {
            throw emptyResponse();
        }
        return value;
    }

    /** The host of the region a token names ({@code prt_tr_…}, {@code fit_eu_…}), or the entry host. */
    private String hostOfToken(String token, String prefix) {
        Matcher m = TOKEN_REGION_PATTERN.matcher(token == null ? "" : token);
        return m.find() && m.group(1).equals(prefix) ? hostOf(m.group(2)) : entryHost();
    }

    /** The host to retry at for a 409 {@code wrong_region} answer, or {@code null}. */
    private String wrongRegionHost(FoxLoginException e) {
        if (!"wrong_region".equals(e.getCode()) || !(e.getDetails().get("host") instanceof String host) || host.isEmpty()) {
            return null;
        }
        Object region = e.getDetails().get("region");
        String override = region != null ? hostOverrides.get(region.toString().toUpperCase(Locale.ROOT)) : null;
        return override != null ? override : stripSlash(host);
    }

    private String mfaHost(String mfaToken) {
        return mfaHosts.getOrDefault(mfaToken, entryHost());
    }

    /** A call for the signed-in user, at their region. Throws {@code signed_out} (401) without a session. */
    private <T> T authed(Discovery.Resolved op, Object body, Class<T> type) {
        String token = getToken();
        if (token == null) {
            throw new FoxLoginException(401, "signed_out", "Sign in first.");
        }
        return atAccountHost(op, body, token, type);
    }

    private static String buildUrl(String base, List<String[]> query) {
        StringBuilder url = new StringBuilder(base);
        char sep = '?';
        for (String[] kv : query) {
            url.append(sep).append(encode(kv[0])).append('=').append(encode(kv[1]));
            sep = '&';
        }
        return url.toString();
    }

    /**
     * Sign-up in steps, step 1: emails a code to the address. Always resolves to
     * {@code verification_sent}, also when the address already has an account. The request goes
     * to the region of {@code country} (and follows one {@code wrong_region} answer). A malformed
     * email throws {@code invalid_email} (status 0) before anything is sent.
     */
    public StatusResult startSignUp(String email, String country) {
        if (!Validators.isValidEmail(email)) {
            throw new FoxLoginException(0, "invalid_email", "Enter a valid email address.", false, null, null,
                    Map.of("field", "email"));
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("email", email);
        body.put("country", country);
        String host = signUpHost(country);
        try {
            post(op("client.sign_up.start"), body, Void.class, host);
        } catch (FoxLoginException e) {
            String next = wrongRegionHost(e);
            if (next == null) {
                throw e;
            }
            host = next;
            post(op("client.sign_up.start"), body, Void.class, host);
        }
        emailHosts.put(email.strip().toLowerCase(Locale.ROOT), host);
        return new StatusResult("verification_sent");
    }

    /**
     * Step 2 (optional): is the emailed code right? Resolves to {@code code_valid}; the code stays
     * usable for {@link #completeSignUp(String, String, String, String, Map)}.
     */
    public StatusResult checkSignUpCode(String email, String code) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("email", email);
        body.put("code", code);
        return orThrowEmpty(post(op("client.sign_up.code"), body, StatusResult.class, hostForEmail(email)));
    }

    /**
     * Step 3: creates the account with the code, the password, and optionally the name and the
     * values of the application's user fields ({@code null} leaves them out), and signs in. A
     * {@code phone} value that isn't an international number throws {@code invalid_field}
     * (status 0) before anything is sent.
     */
    public SignInResult completeSignUp(String email, String code, String password, String name, Map<String, Object> profile) {
        checkProfilePhone(profile);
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
        return completeSignIn(op("client.sign_up.complete"), body, hostForEmail(email));
    }

    /**
     * Whether the token of a password reset link ({@code prt_…}) is still usable: resolves to
     * {@code valid}. Sent to the region the token names.
     */
    public StatusResult checkPasswordResetLink(String token) {
        return orThrowEmpty(post(op("client.password_reset.link.check"), Map.of("token", token), StatusResult.class,
                hostOfToken(token, "prt")));
    }

    /** Sets the new password with the token of a reset link, ends all other sessions and signs in. */
    public SignInResult confirmPasswordResetLink(String token, String password) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("token", token);
        body.put("password", password);
        return completeSignIn(op("client.password_reset.link.confirm"), body, hostOfToken(token, "prt"));
    }

    /**
     * The signed-in user confirms it is them, with their {@code password} or a second-factor
     * {@code code} (TOTP, recovery or SMS; give exactly one, the other {@code null}). The stored
     * access token is replaced with a fresh one whose {@code auth_time} (and {@code mfa_time} for
     * a code) is now; the refresh token stays. Call it when your backend answers
     * {@code step_up_required} (see {@link TokenVerifier#requireFreshAuth}), then send the request
     * again. Both or neither throws {@code invalid_field} (status 0) before anything is sent.
     */
    public StepUpResult stepUp(String password, String code) {
        boolean hasPassword = password != null && !password.isEmpty();
        boolean hasCode = code != null && !code.isEmpty();
        if (hasPassword == hasCode) {
            throw new FoxLoginException(0, "invalid_field", "Give the password or a code, not both.", false, null, null,
                    Map.of("field", hasPassword ? "code" : "password"));
        }
        Map<String, Object> body = hasPassword ? Map.of("password", password) : Map.of("code", code);
        StepUpResponse r = orThrowEmpty(authed(op("client.step_up"), body, StepUpResponse.class));
        if (r.accessToken() != null && !r.accessToken().isEmpty()) {
            StoredSession s = session;
            if (s != null) {
                String sessionId = r.sessionId() != null && !r.sessionId().isEmpty() ? r.sessionId() : s.sessionId();
                persist(new StoredSession(s.host(), s.user(), s.refreshToken(), r.accessToken(),
                        System.currentTimeMillis() + r.expiresIn() * 1000L, sessionId, s.hostRegion()));
            }
        }
        return new StepUpResult(r.authTime(), r.amr(), r.mfa());
    }

    /**
     * What an invitation link ({@code fit_…} token) invites to: the application, the email, the
     * country, the fields to fill in and whether a password is needed. Sent to the region the
     * token names (following one {@code wrong_region} answer).
     */
    public InvitationInfo lookupInvitation(String token) {
        Map<String, Object> body = Map.of("token", token);
        String host = hostOfToken(token, "fit");
        try {
            return orThrowEmpty(post(op("client.invitations.lookup"), body, InvitationInfo.class, host));
        } catch (FoxLoginException e) {
            String next = wrongRegionHost(e);
            if (next == null) {
                throw e;
            }
            return orThrowEmpty(post(op("client.invitations.lookup"), body, InvitationInfo.class, next));
        }
    }

    /**
     * Accepts an invitation: creates the account (the email is already verified) and signs in.
     * {@code password} when {@link InvitationInfo#password()} asks for one; {@code null} leaves
     * {@code password}, {@code name} or {@code profile} out. A malformed {@code phone} value
     * throws {@code invalid_field} (status 0) before anything is sent.
     */
    public SignInResult acceptInvitation(String token, String password, String name, Map<String, Object> profile) {
        checkProfilePhone(profile);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("token", token);
        if (password != null) {
            body.put("password", password);
        }
        if (name != null) {
            body.put("name", name);
        }
        if (profile != null) {
            body.put("profile", profile);
        }
        String host = hostOfToken(token, "fit");
        try {
            return completeSignIn(op("client.invitations.accept"), body, host);
        } catch (FoxLoginException e) {
            String next = wrongRegionHost(e);
            if (next == null) {
                throw e;
            }
            return completeSignIn(op("client.invitations.accept"), body, next);
        }
    }

    /**
     * The URL that starts sign-in with {@code provider} ({@code google}, {@code microsoft},
     * {@code github} or {@code apple}); redirect the browser to it. The return is handled by
     * {@link #handleRedirect(String, String)}, the same way for every provider. Any other
     * provider throws {@code invalid_provider} (status 0, {@code details.field = "provider"}).
     *
     * @param state   returned unchanged on the redirect URI ({@code null} to leave out)
     * @param country used when the sign-in creates a new user ({@code null} to leave out)
     */
    public String oauthSignInUrl(String provider, String redirectUri, String state, String country) {
        if (!SOCIAL_PROVIDERS.contains(provider)) {
            throw new FoxLoginException(0, "invalid_provider", "Provider must be one of: google, microsoft, github, apple.",
                    false, null, null, Map.of("field", "provider"));
        }
        List<String[]> query = new java.util.ArrayList<>();
        query.add(new String[] {"publishable_key", publishableKey});
        query.add(new String[] {"redirect_uri", redirectUri});
        if (state != null && !state.isEmpty()) {
            query.add(new String[] {"state", state});
        }
        if (country != null && !country.isEmpty()) {
            query.add(new String[] {"country", country});
        }
        return buildUrl(entryHost() + op("oauth.start", "provider", provider).path(), query);
    }

    /**
     * Emails a sign-in link. {@code redirectUri} is the page of yours the link returns to (one of
     * the application's redirect URLs), with {@code fox_magic} and {@code fox_region} in the
     * query: {@link #handleRedirect(String)} signs in there. Always resolves to {@code link_sent}.
     */
    public StatusResult sendMagicLink(String email, String redirectUri) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("email", email);
        body.put("redirect_uri", redirectUri);
        StatusResult r = post(op("client.sign_in.magic_link"), body, StatusResult.class, hostForEmail(email));
        return r != null ? r : new StatusResult("link_sent");
    }

    /**
     * Signs in with the token of a magic link ({@code fox_magic}), at the region the link names
     * ({@code fox_region}; {@code null} uses the entry host). {@link #handleRedirect(String)} does
     * this for you. There is no state check: the link may be opened in another browser than the
     * one that asked for it.
     */
    public SignInResult signInWithMagicLink(String token, String region) {
        String host = region != null && !region.isBlank() ? hostOf(region) : entryHost();
        return completeSignIn(op("client.sign_in.magic_link.verify"), Map.of("token", token), host);
    }

    /**
     * Texts the code during a sign-in that returned {@link SignInResult.MfaRequired} with
     * {@code sms} in its factors. Then call {@link #verifyMfa(String, String, String)} with factor
     * {@code sms}.
     */
    public StatusResult sendMfaSmsCode(String mfaToken) {
        StatusResult r = post(op("client.sign_in.mfa.sms"), Map.of("mfa_token", mfaToken), StatusResult.class,
                mfaHost(mfaToken));
        return r != null ? r : new StatusResult("code_sent");
    }

    /**
     * Starts SMS two-factor setup: texts a code to {@code phone}. For the signed-in user
     * ({@code mfaToken} {@code null}), or with the {@code mfaToken} of
     * {@link SignInResult.MfaSetupRequired}. A malformed number throws {@code invalid_field}
     * (status 0) before anything is sent.
     */
    public StatusResult setupSmsMfa(String phone, String mfaToken) {
        String normalized = phone != null ? Validators.normalizePhone(phone) : null;
        if (normalized == null) {
            throw invalidPhone();
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("phone", normalized);
        StatusResult r = mfaCall(op("client.mfa.sms.setup"), body, mfaToken, StatusResult.class);
        return r != null ? r : new StatusResult("code_sent");
    }

    /**
     * Turns SMS two-factor on with the texted code. With {@code mfaToken} the waiting sign-in
     * finishes too: the session is stored and {@link SmsMfaEnabled#user()} is set.
     */
    public SmsMfaEnabled enableSmsMfa(String code, String mfaToken) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("code", code);
        SmsEnableResponse r = orThrowEmpty(mfaCall(op("client.mfa.sms.enable"), body, mfaToken, SmsEnableResponse.class));
        User user = null;
        if (mfaToken != null && r.user() != null && r.accessToken() != null) {
            String host = mfaHost(mfaToken);
            mfaHosts.remove(mfaToken);
            saveSession(r.user(), new TokenPair(r.sessionId(), r.accessToken(), r.refreshToken(), r.tokenType(), r.expiresIn()),
                    host);
            user = r.user();
        }
        return new SmsMfaEnabled(r.phone() != null ? r.phone() : "", user);
    }

    /** Texts a code to the signed-in user's two-factor phone (to remove the factor, or for {@link #stepUp}). */
    public StatusResult sendSmsMfaCode() {
        StatusResult r = mfaCall(op("client.mfa.sms.send"), new LinkedHashMap<>(), null, StatusResult.class);
        return r != null ? r : new StatusResult("code_sent");
    }

    /** Turns SMS two-factor off for the signed-in user; needs a current code. */
    public void removeSmsMfa(String code) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("code", code);
        mfaCall(op("client.mfa.sms.remove"), body, null, Void.class);
    }

    // Passkeys: Java has no WebAuthn prompt of its own. Hand PasskeyChallenge.options() to the
    // platform's authenticator API (in a browser: navigator.credentials.create / .get with its
    // publicKey) and send the credential's JSON (toJSON()) back as `credential` (any value
    // Jackson can serialise, such as a JsonNode or a Map).

    /** Step 1 of the signed-in user adding a passkey: the creation options. */
    public PasskeyChallenge startPasskeyRegistration() {
        return orThrowEmpty(authed(op("client.passkeys.register.start"), null, PasskeyChallenge.class));
    }

    /** Step 2: the authenticator's answer. {@code name} {@code null} lets the server name it. Returns the new passkey. */
    public Passkey finishPasskeyRegistration(String passkeyToken, Object credential, String name) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("passkey_token", passkeyToken);
        body.put("credential", credential);
        if (name != null && !name.isEmpty()) {
            body.put("name", name);
        }
        return orThrowEmpty(authed(op("client.passkeys.register.finish"), body, Passkey.class));
    }

    /** The signed-in user's passkeys. */
    public List<Passkey> listPasskeys() {
        PasskeyList list = authed(op("client.passkeys.list"), null, PasskeyList.class);
        return list != null && list.data() != null ? list.data() : List.of();
    }

    /** Renames one of the signed-in user's passkeys. */
    public Passkey renamePasskey(String id, String name) {
        return orThrowEmpty(authed(op("client.passkeys.update", "passkey_id", id), Map.of("name", name), Passkey.class));
    }

    /** Removes one of the signed-in user's passkeys. */
    public void deletePasskey(String id) {
        authed(op("client.passkeys.delete", "passkey_id", id), null, Void.class);
    }

    /** Starts a sign-in with a passkey, with no email typed: the request options. */
    public PasskeyChallenge startPasskeySignIn() {
        return orThrowEmpty(sendTo(entryHost(), op("client.sign_in.passkey"), null, null, PasskeyChallenge.class));
    }

    /** Sends the authenticator's answer and signs the user in. */
    public SignInResult finishPasskeySignIn(String passkeyToken, Object credential) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("passkey_token", passkeyToken);
        body.put("credential", credential);
        return completeSignIn(op("client.sign_in.passkey.verify"), body, entryHost());
    }

    /**
     * The request options for the user's passkey during a sign-in that returned
     * {@link SignInResult.MfaRequired} with {@code passkey} in its factors.
     */
    public PasskeyChallenge startPasskeyMfa(String mfaToken) {
        return orThrowEmpty(post(op("client.sign_in.mfa.passkey"), Map.of("mfa_token", mfaToken), PasskeyChallenge.class,
                mfaHost(mfaToken)));
    }

    /** Uses the passkey as the second factor: finishes the sign-in, stores the session and returns the user. */
    public User finishPasskeyMfa(String mfaToken, String passkeyToken, Object credential) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("mfa_token", mfaToken);
        body.put("passkey_token", passkeyToken);
        body.put("credential", credential);
        String host = mfaHost(mfaToken);
        Session s = orThrowEmpty(post(op("client.sign_in.mfa.passkey.verify"), body, Session.class, host));
        mfaHosts.remove(mfaToken);
        saveSession(s.user(), s.toTokenPair(), host);
        return s.user();
    }

    /** A random PKCE code verifier (43 characters) and its S256 challenge, for the hosted pages. */
    public static Pkce createPkce() {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        java.util.Base64.Encoder b64 = java.util.Base64.getUrlEncoder().withoutPadding();
        String verifier = b64.encodeToString(bytes);
        try {
            byte[] digest = java.security.MessageDigest.getInstance("SHA-256")
                    .digest(verifier.getBytes(StandardCharsets.US_ASCII));
            return new Pkce(verifier, b64.encodeToString(digest));
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is not available", e);
        }
    }

    /**
     * The URL of a page Fox Login hosts for the application; redirect the browser to it.
     * {@code page} is {@code sign-in} ({@code null} too), {@code sign-up} or
     * {@code reset-password}; {@code locale} {@code en}, {@code tr} or {@code de} ({@code null} to
     * leave out). Keep {@code state} (required) and the PKCE verifier; the page returns to
     * {@code redirectUri} with {@code code}, {@code state} and {@code fox_region} for
     * {@link #handleHostedRedirect}.
     */
    public String hostedSignInUrl(String redirectUri, String state, String codeChallenge, String page, String locale) {
        String p = page == null || page.isEmpty() ? "sign-in" : page;
        if (!HOSTED_PAGES.contains(p)) {
            throw new FoxLoginException(0, "invalid_field", "page must be sign-in, sign-up or reset-password.",
                    false, null, null, Map.of("field", "page"));
        }
        if (state == null || state.isEmpty()) {
            throw new FoxLoginException(0, "invalid_state", "state is required: keep it and compare it on return.");
        }
        List<String[]> query = new java.util.ArrayList<>();
        query.add(new String[] {"publishable_key", publishableKey});
        query.add(new String[] {"redirect_uri", redirectUri});
        query.add(new String[] {"state", state});
        query.add(new String[] {"code_challenge", codeChallenge});
        query.add(new String[] {"code_challenge_method", "S256"});
        if (locale != null && !locale.isEmpty()) {
            query.add(new String[] {"locale", locale});
        }
        return buildUrl(entryHost() + op("hosted." + p.replace('-', '_')).path(), query);
    }

    /**
     * Exchanges the code a hosted page returned for a session, at the region in
     * {@code fox_region} ({@code region}; {@code null} uses the entry host). A refusal is
     * {@code invalid_grant} (400) with {@code details.reason}.
     */
    public SignInResult exchangeHostedCode(String code, String codeVerifier, String redirectUri, String region) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("code", code);
        body.put("code_verifier", codeVerifier);
        body.put("redirect_uri", redirectUri);
        String host = region != null && !region.isBlank() ? hostOf(region) : entryHost();
        return completeSignIn(op("client.hosted.token"), body, host);
    }

    /**
     * Call on the page a hosted page returns to, with its full {@code url} and what you kept.
     * Returns {@code null} when the URL carries no {@code code}; throws {@code invalid_state}
     * (400) unless its {@code state} is {@code state}; otherwise exchanges the code at
     * {@code fox_region} and signs the user in.
     */
    public SignInResult handleHostedRedirect(String url, String state, String codeVerifier, String redirectUri) {
        Map<String, String> q = queryParams(url);
        String code = q.get("code");
        if (code == null || code.isEmpty()) {
            return null;
        }
        String returned = q.get("state");
        if (state == null || state.isEmpty() || returned == null || !java.security.MessageDigest.isEqual(
                returned.getBytes(StandardCharsets.UTF_8), state.getBytes(StandardCharsets.UTF_8))) {
            throw new FoxLoginException(400, "invalid_state", "The sign-in did not start in this browser. Start again.",
                    false, null, null, null);
        }
        return exchangeHostedCode(code, codeVerifier, redirectUri, q.get("fox_region"));
    }

    /**
     * The URL of the hosted sign-out page for the current session, at the user's region;
     * {@code null} when nobody is signed in or the stored session has no id (sessions stored
     * before 0.10.0). {@code state} and {@code locale} may be {@code null}.
     */
    public String hostedSignOutUrl(String redirectUri, String state, String locale) {
        StoredSession s = session;
        if (s == null || s.sessionId() == null || s.sessionId().isEmpty()) {
            return null;
        }
        List<String[]> query = new java.util.ArrayList<>();
        query.add(new String[] {"publishable_key", publishableKey});
        query.add(new String[] {"redirect_uri", redirectUri});
        query.add(new String[] {"session_id", s.sessionId()});
        if (state != null && !state.isEmpty()) {
            query.add(new String[] {"state", state});
        }
        if (locale != null && !locale.isEmpty()) {
            query.add(new String[] {"locale", locale});
        }
        return buildUrl(sessionHost(s) + op("hosted.sign_out").path(), query);
    }

    private <T> T post(Discovery.Resolved op, Object body, Class<T> type) {
        return post(op, body, type, entryHost());
    }

    private <T> T post(Discovery.Resolved op, Object body, Class<T> type, String host) {
        try {
            String json = mapper.writeValueAsString(body);
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(host + op.path()))
                    .header("X-Fox-Publishable-Key", publishableKey)
                    .header("Accept", "application/json")
                    .header("Content-Type", "application/json")
                    .method(op.method(), HttpRequest.BodyPublishers.ofString(json))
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
    /**
     * {@code host}: a host a region named for this account with {@code 409 wrong_region}
     * ({@code hostRegion} is set then). Without {@code hostRegion} it is the host the sign-in went
     * to, kept by older versions and not used: calls after sign-in go to the account's region.
     */
    record StoredSession(String host, User user, String refreshToken, String accessToken, long expiresAtMillis,
            String sessionId, String hostRegion) {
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
            List<String> factors,
            @JsonProperty("session_id") String sessionId,
            @JsonProperty("access_token") String accessToken,
            @JsonProperty("refresh_token") String refreshToken,
            @JsonProperty("token_type") String tokenType,
            @JsonProperty("expires_in") long expiresIn) {
    }

    /** {@code POST /v1/client/step_up}: a fresh access token and its authentication facts. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    record StepUpResponse(
            @JsonProperty("access_token") String accessToken,
            @JsonProperty("expires_in") long expiresIn,
            @JsonProperty("session_id") String sessionId,
            @JsonProperty("auth_time") long authTime,
            List<String> amr,
            boolean mfa) {
    }

    /** {@code POST /v1/client/mfa/sms/enable}: the phone, plus a session when finishing a sign-in. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    record SmsEnableResponse(
            String phone,
            User user,
            @JsonProperty("session_id") String sessionId,
            @JsonProperty("access_token") String accessToken,
            @JsonProperty("refresh_token") String refreshToken,
            @JsonProperty("token_type") String tokenType,
            @JsonProperty("expires_in") long expiresIn) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    record PasskeyList(List<Passkey> data) {
    }
}
