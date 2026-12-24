package app.foxlogin;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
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
 * <b>Internal, not part of the public API; may change in any release.</b> The machinery under
 * {@code app.foxlogin.frontend.FoxLoginFrontend} and its feature packages
 * ({@code app.foxlogin.frontend.social}, {@code .passkeys}, …): configuration, region routing,
 * the discovery document, sending requests, the stored session, tokens and refresh. It is public
 * only because Java packages cannot share package-private members; application code uses
 * {@code FoxLoginFrontend} (or {@link FoxLoginClient}) and the feature classes instead.
 *
 * <p>This class carries no feature code, so an application that does not use a feature class does
 * not reach that feature's classes (R8/ProGuard leave them out).
 */
public final class FrontendEngine {

    private static final Pattern PUBLISHABLE_KEY_PATTERN = Pattern.compile("^pk_(?:live|test)_([a-z]{2})_");
    private static final long EXPIRY_LEEWAY_MILLIS = 60_000L;
    private static final Pattern USER_REGION_PATTERN = Pattern.compile("^usr_([a-z]{2})(?:[1-9][0-9]*)?_");
    private static final Pattern TOKEN_REGION_PATTERN = Pattern.compile("^(prt|fit)_([a-z]{2})(?:[1-9][0-9]*)?_");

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
    /** Region (upper-case) -> host overrides from the {@code regionHosts} option. */
    private final Map<String, String> hostOverrides;
    /** The region of the publishable key ({@code EU} for {@code pk_live_eu_…}). */
    private final String entryRegion;
    /** Email (trimmed, lower-case) -> host of its region, from sign-up or {@code locate}. */
    private final Map<String, String> emailHosts = new ConcurrentHashMap<>();
    /** MFA token -> host that issued it. */
    private final Map<String, String> mfaHosts = new ConcurrentHashMap<>();
    /** The host that issued each requirements token. */
    private final Map<String, String> requirementsHosts = new ConcurrentHashMap<>();
    private final Object configLock = new Object();
    private volatile AppConfig config;
    /** Where the deployment's servers are and which one answers which operation. */
    private final Discovery discovery;

    /** Values the session storage refused to keep, by full key: this instance holds them instead. */
    private final Map<String, String> unstored = new ConcurrentHashMap<>();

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

    /** Internal: builds the engine from the frontend builder's options ({@code null} = default). */
    public static FrontendEngine create(String publishableKey, String baseUrl, Map<String, String> regionHosts,
            String discoveryUrl, List<String> allowedHosts, SessionStorage storage, HttpClient httpClient) {
        return new FrontendEngine(publishableKey, baseUrl, regionHosts, discoveryUrl, allowedHosts, storage, httpClient);
    }

    private FrontendEngine(String publishableKey, String optBaseUrl, Map<String, String> regionHosts,
            String discoveryUrl, List<String> allowedHosts, SessionStorage optStorage, HttpClient optHttpClient) {
        this.publishableKey = publishableKey;
        String resolvedBaseUrl = optBaseUrl != null
                ? optBaseUrl
                : "https://" + regionFromPublishableKey(publishableKey) + ".auth.foxlogin.app";
        this.baseUrl = resolvedBaseUrl.endsWith("/") ? resolvedBaseUrl.substring(0, resolvedBaseUrl.length() - 1) : resolvedBaseUrl;
        this.storage = optStorage != null ? optStorage : new MemorySessionStorage();
        this.httpClient = optHttpClient != null ? optHttpClient : HttpClient.newHttpClient();
        this.storageKey = "foxlogin:" + publishableKey.substring(0, Math.min(24, publishableKey.length()));
        Map<String, String> overrides = new HashMap<>();
        if (regionHosts != null) {
            regionHosts.forEach((region, host) -> overrides.put(region.toUpperCase(Locale.ROOT), stripSlash(host)));
        }
        if (optBaseUrl != null) {
            overrides.putIfAbsent(regionFromPublishableKey(publishableKey).toUpperCase(Locale.ROOT), this.baseUrl);
        }
        this.hostOverrides = Map.copyOf(overrides);
        Matcher entry = PUBLISHABLE_KEY_PATTERN.matcher(publishableKey);
        this.entryRegion = entry.find() ? entry.group(1).toUpperCase(Locale.ROOT) : "";
        List<String> trusted = new java.util.ArrayList<>(overrides.values());
        if (optBaseUrl != null) {
            trusted.add(this.baseUrl);
        }
        if (discoveryUrl != null) {
            trusted.add(discoveryUrl);
        }
        // FOXLOGIN_BASE_URL names the deployment root, where the document is read; region hosts
        // then come from the document. Explicit options win.
        this.envBase = optBaseUrl == null && discoveryUrl == null ? Discovery.envBaseUrl() : null;
        if (envBase != null) {
            trusted.add(envBase);
        }
        this.discovery = new Discovery(Discovery.documentUrl(
                discoveryUrl != null ? discoveryUrl : envBase != null ? envBase : this.baseUrl),
                httpClient, mapper, new HostPolicy(allowedHosts, trusted), storage, BuiltinOperations.CLIENT,
                Discovery.DEFAULT_ISSUER);
        loadSession();
    }

    // ---- configuration and hosts ----

    public String publishableKey() {
        return publishableKey;
    }

    public String baseUrl() {
        return baseUrl;
    }

    /**
     * The host signed-out calls go to: the {@code baseUrl} option or the publishable key's
     * region host; with {@code FOXLOGIN_BASE_URL} in effect, the entry region's host from the
     * discovery document read there.
     */
    public String entryHost() {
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
            return appConfig();
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** The application's public configuration, fetched once and cached (a failed fetch is not cached). */
    public AppConfig appConfig() {
        AppConfig cached = config;
        if (cached != null) {
            return cached;
        }
        synchronized (configLock) {
            if (config == null) {
                config = sendTo(entryHost(), op("client.app").resolved, null, null, AppConfig.class);
            }
            return config;
        }
    }

    /**
     * Host of a region: an override, the discovery document's, the application's map, or
     * {@code https://<region>.auth.foxlogin.app}.
     */
    public String hostOf(String region) {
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

    /** {@link #hostOf(String)} for a region given, else the entry host. */
    public String hostOfOrEntry(String region) {
        return region != null && !region.isBlank() ? hostOf(region) : entryHost();
    }

    /**
     * Where a new account of {@code country} signs up: its region's host, or the entry host when
     * the discovery document marks that region with a status other than {@code active}.
     */
    public String signUpHost(String country) {
        String region = regionForCountry(country);
        DiscoveryDocument.Region known = discovery.region(region);
        if (known != null && !known.active() && hostOverrides.get(region.toUpperCase(Locale.ROOT)) == null) {
            return entryHost();
        }
        return hostOf(region);
    }

    /** Which region a country's users are stored in (the application's map, else TR / EU). */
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

    /** Remembers that this address lives at {@code host} (after a sign-up went there). */
    public void rememberEmailHost(String email, String host) {
        emailHosts.put(email.strip().toLowerCase(Locale.ROOT), host);
    }

    /** The region host where this address signs in (asks {@code locate} once per address). */
    public String hostForEmail(String email) {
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

    /** The region host of the user with this phone number (asks {@code locate} once per number). */
    public String hostForPhone(String phone) {
        String normalized = Validators.normalizePhone(phone);
        String k = "phone:" + (normalized != null ? normalized : phone.strip());
        String known = emailHosts.get(k);
        if (known != null) {
            return known;
        }
        return locateHost("phone", phone, k);
    }

    /**
     * Remembers where an identifier lives (after a sign-up went there): {@code kind} is
     * {@code email}, {@code phone} or {@code username}.
     */
    public void rememberIdentifierHost(String kind, String value, String host) {
        if (value == null || host == null) {
            return;
        }
        switch (kind) {
            case "email" -> rememberEmailHost(value, host);
            case "phone" -> {
                String normalized = Validators.normalizePhone(value);
                emailHosts.put("phone:" + (normalized != null ? normalized : value.strip()), host);
            }
            case "username" -> emailHosts.put("username:" + value.strip().toLowerCase(Locale.ROOT), host);
            default -> {
            }
        }
    }

    /**
     * The region host of the account a sign-in box value names: an email, a phone number (also a
     * national number when the application sets {@code identifiers.default_calling_code}) or a
     * username (located only when the application takes usernames; the entry host otherwise).
     */
    public String hostForIdentifier(String identifier) {
        if (identifier == null) {
            return entryHost();
        }
        AppConfig cfg = appConfigOrNull();
        String cc = cfg != null && cfg.identifiers() != null ? cfg.identifiers().defaultCallingCode() : null;
        String[] parsed = Validators.identifierKind(identifier, cc);
        switch (parsed[0]) {
            case "email":
                return hostForEmail(parsed[1]);
            case "phone":
                return hostForPhone(parsed[1]);
            default:
                boolean usernames = cfg != null && ((cfg.signIn() != null && cfg.signIn().username())
                        || (cfg.identifiers() != null && cfg.identifiers().enabled("username")));
                return usernames ? hostForUsername(parsed[1]) : entryHost();
        }
    }

    /** The region host of the user with this username (asks {@code locate} once per username). */
    public String hostForUsername(String username) {
        String k = "username:" + username.strip().toLowerCase(Locale.ROOT);
        String known = emailHosts.get(k);
        if (known != null) {
            return known;
        }
        return locateHost("username", username, k);
    }

    private String locateHost(String field, String value, String cacheKey) {
        Located located;
        try {
            located = post(op("client.locate"), Map.of(field, value), Located.class, entryHost());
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

    /** The host of the region a token names ({@code prt_tr_…}, {@code fit_eu_…}), or the entry host. */
    public String hostOfToken(String token, String prefix) {
        Matcher m = TOKEN_REGION_PATTERN.matcher(token == null ? "" : token);
        return m.find() && m.group(1).equals(prefix) ? hostOf(m.group(2)) : entryHost();
    }

    /** The host to retry at for a 409 {@code wrong_region} answer, or {@code null}. */
    public String wrongRegionHost(FoxLoginException e) {
        if (!"wrong_region".equals(e.getCode()) || !(e.getDetails().get("host") instanceof String host) || host.isEmpty()) {
            return null;
        }
        Object region = e.getDetails().get("region");
        String override = region != null ? hostOverrides.get(region.toString().toUpperCase(Locale.ROOT)) : null;
        return override != null ? override : stripSlash(host);
    }

    /** The host that issued an MFA token (the entry host when unknown). */
    public String mfaHost(String mfaToken) {
        return mfaHosts.getOrDefault(mfaToken, entryHost());
    }

    /** The host that issued a requirements token (the entry host when unknown). */
    public String requirementsHost(String requirementsToken) {
        return requirementsHosts.getOrDefault(requirementsToken, entryHost());
    }

    /** Forgets an MFA token once its sign-in finished. */
    public void forgetMfaToken(String mfaToken) {
        mfaHosts.remove(mfaToken);
    }

    /** Host of the region the signed-in account lives in; the entry host when signed out. */
    public String accountHost() {
        return sessionHost(session);
    }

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

    // ---- discovery and generic requests ----

    /**
     * An operation of the discovery document (or the built-in table) with its path parameters
     * filled in. Resolving may start a background refresh of a stale document.
     */
    public Operation op(String id, Map<String, ?> params) {
        return new Operation(discovery.resolve(id, params, null));
    }

    /** {@link #op(String, Map)} without path parameters. */
    public Operation op(String id) {
        return op(id, null);
    }

    /** A resolved operation: its method and path. */
    public static final class Operation {
        private final Discovery.Resolved resolved;

        private Operation(Discovery.Resolved resolved) {
            this.resolved = resolved;
        }

        public String id() {
            return resolved.id();
        }

        public String method() {
            return resolved.method();
        }

        public String path() {
            return resolved.path();
        }
    }

    /** {@code base} (host + path) + {@code query} (name/value pairs, encoded). */
    public static String url(String base, List<String[]> query) {
        StringBuilder url = new StringBuilder(base);
        char sep = '?';
        for (String[] kv : query) {
            url.append(sep).append(encode(kv[0])).append('=').append(encode(kv[1]));
            sep = '&';
        }
        return url.toString();
    }

    /** See {@code FoxLoginFrontend#request}. */
    public Object request(String operation, Map<String, ?> params, Map<String, ?> query, Object body) {
        Discovery.Resolved resolved = discovery.resolve(operation, params, query);
        if (!"region".equals(resolved.server())) {
            throw Discovery.notCallable(resolved);
        }
        String token = getToken();
        if (token == null) {
            return sendTo(entryHost(), resolved, body, null, Object.class);
        }
        return atAccountHost(resolved, body, token, Object.class);
    }

    /** See {@code FoxLoginFrontend#operationUrl}. */
    public String operationUrl(String operation, Map<String, ?> params, Map<String, ?> query) {
        Discovery.Resolved resolved = discovery.resolve(operation, params, query);
        if (!"region".equals(resolved.server()) && !"hosted".equals(resolved.server())) {
            throw Discovery.notCallable(resolved);
        }
        return sessionHost(session) + resolved.path();
    }

    public DiscoveryDocument discoveryDocument() {
        return discovery.current();
    }

    public boolean refreshDiscovery() {
        return discovery.refresh();
    }

    /** For tests: the discovery engine. */
    Discovery discovery() {
        return discovery;
    }

    /**
     * Sends an operation to {@code host} with a JSON body ({@code null} body sends none) and the
     * bearer {@code token} when given.
     */
    public <T> T send(String host, Operation op, Object body, String token, Class<T> type) {
        return sendTo(host, op.resolved, body, token, type);
    }

    /** Posts {@code body} as JSON (always a body, also {@code null}) to {@code host}. */
    public <T> T post(Operation op, Object body, Class<T> type, String host) {
        Discovery.Resolved resolved = op.resolved;
        try {
            String json = mapper.writeValueAsString(body);
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(host + resolved.path()))
                    .header("X-Fox-Publishable-Key", publishableKey)
                    .header("Accept", "application/json")
                    .header("Content-Type", "application/json")
                    .method(resolved.method(), HttpRequest.BodyPublishers.ofString(json))
                    .build();
            return HttpSupport.send(httpClient, mapper, request, type);
        } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
            throw new RuntimeException(e);
        }
    }

    /** A call for the signed-in user, at their region. Throws {@code signed_out} (401) without a session. */
    public <T> T authed(Operation op, Object body, Class<T> type) {
        String token = getToken();
        if (token == null) {
            throw signedOut();
        }
        return atAccountHost(op.resolved, body, token, type);
    }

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

    // ---- session ----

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

    public AuthState state() {
        StoredSession s = session;
        return s == null ? new AuthState.SignedOut() : new AuthState.SignedIn(s.user());
    }

    public User user() {
        StoredSession s = session;
        return s == null ? null : s.user();
    }

    /** The stored session's id, or {@code null} (signed out, or stored before 0.10.0). */
    public String sessionId() {
        StoredSession s = session;
        return s == null || s.sessionId() == null || s.sessionId().isEmpty() ? null : s.sessionId();
    }

    public Runnable onChange(Consumer<AuthState> listener) {
        listeners.add(listener);
        return () -> listeners.remove(listener);
    }

    private void emit() {
        AuthState state = state();
        for (Consumer<AuthState> listener : listeners) {
            listener.accept(state);
        }
    }

    /**
     * Stores a session; {@code host} {@code null} keeps the current session's host. A new sign-in
     * ({@code host} given) drops a host learned from {@code wrong_region}.
     */
    public void saveSession(User user, TokenPair tokenPair, String host) {
        long expiresAt = System.currentTimeMillis() + tokenPair.expiresIn() * 1000L;
        StoredSession current = session;
        String h = host != null ? host : (current != null ? current.host() : null);
        String hostRegion = host == null && current != null ? current.hostRegion() : null;
        String sessionId = tokenPair.sessionId() != null && !tokenPair.sessionId().isEmpty()
                ? tokenPair.sessionId()
                : (current != null ? current.sessionId() : null);
        persist(new StoredSession(h, user, tokenPair.refreshToken(), tokenPair.accessToken(), expiresAt, sessionId, hostRegion));
    }

    /** Replaces the stored access token (step-up); the refresh token stays. No-op when signed out. */
    public void replaceAccessToken(String accessToken, long expiresIn, String sessionId) {
        StoredSession s = session;
        if (s != null) {
            String id = sessionId != null && !sessionId.isEmpty() ? sessionId : s.sessionId();
            persist(new StoredSession(s.host(), s.user(), s.refreshToken(), accessToken,
                    System.currentTimeMillis() + expiresIn * 1000L, id, s.hostRegion()));
        }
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

    /** Replaces the stored user (after a profile call). */
    public void updateStoredUser(User user) {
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
     * Posts a sign-in-shaped request and interprets the response: a session (stored,
     * {@link SignInResult.SignedIn}) or {@code mfa_required} / {@code mfa_setup_required}.
     */
    public SignInResult completeSignIn(Operation op, Map<String, Object> body, String host) {
        SignInResponse r = orThrowEmpty(post(op, body, SignInResponse.class, host));
        return interpretSignIn(r, host);
    }

    /**
     * Interprets a sign-in-shaped answer from {@code host}: a session (stored,
     * {@link SignInResult.SignedIn}), {@code mfa_required} / {@code mfa_setup_required}, or
     * {@code requirements} (nothing stored: a restricted token is never a session).
     */
    public SignInResult interpretSignIn(SignInResponse r, String host) {
        if ("requirements".equals(r.status())
                || (r.requirementsToken() != null && !r.requirementsToken().isEmpty())) {
            String token = r.requirementsToken() != null && !r.requirementsToken().isEmpty()
                    ? r.requirementsToken() : r.accessToken();
            String rHost = r.user() != null && r.user().region() != null ? hostOf(r.user().region()) : host;
            if (token != null) {
                requirementsHosts.put(token, rHost);
            }
            return new SignInResult.Requirements(r.requirements(), r.details(), token, r.expiresIn(), r.user());
        }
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

    /** Finishes an MFA step with a session answer: stores it and returns the user. */
    public User finishMfa(String mfaToken, Session s, String host) {
        forgetMfaToken(mfaToken);
        saveSession(s.user(), s.toTokenPair(), host);
        return s.user();
    }

    // ---- values a feature keeps next to the session ----

    /**
     * What a feature kept under {@code <storage key>:<name>} in the session storage, or
     * {@code null}. Read from the storage on every call, so another client on the same storage
     * finds it.
     */
    public String storedValue(String name) {
        String key = storageKey + ":" + name;
        String held = unstored.get(key);
        if (held != null) {
            return held;
        }
        try {
            return storage.get(key);
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Keeps {@code value} under {@code <storage key>:<name>} ({@code null} removes it). Best effort
     * like the session: when the storage fails, this instance holds the value.
     */
    public void storeValue(String name, String value) {
        String key = storageKey + ":" + name;
        unstored.remove(key);
        try {
            if (value == null) {
                storage.remove(key);
            } else {
                storage.set(key, value);
            }
        } catch (Exception e) {
            if (value != null) {
                unstored.put(key, value);
            }
        }
    }

    // ---- tokens ----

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
            TokenPair t = atAccountHost(op("client.token.refresh").resolved, body, null, TokenPair.class);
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

    public void signOut() {
        StoredSession s = session;
        String host = s != null ? sessionHost(s) : entryHost();
        clearSession();
        if (s != null) {
            try {
                post(op("client.sign_out"), Map.of("refresh_token", s.refreshToken()), Void.class, host);
            } catch (Exception ignored) {
                // already signed out locally; the server session expires on its own
            }
        }
    }

    // ---- small helpers shared by the frontend and its features ----

    public static FoxLoginException signedOut() {
        return new FoxLoginException(401, "signed_out", "Sign in first.");
    }

    public static FoxLoginException emptyResponse() {
        return new FoxLoginException(0, "empty_response", "The server returned an empty response.");
    }

    public static FoxLoginException invalidPhone() {
        return new FoxLoginException(0, "invalid_field", "phone: an international number such as +905321234567.",
                false, null, null, Map.of("field", "phone"));
    }

    /** Throws {@code invalid_field} for a non-empty {@code phone} value that isn't international. */
    public static void checkProfilePhone(Map<String, Object> profile) {
        Object phone = profile != null ? profile.get("phone") : null;
        if (phone instanceof String p && !p.isBlank() && Validators.normalizePhone(p) == null) {
            throw invalidPhone();
        }
    }

    public static <T> T orThrowEmpty(T value) {
        if (value == null) {
            throw emptyResponse();
        }
        return value;
    }

    /** The PKCE S256 challenge of a verifier: base64url (no padding) of its SHA-256. */
    public static String s256(String codeVerifier) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(codeVerifier.getBytes(StandardCharsets.US_ASCII));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is not available", e);
        }
    }

    public static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
    }

    /** Query parameters of a URL (first value of each name, decoded). */
    public static Map<String, String> queryParams(String url) {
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

    /**
     * {@code host}: a host a region named for this account with {@code 409 wrong_region}
     * ({@code hostRegion} is set then). Without {@code hostRegion} it is the host the sign-in went
     * to, kept by older versions and not used: calls after sign-in go to the account's region.
     */
    @JsonIgnoreProperties(ignoreUnknown = true)
    record StoredSession(String host, User user, String refreshToken, String accessToken, long expiresAtMillis,
            String sessionId, String hostRegion) {
    }

    /** {@code POST /v1/client/locate}: the region (and its host) where an address signs in. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    record Located(String region, String host) {
    }

    /**
     * Either a full {@link Session}, {@code {"status":"mfa_required","mfa_token"}} or
     * {@code {"status":"requirements", requirements, details, requirements_token}}. Internal.
     */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record SignInResponse(
            String status,
            User user,
            @JsonProperty("mfa_token") String mfaToken,
            List<String> factors,
            @JsonProperty("session_id") String sessionId,
            @JsonProperty("access_token") String accessToken,
            @JsonProperty("refresh_token") String refreshToken,
            @JsonProperty("token_type") String tokenType,
            @JsonProperty("expires_in") long expiresIn,
            List<String> requirements,
            Map<String, Object> details,
            @JsonProperty("requirements_token") String requirementsToken,
            String channel) {
    }
}
