package app.foxlogin;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executor;
import java.util.concurrent.Executors;
import java.util.function.LongSupplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Fetches, checks and caches a deployment's discovery document (SDK contract 0.11). One per
 * client. Fetched on first use; kept in memory (and in the session storage, for the end-user
 * client) for the {@code max-age} of its {@code Cache-Control}; after that calls are served from
 * the copy and it is revalidated in the background with {@code If-None-Match}. A failed fetch
 * (network, a status other than 200/304, a body that is not a version-1 document, a host outside
 * {@code foxlogin.app}) never fails a call: the last good copy is used, and without one the
 * built-in defaults. After a failure no new attempt is made for 30 seconds.
 */
final class Discovery {

    /**
     * The production issuer and Management API root ({@link TokenVerifier#ISSUER}); here so the
     * frontend does not reference the token verifier.
     */
    static final String DEFAULT_ISSUER = "https://api.foxlogin.app";

    /** The path every Fox Login host serves the document on. */
    static final String PATH = "/.well-known/foxlogin-configuration";
    static final long DEFAULT_MAX_AGE_SECONDS = 300;
    static final long FAILURE_COOLDOWN_MILLIS = 30_000;
    static final Duration FETCH_TIMEOUT = Duration.ofSeconds(5);

    private static final Pattern MAX_AGE = Pattern.compile("max-age\\s*=\\s*\"?(\\d+)");
    private static final Executor BACKGROUND = Executors.newCachedThreadPool(r -> {
        Thread t = new Thread(r, "foxlogin-discovery");
        t.setDaemon(true);
        return t;
    });

    private final String documentUrl;
    private final HttpClient http;
    private final ObjectMapper mapper;
    private final HostPolicy hosts;
    private final SessionStorage storage;
    private final String storageKey;
    private final Map<String, DiscoveryDocument.Operation> builtins;
    private final String defaultIssuer;
    private LongSupplier clock = System::currentTimeMillis;

    private final Object lock = new Object();
    private boolean loaded;
    private DiscoveryDocument doc;
    private JsonNode raw;
    private String etag;
    private long fetchedAt;
    private long maxAgeSeconds;
    private long lastFailureAt = Long.MIN_VALUE;
    private CompletableFuture<Void> inflight;

    Discovery(String documentUrl, HttpClient http, ObjectMapper mapper, HostPolicy hosts, SessionStorage storage,
            Map<String, DiscoveryDocument.Operation> builtins, String defaultIssuer) {
        this.documentUrl = documentUrl;
        this.http = http;
        this.mapper = mapper;
        this.hosts = hosts;
        this.storage = storage;
        this.storageKey = "foxlogin:discovery:" + documentUrl;
        this.builtins = builtins;
        this.defaultIssuer = defaultIssuer;
    }

    /** The environment variable that names the deployment root (e.g. staging). */
    public static final String BASE_URL_ENV = "FOXLOGIN_BASE_URL";

    /** Where environment variables are read; tests replace it. */
    static volatile java.util.function.UnaryOperator<String> environment = System::getenv;

    /**
     * {@code FOXLOGIN_BASE_URL} from the environment, trimmed and without trailing slashes;
     * {@code null} when unset, empty or not readable. It names the deployment root, where the
     * discovery document is served ({@code https://api-staging.foxlogin.app}).
     */
    static String envBaseUrl() {
        String v;
        try {
            v = environment.apply(BASE_URL_ENV);
        } catch (RuntimeException e) {
            return null;
        }
        if (v == null) {
            return null;
        }
        String u = v.trim().replaceAll("/+$", "");
        return u.isEmpty() ? null : u;
    }

    /** {@code base} (a host) plus {@link #PATH}, or {@code url} itself when it already names the document. */
    static String documentUrl(String url) {
        String u = DiscoveryDocument.trimSlash(url);
        return u.contains("/.well-known/") ? u : u + PATH;
    }

    /** For tests: a clock in milliseconds. */
    void setClock(LongSupplier clock) {
        this.clock = clock;
    }

    String documentUrl() {
        return documentUrl;
    }

    /**
     * The document to use now, or {@code null} for the built-in defaults. Blocks only when no
     * copy is held (first use); a stale copy is returned at once and revalidated in the
     * background.
     */
    DiscoveryDocument current() {
        CompletableFuture<Void> wait = null;
        synchronized (lock) {
            loadStored();
            long now = clock.getAsLong();
            if (doc != null) {
                if (now >= fetchedAt + maxAgeSeconds * 1000 && !coolingDown(now)) {
                    startFetch();
                }
                return doc;
            }
            if (coolingDown(now)) {
                return null;
            }
            wait = startFetch();
        }
        join(wait);
        synchronized (lock) {
            return doc;
        }
    }

    /** Fetches the document now and waits for it. Returns whether a usable copy is held afterwards. */
    boolean refresh() {
        CompletableFuture<Void> wait;
        synchronized (lock) {
            loadStored();
            wait = startFetch();
        }
        join(wait);
        synchronized (lock) {
            return doc != null;
        }
    }

    /**
     * Like {@link #refresh()} for a reason that may repeat (a token with an unknown key id): skipped
     * when the copy was fetched in the last 30 seconds or a fetch failed in that time.
     */
    void refreshSoon() {
        synchronized (lock) {
            long now = clock.getAsLong();
            if (coolingDown(now) || (doc != null && now - fetchedAt < FAILURE_COOLDOWN_MILLIS)) {
                return;
            }
        }
        refresh();
    }

    /** Waits for a background revalidation, if one is running. For tests. */
    void awaitIdle() {
        CompletableFuture<Void> f;
        synchronized (lock) {
            f = inflight;
        }
        join(f);
    }

    private boolean coolingDown(long now) {
        return lastFailureAt != Long.MIN_VALUE && now - lastFailureAt < FAILURE_COOLDOWN_MILLIS;
    }

    private static void join(CompletableFuture<Void> f) {
        if (f != null) {
            f.join();
        }
    }

    /**
     * Starts one fetch on a background thread, or returns the one already running. Called with
     * {@code lock} held; callers that need the result join it after releasing the lock.
     */
    private CompletableFuture<Void> startFetch() {
        if (inflight != null) {
            return inflight;
        }
        CompletableFuture<Void> f = CompletableFuture.runAsync(this::fetch, BACKGROUND);
        inflight = f;
        f.whenComplete((v, e) -> {
            synchronized (lock) {
                if (inflight == f) {
                    inflight = null;
                }
            }
        });
        return f;
    }

    private void fetch() {
        String sentEtag;
        synchronized (lock) {
            sentEtag = etag;
        }
        try {
            HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(documentUrl))
                    .timeout(FETCH_TIMEOUT)
                    .header("Accept", "application/json")
                    .GET();
            if (sentEtag != null) {
                request.header("If-None-Match", sentEtag);
            }
            HttpResponse<String> response = http.send(request.build(), HttpResponse.BodyHandlers.ofString());
            long now = clock.getAsLong();
            int status = response.statusCode();
            Optional<String> cacheControl = response.headers().firstValue("cache-control");
            if (status == 304) {
                synchronized (lock) {
                    if (doc == null) {
                        lastFailureAt = now;
                        return;
                    }
                    fetchedAt = now;
                    if (cacheControl.isPresent()) {
                        maxAgeSeconds = maxAge(cacheControl.get());
                    }
                    persist();
                }
                return;
            }
            if (status != 200) {
                failed(now);
                return;
            }
            JsonNode root = mapper.readTree(response.body());
            DiscoveryDocument parsed = DiscoveryDocument.parse(root, defaultIssuer);
            if (parsed == null || !hosts.allows(parsed)) {
                failed(now);
                return;
            }
            synchronized (lock) {
                doc = parsed;
                raw = root;
                etag = response.headers().firstValue("etag").orElse(null);
                fetchedAt = now;
                maxAgeSeconds = maxAge(cacheControl.orElse(null));
                lastFailureAt = Long.MIN_VALUE;
                persist();
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            failed(clock.getAsLong());
        } catch (Exception e) {
            failed(clock.getAsLong());
        }
    }

    private void failed(long now) {
        synchronized (lock) {
            lastFailureAt = now;
        }
    }

    /** {@code max-age} of a {@code Cache-Control} value: 300 when absent, 0 for no-store/no-cache. */
    static long maxAge(String cacheControl) {
        if (cacheControl == null) {
            return DEFAULT_MAX_AGE_SECONDS;
        }
        String cc = cacheControl.toLowerCase(Locale.ROOT);
        if (cc.contains("no-store") || cc.contains("no-cache")) {
            return 0;
        }
        Matcher m = MAX_AGE.matcher(cc);
        return m.find() ? Long.parseLong(m.group(1)) : DEFAULT_MAX_AGE_SECONDS;
    }

    /** Reads the copy kept in the session storage once (end-user client only). Called with {@code lock} held. */
    private void loadStored() {
        if (loaded) {
            return;
        }
        loaded = true;
        if (storage == null) {
            return;
        }
        try {
            String text = storage.get(storageKey);
            if (text == null) {
                return;
            }
            JsonNode stored = mapper.readTree(text);
            JsonNode document = stored.get("document");
            DiscoveryDocument parsed = DiscoveryDocument.parse(document, defaultIssuer);
            if (parsed == null || !hosts.allows(parsed)) {
                return;
            }
            doc = parsed;
            raw = document;
            etag = stored.hasNonNull("etag") ? stored.get("etag").asText() : null;
            fetchedAt = stored.path("fetched_at_ms").asLong(0);
            maxAgeSeconds = stored.path("max_age").asLong(0);
        } catch (Exception ignored) {
            // A stored copy that cannot be read is not used.
        }
    }

    /** Called with {@code lock} held. */
    private void persist() {
        if (storage == null || raw == null) {
            return;
        }
        try {
            ObjectNode stored = mapper.createObjectNode();
            stored.put("etag", etag);
            stored.put("fetched_at_ms", fetchedAt);
            stored.put("max_age", maxAgeSeconds);
            stored.set("document", raw);
            storage.set(storageKey, mapper.writeValueAsString(stored));
        } catch (Exception ignored) {
            // Best effort: the copy in memory is still used.
        }
    }

    // ---- Lookups -------------------------------------------------------------------------

    /** The operation: the document's, else the built-in table's, else {@code null}. */
    DiscoveryDocument.Operation operation(String id) {
        DiscoveryDocument d = current();
        DiscoveryDocument.Operation op = d != null ? d.operations().get(id) : null;
        return op != null ? op : builtins.get(id);
    }

    /** The region's entry in the document, or {@code null}. */
    DiscoveryDocument.Region region(String code) {
        DiscoveryDocument d = current();
        return d != null && code != null ? d.regions().get(code.toUpperCase(Locale.ROOT)) : null;
    }

    /** The document's Management API, or {@code null}. */
    String managementApi() {
        DiscoveryDocument d = current();
        return d != null ? d.managementApi() : null;
    }

    /** The document's issuer, or {@code null}. */
    String issuer() {
        DiscoveryDocument d = current();
        return d != null ? d.issuer() : null;
    }

    /** The document's key sets, or {@code null}. */
    List<String> jwksUris() {
        DiscoveryDocument d = current();
        return d != null && !d.jwksUris().isEmpty() ? d.jwksUris() : null;
    }

    // ---- Paths ---------------------------------------------------------------------------

    /** An operation with its path placeholders filled in. */
    record Resolved(String id, String method, String path, String server) {
    }

    /**
     * Looks an operation up and fills in its path. Throws {@code unknown_operation} when neither
     * the document nor the built-in table has it, {@code invalid_request} when a placeholder has
     * no value.
     */
    Resolved resolve(String id, Map<String, ?> params, Map<String, ?> query) {
        DiscoveryDocument.Operation op = operation(id);
        if (op == null) {
            throw new FoxLoginException(0, "unknown_operation", "Fox Login has no operation " + id + ".", false, null,
                    null, Map.of("operation", id));
        }
        StringBuilder path = new StringBuilder();
        String template = op.path();
        int i = 0;
        while (i < template.length()) {
            char c = template.charAt(i);
            int close = c == '{' ? template.indexOf('}', i) : -1;
            if (close < 0) {
                path.append(c);
                i++;
                continue;
            }
            String name = template.substring(i + 1, close);
            Object value = params != null ? params.get(name) : null;
            if (value == null) {
                throw new FoxLoginException(0, "invalid_request", "The operation " + id + " needs the path parameter "
                        + name + ".", false, null, null, Map.of("field", name));
            }
            path.append(encodeSegment(value.toString()));
            i = close + 1;
        }
        if (query != null && !query.isEmpty()) {
            char sep = '?';
            for (Map.Entry<String, ?> e : query.entrySet()) {
                if (e.getValue() == null) {
                    continue;
                }
                path.append(sep).append(encodeQuery(e.getKey())).append('=').append(encodeQuery(e.getValue().toString()));
                sep = '&';
            }
        }
        return new Resolved(id, op.method(), path.toString(), op.server());
    }

    /** {@code operation_not_callable}: the operation is served by a server the caller does not call. */
    static FoxLoginException notCallable(Resolved op) {
        return new FoxLoginException(0, "operation_not_callable", "The operation " + op.id() + " is served by the "
                + op.server() + " server, which this client does not call.", false, null, null,
                Map.of("operation", op.id(), "server", op.server()));
    }

    /** Path parameters from name/value pairs. */
    static Map<String, Object> params(String... kv) {
        Map<String, Object> m = new java.util.LinkedHashMap<>();
        for (int i = 0; i + 1 < kv.length; i += 2) {
            m.put(kv[i], kv[i + 1]);
        }
        return m;
    }

    /** Percent-encodes a path segment: only {@code A-Za-z0-9-._~} are left as they are. */
    static String encodeSegment(String value) {
        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        StringBuilder out = new StringBuilder();
        for (byte b : bytes) {
            int c = b & 0xff;
            if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.'
                    || c == '_' || c == '~') {
                out.append((char) c);
            } else {
                out.append('%').append(Character.toUpperCase(Character.forDigit(c >> 4, 16)))
                        .append(Character.toUpperCase(Character.forDigit(c & 0xf, 16)));
            }
        }
        return out.toString();
    }

    static String encodeQuery(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
    }
}
