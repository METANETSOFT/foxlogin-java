package app.foxlogin;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Management API client for your backend. Mirrors the TypeScript reference SDK's
 * {@code FoxLoginAdmin} ({@code server.ts}).
 *
 * <p>Pass a secret key ({@code sk_live_…}) for one application, or an organization API key
 * ({@code fk_live_…}) for all applications. Creating applications needs an organization key.
 *
 * <pre>{@code
 * FoxLoginAdmin admin = FoxLoginAdmin.builder(System.getenv("FOXLOGIN_SECRET_KEY")).build();
 * User user = admin.users().create("app_...", "a@b.com", "DE", null, null, null, false);
 *
 * FoxLoginAdmin org = FoxLoginAdmin.builder(System.getenv("FOXLOGIN_API_KEY")).build(); // fk_live_...
 * Application app = org.applications().create("My App", "EU", null, null, null);
 * }</pre>
 */
public final class FoxLoginAdmin {

    private final String apiKey;
    private final String baseUrl;
    private final HttpClient httpClient;
    private final ObjectMapper mapper = new ObjectMapper();
    private final Applications applications = new Applications();
    private final Users users = new Users();

    /**
     * @param apiKey a secret key ({@code sk_live_…}) or an organization API key ({@code fk_live_…})
     * @throws FoxLoginException {@code invalid_api_key} when the key starts with neither
     *     {@code sk_} nor {@code fk_}
     */
    public FoxLoginAdmin(String apiKey) {
        this(apiKey, null, null);
    }

    /**
     * @param apiKey a secret key ({@code sk_live_…}) or an organization API key ({@code fk_live_…})
     * @param baseUrl overrides the Management API host; {@code null} for the default
     * @param httpClient the HTTP client to use; {@code null} for a new one
     * @throws FoxLoginException {@code invalid_api_key} when the key starts with neither
     *     {@code sk_} nor {@code fk_}
     */
    public FoxLoginAdmin(String apiKey, String baseUrl, HttpClient httpClient) {
        if (apiKey == null || !(apiKey.startsWith("sk_") || apiKey.startsWith("fk_"))) {
            throw new FoxLoginException(0, "invalid_api_key",
                    "Use a secret key (sk_live_…) or an organization API key (fk_live_…).",
                    false, null, null, null);
        }
        this.apiKey = apiKey;
        String resolved = baseUrl != null ? baseUrl : TokenVerifier.ISSUER;
        this.baseUrl = resolved.endsWith("/") ? resolved.substring(0, resolved.length() - 1) : resolved;
        this.httpClient = httpClient != null ? httpClient : HttpClient.newHttpClient();
    }

    /** Starts a builder with a secret key ({@code sk_live_…}) or an organization API key ({@code fk_live_…}). */
    public static Builder builder(String apiKey) {
        return new Builder(apiKey);
    }

    /** Builder for {@link FoxLoginAdmin}. */
    public static final class Builder {
        private final String apiKey;
        private String baseUrl;
        private HttpClient httpClient;

        private Builder(String apiKey) {
            this.apiKey = apiKey;
        }

        public Builder baseUrl(String baseUrl) {
            this.baseUrl = baseUrl;
            return this;
        }

        public Builder httpClient(HttpClient httpClient) {
            this.httpClient = httpClient;
            return this;
        }

        public FoxLoginAdmin build() {
            return new FoxLoginAdmin(apiKey, baseUrl, httpClient);
        }
    }

    public Applications applications() {
        return applications;
    }

    public Users users() {
        return users;
    }

    private <T> T call(String method, String path, Object body, Class<T> type) {
        try {
            HttpRequest.Builder requestBuilder = HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/v1" + path))
                    .header("Authorization", "Bearer " + apiKey)
                    .header("Accept", "application/json");
            if (body != null) {
                String json = mapper.writeValueAsString(body);
                requestBuilder.header("Content-Type", "application/json")
                        .method(method, HttpRequest.BodyPublishers.ofString(json));
            } else {
                requestBuilder.method(method, HttpRequest.BodyPublishers.noBody());
            }
            return HttpSupport.send(httpClient, mapper, requestBuilder.build(), type);
        } catch (JsonProcessingException e) {
            throw new RuntimeException(e);
        }
    }

    private static String encode(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8);
    }

    /** {@code admin.applications().create(...)} / {@code list()} / {@code get(appId)}. */
    public final class Applications {

        private Applications() {
        }

        public Application create(String name, String region, String sector, List<String> userCountries,
                CountryRestriction countryRestriction) {
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("name", name);
            body.put("region", region);
            body.put("sector", sector);
            body.put("user_countries", userCountries != null ? userCountries : List.of());
            body.put("country_restriction", countryRestriction);
            return call("POST", "/applications", body, Application.class);
        }

        public List<Application> list() {
            ApplicationsList result = call("GET", "/applications", null, ApplicationsList.class);
            return result != null ? result.data() : List.of();
        }

        public Application get(String appId) {
            return call("GET", "/applications/" + encode(appId), null, Application.class);
        }
    }

    /** {@code admin.users().create(appId, ...)} / {@code get(appId, userId)}. */
    public final class Users {

        private Users() {
        }

        public User create(String appId, String email, String country, String name, Map<String, String> labels,
                String password, boolean emailVerified) {
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("email", email);
            body.put("country", country);
            body.put("name", name);
            body.put("labels", labels != null ? labels : Map.of());
            body.put("password", password);
            body.put("email_verified", emailVerified);
            return call("POST", "/applications/" + encode(appId) + "/users", body, User.class);
        }

        public User get(String appId, String userId) {
            return call("GET", "/applications/" + encode(appId) + "/users/" + encode(userId), null, User.class);
        }
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    record ApplicationsList(List<Application> data) {
    }
}
