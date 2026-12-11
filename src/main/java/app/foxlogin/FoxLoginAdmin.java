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
    private final Invitations invitations = new Invitations();
    private final Providers providers = new Providers();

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

    public Invitations invitations() {
        return invitations;
    }

    public Providers providers() {
        return providers;
    }

    private static String app(String appId, String rest) {
        return "/applications/" + encode(appId) + rest;
    }

    private static <T> T orThrowEmpty(T value) {
        if (value == null) {
            throw new FoxLoginException(0, "empty_response", "The server returned an empty response.");
        }
        return value;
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
        return URLEncoder.encode(s, StandardCharsets.UTF_8).replace("+", "%20");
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

        /**
         * Creates a user. Each value of {@code labels} is a string, a list of strings or a
         * {@link LabelValue}; {@code null} means no labels.
         *
         * @throws IllegalArgumentException when a label value is none of these
         */
        public User create(String appId, String email, String country, String name, Map<String, ?> labels,
                String password, boolean emailVerified) {
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("email", email);
            body.put("country", country);
            body.put("name", name);
            body.put("labels", labels != null ? LabelValue.mapOf(labels) : Map.of());
            body.put("password", password);
            body.put("email_verified", emailVerified);
            return call("POST", "/applications/" + encode(appId) + "/users", body, User.class);
        }

        public User get(String appId, String userId) {
            return call("GET", "/applications/" + encode(appId) + "/users/" + encode(userId), null, User.class);
        }

        /**
         * Many users of the application at once, from every region. Ids that belong to no user
         * of the application are in {@link UserBatch#notFound()}; {@link UserBatch#partial()} is
         * true when a region could not be asked.
         */
        public UserBatch batch(String appId, List<String> ids) {
            return orThrowEmpty(call("POST", app(appId, "/users/batch"), Map.of("ids", List.copyOf(ids)), UserBatch.class));
        }

        /** The passkeys of a user. */
        public List<Passkey> listPasskeys(String appId, String userId) {
            PasskeyList list = call("GET", app(appId, "/users/" + encode(userId) + "/passkeys"), null, PasskeyList.class);
            return list != null && list.data() != null ? list.data() : List.of();
        }

        /** Removes a passkey of a user. */
        public void deletePasskey(String appId, String userId, String passkeyId) {
            call("DELETE", app(appId, "/users/" + encode(userId) + "/passkeys/" + encode(passkeyId)), null, Void.class);
        }
    }

    /**
     * {@code admin.invitations()}: invite people to become users of an application. Fox Login
     * emails a link with a {@code fit_…} token; the person accepts it with
     * {@link FoxLoginClient#acceptInvitation}.
     */
    public final class Invitations {

        private Invitations() {
        }

        /**
         * Invites one person. {@code country} (ISO 3166-1 alpha-2) decides the region that stores
         * the invitation and the account; {@code name}, {@code profile} and {@code options} may be
         * {@code null}.
         */
        public UserInvitation create(String appId, String email, String country, String name, Map<String, Object> profile,
                InvitationOptions options) {
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("email", email);
            body.put("country", country);
            if (name != null) {
                body.put("name", name);
            }
            if (profile != null) {
                body.put("profile", profile);
            }
            if (options != null) {
                options.putInto(body);
            }
            return orThrowEmpty(call("POST", app(appId, "/invitations"), body, UserInvitation.class));
        }

        /**
         * Invites many addresses with the same settings. One address failing does not fail the
         * call: see each item's {@link BulkInvitationsResult.Item#status()}.
         */
        public BulkInvitationsResult bulk(String appId, List<String> emails, String country, InvitationOptions options) {
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("emails", List.copyOf(emails));
            body.put("country", country);
            if (options != null) {
                options.putInto(body);
            }
            return orThrowEmpty(call("POST", app(appId, "/invitations/bulk"), body, BulkInvitationsResult.class));
        }

        /**
         * The application's invitations, newest first. {@code status}: {@code pending},
         * {@code accepted}, {@code revoked} or {@code expired}; pass
         * {@link InvitationList#nextCursor()} as {@code cursor} for the next page. Every filter
         * may be {@code null}.
         */
        public InvitationList list(String appId, String status, String email, Integer limit, String cursor) {
            StringBuilder query = new StringBuilder();
            appendQuery(query, "status", status);
            appendQuery(query, "email", email);
            appendQuery(query, "limit", limit != null ? limit.toString() : null);
            appendQuery(query, "cursor", cursor);
            return orThrowEmpty(call("GET", app(appId, "/invitations") + query, null, InvitationList.class));
        }

        /** The first page of all invitations. */
        public InvitationList list(String appId) {
            return list(appId, null, null, null, null);
        }

        private void appendQuery(StringBuilder query, String name, String value) {
            if (value != null) {
                query.append(query.length() == 0 ? '?' : '&').append(name).append('=').append(encode(value));
            }
        }

        /** Fetches one invitation. */
        public UserInvitation get(String appId, String invitationId) {
            return orThrowEmpty(call("GET", app(appId, "/invitations/" + encode(invitationId)), null, UserInvitation.class));
        }

        /** Revokes a pending invitation: its link stops working. */
        public UserInvitation revoke(String appId, String invitationId) {
            return orThrowEmpty(call("POST", app(appId, "/invitations/" + encode(invitationId) + "/revoke"), null,
                    UserInvitation.class));
        }

        /** Sends the invitation email again. */
        public UserInvitation resend(String appId, String invitationId) {
            return orThrowEmpty(call("POST", app(appId, "/invitations/" + encode(invitationId) + "/resend"), null,
                    UserInvitation.class));
        }
    }

    /** {@code admin.providers()}: the social login providers of an application. */
    public final class Providers {

        private Providers() {
        }

        /** Every provider of the application and its state. */
        public List<SocialProvider> list(String appId) {
            SocialProviderList list = call("GET", app(appId, "/providers"), null, SocialProviderList.class);
            return list != null && list.data() != null ? list.data() : List.of();
        }

        /** One provider: {@code google}, {@code microsoft}, {@code github} or {@code apple}. */
        public SocialProvider get(String appId, String provider) {
            return orThrowEmpty(call("GET", app(appId, "/providers/" + encode(provider)), null, SocialProvider.class));
        }

        /**
         * Turns a provider on or off and sets its mode ({@code platform}: Fox Login's own app,
         * {@code custom}: yours, with credentials). Secrets are write-only: they are never
         * returned.
         */
        public SocialProvider update(String appId, String provider, ProviderUpdate update) {
            return orThrowEmpty(call("PUT", app(appId, "/providers/" + encode(provider)), update.toBody(),
                    SocialProvider.class));
        }
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    record ApplicationsList(List<Application> data) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    record PasskeyList(List<Passkey> data) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    record SocialProviderList(List<SocialProvider> data) {
    }
}
