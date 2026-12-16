package app.foxlogin;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Management API client for your backend. Mirrors the TypeScript reference SDK's
 * {@code FoxLoginAdmin} ({@code server.ts}). The server entry point's name for it is
 * {@link app.foxlogin.server.FoxLoginServer} (a subclass with the same API); this name stays.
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
public class FoxLoginAdmin {

    private final String apiKey;
    private final String baseUrl;
    private final HttpClient httpClient;
    private final ObjectMapper mapper = new ObjectMapper();
    private final Applications applications = new Applications();
    private final Users users = new Users();
    private final Invitations invitations = new Invitations();
    private final Providers providers = new Providers();
    private final Tokens tokens = new Tokens();
    private final Organization organization = new Organization();
    private final Links links = new Links();
    /** Where the Management API is and which path each operation has. */
    private final Discovery discovery;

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
     * @param baseUrl overrides the Management API host; {@code null} for the
     *     {@code FOXLOGIN_BASE_URL} environment variable when set, else the default
     * @param httpClient the HTTP client to use; {@code null} for a new one
     * @throws FoxLoginException {@code invalid_api_key} when the key starts with neither
     *     {@code sk_} nor {@code fk_}
     */
    public FoxLoginAdmin(String apiKey, String baseUrl, HttpClient httpClient) {
        this(apiKey, baseUrl, httpClient, null, null);
    }

    /** For {@link app.foxlogin.server.FoxLoginServer}: every builder option ({@code null} = default). */
    protected FoxLoginAdmin(String apiKey, String baseUrl, HttpClient httpClient, String discoveryUrl, List<String> allowedHosts) {
        if (apiKey == null || !(apiKey.startsWith("sk_") || apiKey.startsWith("fk_"))) {
            throw new FoxLoginException(0, "invalid_api_key",
                    "Use a secret key (sk_live_…) or an organization API key (fk_live_…).",
                    false, null, null, null);
        }
        this.apiKey = apiKey;
        // Explicit options win; then FOXLOGIN_BASE_URL (Management API base and document); then
        // the built-in host.
        if (baseUrl == null && discoveryUrl == null) {
            baseUrl = Discovery.envBaseUrl();
        }
        String resolved = baseUrl != null ? baseUrl : TokenVerifier.ISSUER;
        this.baseUrl = resolved.endsWith("/") ? resolved.substring(0, resolved.length() - 1) : resolved;
        this.httpClient = httpClient != null ? httpClient : HttpClient.newHttpClient();
        List<String> trusted = new java.util.ArrayList<>();
        if (baseUrl != null) {
            trusted.add(this.baseUrl);
        }
        if (discoveryUrl != null) {
            trusted.add(discoveryUrl);
        }
        this.discovery = new Discovery(Discovery.documentUrl(discoveryUrl != null ? discoveryUrl : this.baseUrl),
                this.httpClient, mapper, new HostPolicy(allowedHosts, trusted), null, BuiltinOperations.MANAGEMENT,
                TokenVerifier.ISSUER);
    }

    /** Starts a builder with a secret key ({@code sk_live_…}) or an organization API key ({@code fk_live_…}). */
    public static Builder builder(String apiKey) {
        return new Builder(apiKey);
    }

    /** Builder for {@link FoxLoginAdmin}. */
    public static class Builder {
        protected final String apiKey;
        protected String baseUrl;
        protected HttpClient httpClient;
        protected String discoveryUrl;
        protected List<String> allowedHosts;

        protected Builder(String apiKey) {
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

        /**
         * Where to read the discovery document from: a host ({@code /.well-known/foxlogin-configuration}
         * is added) or the document's full URL. Default: the Management API host ({@code baseUrl},
         * else the {@code FOXLOGIN_BASE_URL} environment variable, else
         * {@code https://api.foxlogin.app}). Its host is trusted for the host check.
         */
        public Builder discoveryUrl(String discoveryUrl) {
            this.discoveryUrl = discoveryUrl;
            return this;
        }

        /**
         * Hosts a discovery document may name besides {@code foxlogin.app} and its subdomains
         * (self-hosting, tests): {@code "auth.example.com"} or {@code "http://localhost"}.
         */
        public Builder allowedHosts(List<String> allowedHosts) {
            this.allowedHosts = allowedHosts;
            return this;
        }

        public FoxLoginAdmin build() {
            return new FoxLoginAdmin(apiKey, baseUrl, httpClient, discoveryUrl, allowedHosts);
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

    /** Server-side token verification by Fox Login; {@link TokenVerifier} stays the default. */
    public Tokens tokens() {
        return tokens;
    }

    /** Calls about the organization of an organization API key ({@code fk_live_…}). */
    /** {@code admin.links().verify(token, …)}: checks a Fox Login link token is not stale. */
    public Links links() {
        return links;
    }

    public Organization organization() {
        return organization;
    }

    private static <T> T orThrowEmpty(T value) {
        if (value == null) {
            throw new FoxLoginException(0, "empty_response", "The server returned an empty response.");
        }
        return value;
    }

    /**
     * Calls any operation of the Management API by its {@code operationId} (see the discovery
     * document), also one newer than this SDK, with the key as Bearer token. Errors are
     * {@link FoxLoginException}s like the typed methods'.
     *
     * @param operation an {@code operationId}, e.g. {@code webhooks.list}
     * @param params    path parameters ({@code {name}} placeholders), or {@code null}
     * @param query     query parameters, or {@code null}
     * @param body      a JSON-serializable body, or {@code null}
     * @return the decoded JSON answer (maps, lists, strings, numbers, booleans), {@code null} when empty
     * @throws FoxLoginException {@code unknown_operation}, {@code operation_not_callable} (not a
     *     Management API operation) or {@code invalid_request} (missing path parameter)
     */
    public Object request(String operation, Map<String, ?> params, Map<String, ?> query, Object body) {
        return call(operation, params, query, body, Object.class);
    }

    /** {@link #request(String, Map, Map, Object)} without query and body. */
    public Object request(String operation, Map<String, ?> params) {
        return request(operation, params, null, null);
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

    private <T> T call(String operation, Map<String, ?> params, Object body, Class<T> type) {
        return call(operation, params, null, body, type);
    }

    private <T> T call(String operation, Map<String, ?> params, Map<String, ?> query, Object body, Class<T> type) {
        Discovery.Resolved op = discovery.resolve(operation, params, query);
        if (!"management".equals(op.server())) {
            throw Discovery.notCallable(op);
        }
        String host = discovery.managementApi();
        String method = op.method();
        try {
            HttpRequest.Builder requestBuilder = HttpRequest.newBuilder()
                    .uri(URI.create((host != null ? host : baseUrl) + op.path()))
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

    /** {@code admin.applications().create(...)} / {@code list()} / {@code get(appId)}. */
    public final class Applications {

        private Applications() {
        }

        public Application create(String name, String region, String sector, List<String> userCountries,
                CountryRestriction countryRestriction) {
            return create(name, region, sector, userCountries, countryRestriction, null);
        }

        /**
         * Creates an application whose session tokens are signed with {@code tokenAlg}:
         * {@code EdDSA} (the default, also when {@code null}) or {@code ML-DSA-44}.
         */
        public Application create(String name, String region, String sector, List<String> userCountries,
                CountryRestriction countryRestriction, String tokenAlg) {
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("name", name);
            body.put("region", region);
            body.put("sector", sector);
            body.put("user_countries", userCountries != null ? userCountries : List.of());
            body.put("country_restriction", countryRestriction);
            if (tokenAlg != null) {
                body.put("token_alg", tokenAlg);
            }
            return call("applications.create", null, body, Application.class);
        }

        /**
         * Changes an application ({@code PATCH /v1/applications/{app_id}}), e.g. turns username
         * sign-in on with {@link ApplicationUpdate.Builder#usernameSignIn(boolean)}.
         *
         * @throws FoxLoginException {@code username_field_off} (400) when username sign-in is
         *     turned on while the {@code username} user field is off
         */
        public Application update(String appId, ApplicationUpdate update) {
            return orThrowEmpty(call("applications.update", Discovery.params("app_id", appId), update.toBody(), Application.class));
        }

        public List<Application> list() {
            ApplicationsList result = call("applications.list", null, null, ApplicationsList.class);
            return result != null ? result.data() : List.of();
        }

        public Application get(String appId) {
            return call("applications.get", Discovery.params("app_id", appId), null, Application.class);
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
            return call("users.create", Discovery.params("app_id", appId), body, User.class);
        }

        /**
         * Creates a user with an email, a phone number and/or a username ({@link UserCreate}).
         *
         * @throws FoxLoginException {@code missing_identifier} (400), {@code identifier_taken} (409)
         */
        public User create(String appId, UserCreate user) {
            return orThrowEmpty(call("users.create", Discovery.params("app_id", appId), user.toBody(), User.class));
        }

        /**
         * Replaces all of the user's labels ({@code PUT …/users/{user_id}/labels}); an empty map
         * removes them. Each value is a string, a list of strings or a {@link LabelValue}. End
         * users cannot pick labels at sign-up: show the choices in your app and call this from
         * your backend.
         *
         * @return the labels after the change
         */
        public Map<String, LabelValue> setLabels(String appId, String userId, Map<String, ?> labels) {
            Map<String, LabelValue> body = LabelValue.mapOf(labels != null ? labels : Map.of());
            Map<String, Object> out = rawCall("users.labels.set", Discovery.params("app_id", appId, "user_id", userId), body);
            return out.isEmpty() ? body : LabelValue.mapOf(out);
        }

        /** The user's identifiers (every kind, with verified / primary / source / state). */
        public List<Identifier> listIdentifiers(String appId, String userId) {
            Map<String, Object> raw = rawCall("users.identifiers.list", Discovery.params("app_id", appId, "user_id", userId), null);
            Object list = raw.containsKey("identifiers") ? raw.get("identifiers") : raw.get("data");
            if (list == null) {
                return List.of();
            }
            return mapper.convertValue(list, mapper.getTypeFactory().constructCollectionType(List.class, Identifier.class));
        }

        /**
         * Adds an identifier as the owner ({@code kind} {@code email}, {@code phone} or
         * {@code username}). It starts unverified unless {@code verified}; existing channels are
         * notified first.
         */
        public ManagedIdentifierResult addIdentifier(String appId, String userId, String kind, String value, Boolean verified) {
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("kind", kind);
            body.put("value", value);
            if (verified != null) {
                body.put("verified", verified);
            }
            return managed(rawCall("users.identifiers.create", Discovery.params("app_id", appId, "user_id", userId), body));
        }

        /** Changes an identifier as the owner: {@code changes} such as {@code value}, {@code verified}, {@code primary}. */
        public ManagedIdentifierResult updateIdentifier(String appId, String userId, String identifierId, Map<String, Object> changes) {
            return managed(rawCall("users.identifiers.update",
                    Discovery.params("app_id", appId, "user_id", userId, "identifier_id", identifierId), changes));
        }

        /**
         * Removes an identifier as the owner.
         *
         * @throws FoxLoginException {@code last_identifier} / {@code required_identifier} (409)
         */
        public ManagedIdentifierResult deleteIdentifier(String appId, String userId, String identifierId) {
            return managed(rawCall("users.identifiers.delete",
                    Discovery.params("app_id", appId, "user_id", userId, "identifier_id", identifierId), null));
        }

        /** Lifts a dispute freeze on the user's identifiers. */
        public ManagedIdentifierResult unfreeze(String appId, String userId) {
            return managed(rawCall("users.unfreeze", Discovery.params("app_id", appId, "user_id", userId), Map.of()));
        }

        public User get(String appId, String userId) {
            return call("users.get", Discovery.params("app_id", appId, "user_id", userId), null, User.class);
        }

        /**
         * Many users of the application at once, from every region. Ids that belong to no user
         * of the application are in {@link UserBatch#notFound()}; {@link UserBatch#partial()} is
         * true when a region could not be asked.
         */
        public UserBatch batch(String appId, List<String> ids) {
            return orThrowEmpty(call("users.batch", Discovery.params("app_id", appId), Map.of("ids", List.copyOf(ids)), UserBatch.class));
        }

        /** The passkeys of a user. */
        public List<Passkey> listPasskeys(String appId, String userId) {
            PasskeyList list = call("users.passkeys.list", Discovery.params("app_id", appId, "user_id", userId), null, PasskeyList.class);
            return list != null && list.data() != null ? list.data() : List.of();
        }

        /** Removes a passkey of a user. */
        public void deletePasskey(String appId, String userId, String passkeyId) {
            call("users.passkeys.delete", Discovery.params("app_id", appId, "user_id", userId, "passkey_id", passkeyId), null, Void.class);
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
            return orThrowEmpty(call("invitations.create", Discovery.params("app_id", appId), body, UserInvitation.class));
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
            return orThrowEmpty(call("invitations.create_bulk", Discovery.params("app_id", appId), body, BulkInvitationsResult.class));
        }

        /**
         * The application's invitations, newest first. {@code status}: {@code pending},
         * {@code accepted}, {@code revoked} or {@code expired}; pass
         * {@link InvitationList#nextCursor()} as {@code cursor} for the next page. Every filter
         * may be {@code null}.
         */
        public InvitationList list(String appId, String status, String email, Integer limit, String cursor) {
            Map<String, Object> query = new LinkedHashMap<>();
            query.put("status", status);
            query.put("email", email);
            query.put("limit", limit);
            query.put("cursor", cursor);
            return orThrowEmpty(call("invitations.list", Discovery.params("app_id", appId), query, null, InvitationList.class));
        }

        /** The first page of all invitations. */
        public InvitationList list(String appId) {
            return list(appId, null, null, null, null);
        }

        /** Fetches one invitation. */
        public UserInvitation get(String appId, String invitationId) {
            return orThrowEmpty(call("invitations.get", Discovery.params("app_id", appId, "invitation_id", invitationId), null, UserInvitation.class));
        }

        /** Revokes a pending invitation: its link stops working. */
        public UserInvitation revoke(String appId, String invitationId) {
            return orThrowEmpty(call("invitations.revoke", Discovery.params("app_id", appId, "invitation_id", invitationId), null,
                    UserInvitation.class));
        }

        /** Sends the invitation email again. */
        public UserInvitation resend(String appId, String invitationId) {
            return orThrowEmpty(call("invitations.resend", Discovery.params("app_id", appId, "invitation_id", invitationId), null,
                    UserInvitation.class));
        }
    }

    /** {@code admin.providers()}: the social login providers of an application. */
    public final class Providers {

        private Providers() {
        }

        /** Every provider of the application and its state. */
        public List<SocialProvider> list(String appId) {
            SocialProviderList list = call("applications.providers.list", Discovery.params("app_id", appId), null, SocialProviderList.class);
            return list != null && list.data() != null ? list.data() : List.of();
        }

        /** One provider: {@code google}, {@code microsoft}, {@code github} or {@code apple}. */
        public SocialProvider get(String appId, String provider) {
            return orThrowEmpty(call("applications.providers.get", Discovery.params("app_id", appId, "provider", provider), null, SocialProvider.class));
        }

        /**
         * Turns a provider on or off and sets its mode ({@code platform}: Fox Login's own app,
         * {@code custom}: yours, with credentials). Secrets are write-only: they are never
         * returned.
         */
        public SocialProvider update(String appId, String provider, ProviderUpdate update) {
            return orThrowEmpty(call("applications.providers.set", Discovery.params("app_id", appId, "provider", provider), update.toBody(),
                    SocialProvider.class));
        }
    }

    /**
     * {@code admin.tokens()}: Fox Login verifies a session token for you. Server only: never call
     * it from a browser or an app (Fox Login refuses requests carrying {@code Origin} or
     * {@code Sec-Fetch-Site} with {@code 403 secret_key_in_browser}). Verify locally with
     * {@link TokenVerifier} by default (EdDSA and ML-DSA-44); this is a fallback for platforms that
     * cannot verify an algorithm locally.
     */
    public final class Tokens {

        private Tokens() {
        }

        /**
         * {@code POST /v1/applications/{app_id}/tokens/verify}, scope {@code users:read}. Like
         * local verification, it does not check whether the session was revoked.
         *
         * @throws FoxLoginException {@code 401} when the token is not valid; {@code 403
         *     requirements_pending} for a restricted requirements token
         */
        public TokenVerification verify(String appId, String token) {
            TokenVerification v = orThrowEmpty(call("applications.tokens.verify", Discovery.params("app_id", appId),
                    Map.of("token", token), TokenVerification.class));
            // A requirements token is never a signed-in session (the server refuses it too).
            if (v.claims().get("req") instanceof List<?> req && !req.isEmpty()) {
                throw TokenVerifier.requirementsPending(req.stream().map(String::valueOf).toList());
            }
            return v;
        }
    }

    /** {@code admin.links()}: Fox Login link tokens. */
    public final class Links {

        private Links() {
        }

        /**
         * {@code POST /v1/links/verify} (secret key only): whether a link token still points at
         * the same user and value. {@code expectEmail} / {@code expectUserId} (may be {@code null})
         * also require that address / user.
         *
         * @throws FoxLoginException {@code link_stale} (410) when the value or the user changed
         */
        public LinkVerification verify(String token, String expectEmail, String expectUserId) {
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("token", token);
            if (expectEmail != null) {
                body.put("expect_email", expectEmail);
            }
            if (expectUserId != null) {
                body.put("expect_user_id", expectUserId);
            }
            return orThrowEmpty(call("links.verify", null, body, LinkVerification.class));
        }

        /** {@link #verify(String, String, String)} without expectations. */
        public LinkVerification verify(String token) {
            return verify(token, null, null);
        }
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> rawCall(String operation, Map<String, ?> params, Object body) {
        Map<String, Object> raw = call(operation, params, body, Map.class);
        return raw != null ? raw : Map.of();
    }

    @SuppressWarnings("unchecked")
    private ManagedIdentifierResult managed(Map<String, Object> raw) {
        String status = raw.get("status") instanceof String st ? st : null;
        Map<String, Object> request = raw.get("request") instanceof Map<?, ?> m ? (Map<String, Object>) m : null;
        Identifier identifier = null;
        Object idn = raw.get("identifier");
        if (idn instanceof Map<?, ?>) {
            identifier = mapper.convertValue(idn, Identifier.class);
        } else if (raw.get("id") instanceof String && raw.get("kind") instanceof String) {
            identifier = mapper.convertValue(raw, Identifier.class);
        }
        return new ManagedIdentifierResult(status, request, identifier, raw);
    }

    /** {@code admin.organization()}: needs an organization API key ({@code fk_live_…}). */
    public final class Organization {

        private Organization() {
        }

        /**
         * {@code POST /v1/claim-link}: for an organization an AI agent opened over MCP, the link
         * where a person claims it.
         *
         * @throws FoxLoginException {@code already_claimed} (409), {@code not_agent_account} (404)
         */
        public ClaimLink claimLink() {
            return orThrowEmpty(call("organization.claim_link", null, null, ClaimLink.class));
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
