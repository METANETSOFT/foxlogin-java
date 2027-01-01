package app.foxlogin;

import app.foxlogin.frontend.FoxLoginFrontend;
import app.foxlogin.frontend.hosted.Hosted;
import app.foxlogin.frontend.identifiers.Identifiers;
import app.foxlogin.frontend.invitations.Invitations;
import app.foxlogin.frontend.magiclink.MagicLink;
import app.foxlogin.frontend.mfa.Mfa;
import app.foxlogin.frontend.passkeys.Passkeys;
import app.foxlogin.frontend.sms.Sms;
import app.foxlogin.frontend.social.Social;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

import java.net.http.HttpClient;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

/**
 * The all-in-one end-user client: {@link FoxLoginFrontend} (the core) with every feature as a
 * method. One instance per application. Mirrors the TypeScript reference SDK's {@code FoxLogin}.
 *
 * <pre>{@code
 * FoxLoginClient fox = FoxLoginClient.builder("pk_live_eu_...").build();
 * fox.signUp("a@b.com", "password", "TR", null);
 * fox.verifySignUp("a@b.com", "123456");
 * String token = fox.getToken(); // send to your backend as Bearer
 * }</pre>
 *
 * <p>Each feature method is the same-named static function of a feature class, called with the
 * core client: {@code fox.listPasskeys()} is {@code Passkeys.listPasskeys(fox.frontend())}. An
 * application that wants only some features uses {@link FoxLoginFrontend} and those classes
 * ({@code app.foxlogin.frontend.social}, {@code .magiclink}, {@code .passkeys}, {@code .mfa},
 * {@code .sms}, {@code .hosted}, {@code .invitations}); R8/ProGuard then leave the others out.
 * This class references all of them.
 *
 * <p>Users are stored in their country's region (Türkiye -> TR, every other country -> EU). The
 * client sends each call to the right region: sign-up to the country's region, sign-in, codes and
 * password reset to the region that has the address ({@code /v1/client/locate}), session calls
 * (refresh, sign-out, 2FA, profile) to the signed-in user's region.
 */
public final class FoxLoginClient {

    private final FoxLoginFrontend core;

    /** {@code pk_live_eu_...} -> {@code eu}. */
    public static String regionFromPublishableKey(String publishableKey) {
        return FrontendEngine.regionFromPublishableKey(publishableKey);
    }

    public static Builder builder(String publishableKey) {
        return new Builder(publishableKey);
    }

    /** Builder for {@link FoxLoginClient}; the options of {@link FoxLoginFrontend.Builder}. */
    public static final class Builder {
        private final FoxLoginFrontend.Builder inner;

        private Builder(String publishableKey) {
            this.inner = FoxLoginFrontend.builder(publishableKey);
        }

        /**
         * Override the entry region host (tests, self-hosting): the host of the publishable key's
         * region, used for app config, locate and availability checks. Unless
         * {@link #regionHosts(Map)} names that region too, it also serves as that region's host.
         */
        public Builder baseUrl(String baseUrl) {
            inner.baseUrl(baseUrl);
            return this;
        }

        /**
         * Override region hosts (tests, self-hosting), e.g.
         * {@code Map.of("EU", "http://localhost:8081", "TR", "http://localhost:8082")}. Keys are
         * regions (case-insensitive); overrides win over the hosts Fox Login reports.
         */
        public Builder regionHosts(Map<String, String> regionHosts) {
            inner.regionHosts(regionHosts);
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
            inner.discoveryUrl(discoveryUrl);
            return this;
        }

        /**
         * Hosts a discovery document may name besides {@code foxlogin.app} and its subdomains
         * (self-hosting, tests): {@code "auth.example.com"} (https, and names under it) or
         * {@code "http://localhost"}. {@code http} is accepted only for {@code localhost} and
         * {@code 127.0.0.1}. A document naming any other host is not used.
         */
        public Builder allowedHosts(List<String> allowedHosts) {
            inner.allowedHosts(allowedHosts);
            return this;
        }

        /** Where to persist the session. Defaults to {@link MemorySessionStorage}. */
        public Builder storage(SessionStorage storage) {
            inner.storage(storage);
            return this;
        }

        /** Override the {@link HttpClient} used for requests (tests, custom timeouts/proxies). */
        public Builder httpClient(HttpClient httpClient) {
            inner.httpClient(httpClient);
            return this;
        }

        public FoxLoginClient build() {
            return new FoxLoginClient(inner.build());
        }
    }

    private FoxLoginClient(FoxLoginFrontend core) {
        this.core = core;
    }

    /**
     * The core client underneath (same session and settings), for the feature functions of
     * {@code app.foxlogin.frontend.*}.
     */
    public FoxLoginFrontend frontend() {
        return core;
    }

    /** For tests: the discovery engine. */
    Discovery discovery() {
        return core.engine().discovery();
    }

    // ---- core (FoxLoginFrontend) ----

    public String getBaseUrl() {
        return core.getBaseUrl();
    }

    /** See {@link FoxLoginFrontend#request(String, Map, Map, Object)}. */
    public Object request(String operation, Map<String, ?> params, Map<String, ?> query, Object body) {
        return core.request(operation, params, query, body);
    }

    /** {@link #request(String, Map, Map, Object)} without query and body. */
    public Object request(String operation, Map<String, ?> params) {
        return core.request(operation, params);
    }

    /** See {@link FoxLoginFrontend#operationUrl(String, Map, Map)}. */
    public String operationUrl(String operation, Map<String, ?> params, Map<String, ?> query) {
        return core.operationUrl(operation, params, query);
    }

    /** The discovery document in use, or {@code null} while the built-in defaults are used. */
    public DiscoveryDocument discoveryDocument() {
        return core.discoveryDocument();
    }

    /** Fetches the discovery document now. Returns whether a usable copy is held afterwards. */
    public boolean refreshDiscovery() {
        return core.refreshDiscovery();
    }

    /** Which region a country's users are stored in (the application's map, else TR / EU). */
    public String regionForCountry(String country) {
        return core.regionForCountry(country);
    }

    /** The host of the region the signed-in user's account lives in (the entry host when signed out). */
    public String accountHost() {
        return core.accountHost();
    }

    public AuthState getState() {
        return core.getState();
    }

    public User getUser() {
        return core.getUser();
    }

    public Runnable onChange(Consumer<AuthState> listener) {
        return core.onChange(listener);
    }

    public SignUpResult signUp(String email, String password, String country, String name) {
        return signUp(email, password, country, name, null);
    }

    public SignUpResult signUp(String email, String password, String country, String name, Map<String, Object> profile) {
        return new SignUpResult(core.signUp(email, password, country, name, profile).status());
    }

    /** See {@link FoxLoginFrontend#signUp(SignUpRequest)}. */
    public SignUpOutcome signUp(SignUpRequest request) {
        return core.signUp(request);
    }

    /** See {@link FoxLoginFrontend#verifySignUp(IdentifierInput, String)}. */
    public SignInResult verifySignUp(IdentifierInput who, String code) {
        return core.verifySignUp(who, code);
    }

    public StatusResult startSignUp(IdentifierInput who, String country) {
        return core.startSignUp(who, country);
    }

    public StatusResult checkSignUpCode(IdentifierInput who, String code) {
        return core.checkSignUpCode(who, code);
    }

    public SignInResult completeSignUp(SignUpRequest request, String code) {
        return core.completeSignUp(request, code);
    }

    public CodeSentResult sendIdentifierSignInCode(String identifier) {
        return core.sendIdentifierSignInCode(identifier);
    }

    public SignInResult signInWithIdentifierCode(String identifier, String code) {
        return core.signInWithIdentifierCode(identifier, code);
    }

    public CodeSentResult startPasswordResetWithIdentifier(String identifier, String redirectUrl) {
        return core.startPasswordResetWithIdentifier(identifier, redirectUrl);
    }

    public SignInResult confirmPasswordResetWithIdentifier(String identifier, String code, String password) {
        return core.confirmPasswordResetWithIdentifier(identifier, code, password);
    }

    public LocateResult locate(IdentifierInput who) {
        return core.locate(who);
    }

    public String hostForIdentifier(String identifier) {
        return core.hostForIdentifier(identifier);
    }

    /** See {@link FoxLoginFrontend#completeRequirements(String)}. */
    public SignInResult completeRequirements(String requirementsToken) {
        return core.completeRequirements(requirementsToken);
    }

    public User getRequirementsProfile(String requirementsToken) {
        return core.getRequirementsProfile(requirementsToken);
    }

    public User updateRequirementsProfile(String requirementsToken, String name, Map<String, Object> profile) {
        return core.updateRequirementsProfile(requirementsToken, name, profile);
    }

    // ---- identifiers (app.foxlogin.frontend.identifiers.Identifiers) ----

    public IdentifierList listIdentifiers() {
        return Identifiers.listIdentifiers(core);
    }

    public IdentifierChange startIdentifierChange(String action, String kind, String identifierId, String value) {
        return Identifiers.startIdentifierChange(core, action, kind, identifierId, value);
    }

    public IdentifierChange startIdentifierChange(String action, String kind, String identifierId, String value,
            String requirementsToken) {
        return Identifiers.startIdentifierChange(core, action, kind, identifierId, value, requirementsToken);
    }

    /**
     * @deprecated Only identifier changes started before 2026-12-15 carry an {@code old_code}
     *     step; new changes run {@code factor} then {@code new_code}.
     */
    @Deprecated
    @SuppressWarnings("deprecation")
    public IdentifierChange submitOldCode(String changeId, String code) {
        return Identifiers.submitOldCode(core, changeId, code);
    }

    public PasskeyChallenge passkeyOptionsForChange(String changeId) {
        return Identifiers.passkeyOptionsForChange(core, changeId);
    }

    public IdentifierChange submitFactor(String changeId, StrongFactor factor) {
        return Identifiers.submitFactor(core, changeId, factor);
    }

    public IdentifierChangeResult confirmIdentifierChange(String changeId, String code) {
        return Identifiers.confirmIdentifierChange(core, changeId, code);
    }

    public IdentifierChangeResult confirmIdentifierChange(String changeId, String code, String requirementsToken) {
        return Identifiers.confirmIdentifierChange(core, changeId, code, requirementsToken);
    }

    public IdentifierChange resendIdentifierChangeCode(String changeId) {
        return Identifiers.resendIdentifierChangeCode(core, changeId);
    }

    public void cancelIdentifierChange(String changeId) {
        Identifiers.cancelIdentifierChange(core, changeId);
    }

    public IdentifierList makeIdentifierPrimary(String identifierId) {
        return Identifiers.makeIdentifierPrimary(core, identifierId);
    }

    public Map<String, Object> disputeIdentifierChange(String token) {
        return Identifiers.disputeIdentifierChange(core, token);
    }

    public IdentifierChangeResult restoreIdentifierDispute(String disputeId, StrongFactor factor) {
        return Identifiers.restoreIdentifierDispute(core, disputeId, factor);
    }

    public AppConfig getAppConfig() {
        return core.getAppConfig();
    }

    public IpCheck checkIp() {
        return core.checkIp();
    }

    public Availability checkAvailability(String field, String value) {
        return core.checkAvailability(field, value);
    }

    public User getProfile() {
        return core.getProfile();
    }

    public User updateProfile(Map<String, Object> profile) {
        return core.updateProfile(profile);
    }

    public User updateProfile(String name, Map<String, Object> profile) {
        return core.updateProfile(name, profile);
    }

    public SignInResult verifySignUp(String email, String code) {
        return core.verifySignUp(email, code);
    }

    public SignInResult signIn(String email, String password) {
        return core.signIn(email, password);
    }

    public SignInResult signInWithIdentifier(String identifier, String password) {
        return core.signInWithIdentifier(identifier, password);
    }

    public CodeSentResult sendSignInCode(String email) {
        return core.sendSignInCode(email);
    }

    public SignInResult signInWithCode(String email, String code) {
        return core.signInWithCode(email, code);
    }

    public CodeSentResult startPasswordReset(String email) {
        return core.startPasswordReset(email);
    }

    public CodeSentResult startPasswordReset(String email, String redirectUrl) {
        return core.startPasswordReset(email, redirectUrl);
    }

    public SignInResult confirmPasswordReset(String email, String code, String password) {
        return core.confirmPasswordReset(email, code, password);
    }

    public User verifyMfa(String mfaToken, String code) {
        return core.verifyMfa(mfaToken, code);
    }

    public User verifyMfa(String mfaToken, String code, String factor) {
        return core.verifyMfa(mfaToken, code, factor);
    }

    public String getToken() {
        return core.getToken();
    }

    public String refresh() {
        return core.refresh();
    }

    public void signOut() {
        core.signOut();
    }

    public StatusResult startSignUp(String email, String country) {
        return core.startSignUp(email, country);
    }

    public StatusResult checkSignUpCode(String email, String code) {
        return core.checkSignUpCode(email, code);
    }

    public SignInResult completeSignUp(String email, String code, String password, String name, Map<String, Object> profile) {
        return core.completeSignUp(email, code, password, name, profile);
    }

    public StatusResult checkPasswordResetLink(String token) {
        return core.checkPasswordResetLink(token);
    }

    public SignInResult confirmPasswordResetLink(String token, String password) {
        return core.confirmPasswordResetLink(token, password);
    }

    // ---- social (app.foxlogin.frontend.social.Social) ----

    public String googleSignInUrl(String redirectUri, String state, String country) {
        return Social.googleSignInUrl(core, redirectUri, state, country);
    }

    public String googleSignInUrl(String redirectUri) {
        return Social.googleSignInUrl(core, redirectUri);
    }

    public SignInResult exchangeGoogleCode(String code) {
        return Social.exchangeGoogleCode(core, code);
    }

    public SignInResult exchangeGoogleCode(String code, String region) {
        return Social.exchangeGoogleCode(core, code, region);
    }

    public SignInResult exchangeGoogleCode(String code, String region, String codeVerifier) {
        return Social.exchangeGoogleCode(core, code, region, codeVerifier);
    }

    public String googleSignInUrl(String redirectUri, String state, String country, String codeChallenge) {
        return Social.googleSignInUrl(core, redirectUri, state, country, codeChallenge);
    }

    public String oauthSignInUrl(String provider, String redirectUri, String state, String country,
            String codeChallenge) {
        return Social.oauthSignInUrl(core, provider, redirectUri, state, country, codeChallenge);
    }

    public SignInResult completeGoogleSignUp(String ticket, String country) {
        return Social.completeGoogleSignUp(core, ticket, country);
    }

    public SignInResult completeGoogleSignUp(String ticket, String country, Map<String, Object> profile) {
        return Social.completeGoogleSignUp(core, ticket, country, profile);
    }

    public String oauthSignInUrl(String provider, String redirectUri, String state, String country) {
        return Social.oauthSignInUrl(core, provider, redirectUri, state, country);
    }

    /** {@link #handleRedirect(String, String)} with the state the SDK kept. */
    public GoogleRedirectResult handleRedirect(String url) {
        return handleRedirect(url, null);
    }

    /**
     * The return page of social sign-in and of magic links, both: a {@code fox_magic} return signs
     * in with {@link MagicLink#handleMagicLinkRedirect(FoxLoginFrontend, String)} and the verifier
     * {@link #sendMagicLink(String, String)} kept (result {@link GoogleRedirectResult.Completed};
     * {@code expectedState} is for social returns only), anything else goes to
     * {@link Social#handleRedirect}. Returns {@code null} when the URL is neither.
     *
     * @throws FoxLoginException {@code link_other_browser} (400) for a magic link this client did
     *     not ask for: nobody is signed in and the link stays usable
     */
    public GoogleRedirectResult handleRedirect(String url, String expectedState) {
        return handleRedirect(url, expectedState, null);
    }

    /**
     * The same with the PKCE verifier of a social sign-in that the application kept. A magic link
     * return uses the SDK's verifier here.
     */
    public GoogleRedirectResult handleRedirect(String url, String expectedState, String codeVerifier) {
        SignInResult magic = MagicLink.handleMagicLinkRedirect(core, url);
        if (magic != null) {
            return new GoogleRedirectResult.Completed(magic);
        }
        return Social.handleRedirect(core, url, expectedState, codeVerifier);
    }

    // ---- magic links (app.foxlogin.frontend.magiclink.MagicLink) ----

    /** See {@link MagicLink#sendMagicLink(FoxLoginFrontend, String, String)}. */
    public StatusResult sendMagicLink(String email, String redirectUri) {
        return MagicLink.sendMagicLink(core, email, redirectUri);
    }

    /** See {@link MagicLink#sendMagicLink(FoxLoginFrontend, String, String, String)}. */
    public StatusResult sendMagicLink(String email, String redirectUri, String codeChallenge) {
        return MagicLink.sendMagicLink(core, email, redirectUri, codeChallenge);
    }

    /** See {@link MagicLink#signInWithMagicLink(FoxLoginFrontend, String, String)}. */
    public SignInResult signInWithMagicLink(String token, String region) {
        return MagicLink.signInWithMagicLink(core, token, region);
    }

    /** See {@link MagicLink#signInWithMagicLink(FoxLoginFrontend, String, String, String)}. */
    public SignInResult signInWithMagicLink(String token, String region, String codeVerifier) {
        return MagicLink.signInWithMagicLink(core, token, region, codeVerifier);
    }

    /** See {@link MagicLink#signInWithMagicLinkCode(FoxLoginFrontend, String, String)}. */
    public SignInResult signInWithMagicLinkCode(String email, String code) {
        return MagicLink.signInWithMagicLinkCode(core, email, code);
    }

    /** See {@link MagicLink#signInWithMagicLinkCode(FoxLoginFrontend, String, String, String)}. */
    public SignInResult signInWithMagicLinkCode(String email, String code, String codeVerifier) {
        return MagicLink.signInWithMagicLinkCode(core, email, code, codeVerifier);
    }

    // ---- SMS sign-in (app.foxlogin.frontend.sms.Sms) ----

    public CodeSentResult sendSmsCode(String phone) {
        return Sms.sendSmsCode(core, phone);
    }

    public SignInResult signInWithSms(String phone, String code) {
        return Sms.signInWithSms(core, phone, code);
    }

    // ---- two-factor and step-up (app.foxlogin.frontend.mfa.Mfa) ----

    public TotpSetup setupTotp() {
        return Mfa.setupTotp(core);
    }

    public TotpSetup setupTotp(String mfaToken) {
        return Mfa.setupTotp(core, mfaToken);
    }

    public TotpEnabled enableTotp(String code) {
        return Mfa.enableTotp(core, code);
    }

    public TotpEnabled enableTotp(String code, String mfaToken) {
        return Mfa.enableTotp(core, code, mfaToken);
    }

    public void disableTotp(String code) {
        Mfa.disableTotp(core, code);
    }

    public StatusResult sendMfaSmsCode(String mfaToken) {
        return Mfa.sendMfaSmsCode(core, mfaToken);
    }

    public StatusResult setupSmsMfa(String phone, String mfaToken) {
        return Mfa.setupSmsMfa(core, phone, mfaToken);
    }

    public SmsMfaEnabled enableSmsMfa(String code, String mfaToken) {
        return Mfa.enableSmsMfa(core, code, mfaToken);
    }

    public StatusResult sendSmsMfaCode() {
        return Mfa.sendSmsMfaCode(core);
    }

    public void removeSmsMfa(String code) {
        Mfa.removeSmsMfa(core, code);
    }

    public StepUpResult stepUp(String password, String code) {
        return Mfa.stepUp(core, password, code);
    }

    // ---- invitations (app.foxlogin.frontend.invitations.Invitations) ----

    public InvitationInfo lookupInvitation(String token) {
        return Invitations.lookupInvitation(core, token);
    }

    public SignInResult acceptInvitation(String token, String password, String name, Map<String, Object> profile) {
        return Invitations.acceptInvitation(core, token, password, name, profile);
    }

    // ---- passkeys (app.foxlogin.frontend.passkeys.Passkeys) ----

    public PasskeyChallenge startPasskeyRegistration() {
        return Passkeys.startPasskeyRegistration(core);
    }

    public Passkey finishPasskeyRegistration(String passkeyToken, Object credential, String name) {
        return Passkeys.finishPasskeyRegistration(core, passkeyToken, credential, name);
    }

    public List<Passkey> listPasskeys() {
        return Passkeys.listPasskeys(core);
    }

    public Passkey renamePasskey(String id, String name) {
        return Passkeys.renamePasskey(core, id, name);
    }

    public void deletePasskey(String id) {
        Passkeys.deletePasskey(core, id);
    }

    public PasskeyChallenge startPasskeySignIn() {
        return Passkeys.startPasskeySignIn(core);
    }

    public SignInResult finishPasskeySignIn(String passkeyToken, Object credential) {
        return Passkeys.finishPasskeySignIn(core, passkeyToken, credential);
    }

    public PasskeyChallenge startPasskeyMfa(String mfaToken) {
        return Passkeys.startPasskeyMfa(core, mfaToken);
    }

    public User finishPasskeyMfa(String mfaToken, String passkeyToken, Object credential) {
        return Passkeys.finishPasskeyMfa(core, mfaToken, passkeyToken, credential);
    }

    // ---- hosted pages (app.foxlogin.frontend.hosted.Hosted) ----

    /**
     * A random PKCE code verifier (43 characters) and its S256 challenge, for the hosted pages and
     * for magic links whose verifier the application keeps itself.
     */
    public static Pkce createPkce() {
        return Hosted.createPkce();
    }

    public String hostedSignInUrl(String redirectUri, String state, String codeChallenge, String page, String locale) {
        return Hosted.hostedSignInUrl(core, redirectUri, state, codeChallenge, page, locale);
    }

    public SignInResult exchangeHostedCode(String code, String codeVerifier, String redirectUri, String region) {
        return Hosted.exchangeHostedCode(core, code, codeVerifier, redirectUri, region);
    }

    public SignInResult handleHostedRedirect(String url, String state, String codeVerifier, String redirectUri) {
        return Hosted.handleHostedRedirect(core, url, state, codeVerifier, redirectUri);
    }

    public String hostedSignOutUrl(String redirectUri, String state, String locale) {
        return Hosted.hostedSignOutUrl(core, redirectUri, state, locale);
    }

    /** {@code {"status": "verification_sent"}} */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record SignUpResult(String status) {
    }
}
