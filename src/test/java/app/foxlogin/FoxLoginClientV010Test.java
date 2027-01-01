package app.foxlogin;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Contract 0.10 client calls: sign-up in steps, reset links, step-up, invitations, providers, magic links, SMS 2FA, passkeys, hosted pages. */
class FoxLoginClientV010Test {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String NOT_FOUND = "{\"error\":{\"code\":\"not_found\",\"message\":\"nope\"}}";

    private static String json(Object o) {
        try {
            return MAPPER.writeValueAsString(o);
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }

    private static JsonNode body(TestHttpServer.RecordedCall call) {
        try {
            return MAPPER.readTree(call.body());
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }

    private static String str(TestHttpServer.RecordedCall call, String name) {
        JsonNode v = body(call).get(name);
        return v != null && v.isTextual() ? v.asText() : null;
    }

    private static TestHttpServer.Response ok(Object body) {
        return TestHttpServer.Response.json(200, json(body));
    }

    private static TestHttpServer.Response noContent() {
        return new TestHttpServer.Response(204, null, Map.of());
    }

    private static Map<String, Object> trUser() {
        Map<String, Object> user = new LinkedHashMap<>();
        user.put("id", "usr_tr_1");
        user.put("region", "TR");
        user.put("email", "a@b.com");
        user.put("email_verified", true);
        user.put("country", "TR");
        user.put("status", "active");
        user.put("labels", Map.of());
        user.put("created_at", "2026-12-10T00:00:00Z");
        return user;
    }

    private static Map<String, Object> trSession(int n) {
        Map<String, Object> s = new LinkedHashMap<>();
        s.put("user", trUser());
        s.put("session_id", "ses_tr_" + n);
        s.put("access_token", "at" + n);
        s.put("refresh_token", "rt" + n);
        s.put("token_type", "Bearer");
        s.put("expires_in", 600);
        return s;
    }

    private static TestHttpServer.Response wrongRegion(TestHttpServer tr) {
        return TestHttpServer.Response.json(409, json(Map.of("error", Map.of("code", "wrong_region", "message", "elsewhere",
                "details", Map.of("region", "TR", "host", tr.baseUrl())))));
    }

    private static Map<String, String> query(String url) {
        Map<String, String> out = new LinkedHashMap<>();
        String raw = URI.create(url).getRawQuery();
        for (String part : raw.split("&")) {
            String[] kv = part.split("=", 2);
            out.put(URLDecoder.decode(kv[0], StandardCharsets.UTF_8), kv.length > 1 ? URLDecoder.decode(kv[1], StandardCharsets.UTF_8) : "");
        }
        return out;
    }

    private static String pathOf(String url) {
        URI u = URI.create(url);
        return u.getScheme() + "://" + u.getRawAuthority() + u.getRawPath();
    }

    private static List<TestHttpServer.RecordedCall> calls(TestHttpServer server, String path) {
        return server.calls().stream().filter(c -> c.path().equals(path)).toList();
    }

    private static String header(TestHttpServer.RecordedCall call, String name) {
        for (Map.Entry<String, List<String>> e : call.headers().entrySet()) {
            if (e.getKey().equalsIgnoreCase(name)) {
                return e.getValue().get(0);
            }
        }
        return null;
    }

    /** Two regions: EU (the entry host, whose routes may name the TR server) and TR. */
    private static final class Regions implements AutoCloseable {
        final TestHttpServer eu;
        final TestHttpServer tr;
        final FoxLoginClient fox;

        Regions(Function<TestHttpServer, Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>>> euRoutes,
                Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> trRoutes) throws IOException {
            this(euRoutes, trRoutes, new MemorySessionStorage());
        }

        Regions(Function<TestHttpServer, Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>>> euRoutes,
                Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> trRoutes,
                SessionStorage storage) throws IOException {
            this.tr = new TestHttpServer(trRoutes);
            this.eu = new TestHttpServer(euRoutes.apply(tr));
            this.fox = FoxLoginClient.builder("pk_live_eu_x").baseUrl(eu.baseUrl())
                    .regionHosts(Map.of("EU", eu.baseUrl(), "TR", tr.baseUrl()))
                    .storage(storage)
                    .build();
        }

        @Override
        public void close() {
            eu.close();
            tr.close();
        }
    }

    @Test
    void signUpInStepsFollowsTheRegionAndSignsIn() throws IOException {
        try (Regions r = new Regions(
                tr -> Map.of("/v1/client/sign_up/start", c -> wrongRegion(tr)),
                Map.of(
                        "/v1/client/sign_up/start", c -> TestHttpServer.Response.json(202, "{\"status\":\"verification_sent\"}"),
                        "/v1/client/sign_up/code", c -> ok(Map.of("status", "123456".equals(str(c, "code")) ? "code_valid" : "?")),
                        "/v1/client/sign_up/complete", c -> ok("pw".equals(str(c, "password"))
                                && "ada".equals(body(c).get("profile").get("username").asText()) ? trSession(1) : Map.of())))) {
            FoxLoginClient fox = r.fox;
            FoxLoginException bad = assertThrows(FoxLoginException.class, () -> fox.startSignUp("nope", "DE"));
            assertEquals("invalid_email", bad.getCode());
            assertEquals(0, bad.getStatus());

            // DE lives in EU by default; the server says this address belongs to TR.
            assertEquals("verification_sent", fox.startSignUp("a@b.com", "DE").status());
            assertEquals(1, r.eu.countCallsTo("/v1/client/sign_up/start"));
            assertEquals("DE", str(calls(r.tr, "/v1/client/sign_up/start").get(0), "country"));
            assertEquals("code_valid", fox.checkSignUpCode("a@b.com", "123456").status());

            FoxLoginException phone = assertThrows(FoxLoginException.class,
                    () -> fox.completeSignUp("a@b.com", "123456", "pw", null, Map.of("phone", "0532")));
            assertEquals("invalid_field", phone.getCode());

            SignInResult result = fox.completeSignUp("a@b.com", "123456", "pw", "Ada", Map.of("username", "ada"));
            assertInstanceOf(SignInResult.SignedIn.class, result);
            assertEquals("at1", fox.getToken());
            assertEquals("Ada", str(calls(r.tr, "/v1/client/sign_up/complete").get(0), "name"));
            assertEquals(0, r.eu.countCallsTo("/v1/client/locate"), "the sign-up host is remembered");
        }
    }

    @Test
    void passwordResetByLinkGoesToTheTokensRegion() throws IOException {
        try (Regions r = new Regions(tr -> Map.of(
                "/v1/client/locate", c -> ok(Map.of("region", "EU", "host", "https://eu.auth.foxlogin.app")),
                "/v1/client/password_reset", c -> ok(Map.of("status", "code_sent"))),
                Map.of(
                        "/v1/client/password_reset/link/check", c -> ok(Map.of("status", "prt_tr_abc".equals(str(c, "token")) ? "valid" : "?")),
                        "/v1/client/password_reset/link/confirm", c -> ok("n3w".equals(str(c, "password")) ? trSession(2) : Map.of())))) {
            FoxLoginClient fox = r.fox;
            fox.startPasswordReset("a@b.com", "https://app.example/reset");
            assertEquals("https://app.example/reset", str(calls(r.eu, "/v1/client/password_reset").get(0), "redirect_url"));
            fox.startPasswordReset("a@b.com");
            assertNull(str(calls(r.eu, "/v1/client/password_reset").get(1), "redirect_url"));

            assertEquals("valid", fox.checkPasswordResetLink("prt_tr_abc").status());
            assertInstanceOf(SignInResult.SignedIn.class, fox.confirmPasswordResetLink("prt_tr_abc", "n3w"));
            assertEquals("at2", fox.getToken());
        }
    }

    @Test
    void stepUpReplacesTheAccessTokenAndKeepsTheRefreshToken() throws IOException {
        try (Regions r = new Regions(tr -> Map.of(
                "/v1/client/locate", c -> ok(Map.of("region", "TR", "host", "https://tr.auth.foxlogin.app"))),
                Map.of(
                        "/v1/client/sign_in", c -> ok(trSession(3)),
                        "/v1/client/step_up", c -> {
                            Map<String, Object> up = new LinkedHashMap<>();
                            up.put("access_token", "at_up");
                            up.put("token_type", "Bearer");
                            up.put("expires_in", 600);
                            up.put("session_id", "ses_tr_3");
                            up.put("auth_time", 1_800_000_000L);
                            up.put("amr", List.of("pwd", "totp", "mfa"));
                            up.put("mfa", c.body().contains("\"code\""));
                            return ok(up);
                        },
                        "/v1/client/sign_out", c -> noContent()))) {
            FoxLoginClient fox = r.fox;
            FoxLoginException signedOut = assertThrows(FoxLoginException.class, () -> fox.stepUp("pw", null));
            assertEquals("signed_out", signedOut.getCode());
            fox.signIn("a@b.com", "pw");

            FoxLoginException none = assertThrows(FoxLoginException.class, () -> fox.stepUp(null, null));
            assertEquals("invalid_field", none.getCode());
            assertEquals(0, none.getStatus());
            assertThrows(FoxLoginException.class, () -> fox.stepUp("pw", "123456"));

            AtomicInteger changes = new AtomicInteger();
            fox.onChange(state -> changes.incrementAndGet());
            StepUpResult up = fox.stepUp(null, "123456");
            assertEquals(1_800_000_000L, up.authTime());
            assertTrue(up.mfa());
            assertEquals(List.of("pwd", "totp", "mfa"), up.amr());
            assertEquals(1, changes.get());
            TestHttpServer.RecordedCall call = calls(r.tr, "/v1/client/step_up").get(0);
            assertEquals("Bearer at3", header(call, "Authorization"));
            assertEquals("123456", str(call, "code"));
            assertNull(str(call, "password"));

            assertEquals("at_up", fox.getToken());
            fox.signOut();
            assertEquals("rt3", str(calls(r.tr, "/v1/client/sign_out").get(0), "refresh_token"));
        }
    }

    @Test
    void invitationsAreLookedUpAndAcceptedAtTheTokensRegion() throws IOException {
        Map<String, Object> info = new LinkedHashMap<>();
        info.put("status", "pending");
        info.put("application", Map.of("id", "app_1", "name", "Anka"));
        info.put("email", "a@b.com");
        info.put("country", "TR");
        info.put("inviter_name", "Mehmet");
        info.put("labels", Map.of());
        info.put("expires_at", "2026-12-17T00:00:00Z");
        info.put("password", Map.of("allowed", true, "required", true));
        info.put("user_fields", Map.of("fields", Map.of("username", Map.of("mode", "required", "editable", true))));
        AtomicInteger euLookups = new AtomicInteger();
        try (Regions r = new Regions(tr -> Map.of(
                "/v1/client/invitations/lookup", c -> {
                    euLookups.incrementAndGet();
                    return wrongRegion(tr);
                }),
                Map.of(
                        "/v1/client/invitations/lookup", c -> ok(info),
                        "/v1/client/invitations/accept", c -> ok("pw".equals(str(c, "password")) ? trSession(4) : Map.of())))) {
            FoxLoginClient fox = r.fox;
            // An eu token whose invitation lives in TR: one wrong_region answer is followed.
            InvitationInfo found = fox.lookupInvitation("fit_eu_moved");
            assertEquals(1, euLookups.get());
            assertEquals("pending", found.status());
            assertEquals("Anka", found.application().name());
            assertEquals("Mehmet", found.inviterName());
            assertTrue(found.password().required());
            assertEquals("required", found.userFields().fields().get("username").mode());

            FoxLoginException phone = assertThrows(FoxLoginException.class,
                    () -> fox.acceptInvitation("fit_tr_abc", "pw", null, Map.of("phone", "12")));
            assertEquals("invalid_field", phone.getCode());

            assertInstanceOf(SignInResult.SignedIn.class, fox.acceptInvitation("fit_tr_abc", "pw", "Ada", null));
            TestHttpServer.RecordedCall accept = calls(r.tr, "/v1/client/invitations/accept").get(0);
            assertEquals("fit_tr_abc", str(accept, "token"));
            assertEquals("Ada", str(accept, "name"));
            assertFalse(body(accept).has("profile"));
            assertEquals(0, r.eu.countCallsTo("/v1/client/invitations/accept"), "a tr token goes straight to TR");
            assertEquals("at4", fox.getToken());
        }
    }

    @Test
    void providersMagicLinksAndSmsAsASecondFactor() throws IOException {
        try (Regions r = new Regions(tr -> Map.of(
                "/v1/client/locate", c -> ok(Map.of("region", "TR", "host", "https://tr.auth.foxlogin.app"))),
                Map.of(
                        "/v1/client/sign_in/magic_link", c -> ok(Map.of("status", "link_sent")),
                        "/v1/client/sign_in/magic_link/verify", c -> ok("fml_1".equals(str(c, "token"))
                                ? Map.of("status", "mfa_required", "mfa_token", "mfa_1", "factors", List.of("totp", "sms"))
                                : Map.of("status", "?", "mfa_token", "")),
                        "/v1/client/sign_in/mfa/sms", c -> ok(Map.of("status", "code_sent")),
                        "/v1/client/sign_in/mfa", c -> ok("sms".equals(str(c, "factor")) ? trSession(5) : Map.of()),
                        "/v1/client/mfa/sms/send", c -> ok(Map.of("status", "code_sent")),
                        "/v1/client/mfa/sms/remove", c -> noContent(),
                        "/v1/client/mfa/sms/setup", c -> ok(Map.of("status", "code_sent"))))) {
            FoxLoginClient fox = r.fox;

            String url = fox.oauthSignInUrl("github", "https://app.example/cb", "s1", "TR", "abc");
            assertEquals(r.eu.baseUrl() + "/v1/oauth/github/start", pathOf(url));
            assertEquals(Map.of("publishable_key", "pk_live_eu_x", "redirect_uri", "https://app.example/cb", "state", "s1",
                    "code_challenge", "abc", "code_challenge_method", "S256", "country", "TR"), query(url));
            assertEquals(Set.of("publishable_key", "redirect_uri", "state", "code_challenge", "code_challenge_method"),
                    query(fox.oauthSignInUrl("apple", "https://app.example/cb", null, null)).keySet());
            FoxLoginException bad = assertThrows(FoxLoginException.class,
                    () -> fox.oauthSignInUrl("facebook", "https://app.example/cb", null, null));
            assertEquals("invalid_provider", bad.getCode());
            assertEquals(0, bad.getStatus());
            assertEquals("provider", bad.getDetails().get("field"));

            assertEquals("link_sent", fox.sendMagicLink("a@b.com", "https://app.example/cb").status());
            TestHttpServer.RecordedCall asked = calls(r.tr, "/v1/client/sign_in/magic_link").get(0);
            assertEquals("https://app.example/cb", str(asked, "redirect_uri"));

            // Bound to this client by the stored verifier (PKCE); the state is for social returns only.
            GoogleRedirectResult redirect = fox.handleRedirect("https://app.example/cb?fox_magic=fml_1&fox_region=tr",
                    "state-of-another-browser");
            SignInResult.MfaRequired mfa = assertInstanceOf(SignInResult.MfaRequired.class,
                    assertInstanceOf(GoogleRedirectResult.Completed.class, redirect).result());
            assertEquals(List.of("totp", "sms"), mfa.factors());
            assertEquals(str(asked, "code_challenge"),
                    FrontendEngine.s256(str(calls(r.tr, "/v1/client/sign_in/magic_link/verify").get(0), "code_verifier")));

            fox.sendMfaSmsCode("mfa_1");
            assertEquals("mfa_1", str(calls(r.tr, "/v1/client/sign_in/mfa/sms").get(0), "mfa_token"));
            assertEquals("usr_tr_1", fox.verifyMfa("mfa_1", "123456", "sms").id());

            assertEquals("code_sent", fox.sendSmsMfaCode().status());
            fox.removeSmsMfa("654321");
            assertEquals("Bearer at5", header(calls(r.tr, "/v1/client/mfa/sms/remove").get(0), "Authorization"));

            assertEquals("invalid_field", assertThrows(FoxLoginException.class, () -> fox.setupSmsMfa("0532", null)).getCode());
            fox.setupSmsMfa("+90 532 111 22 33", null);
            assertEquals("+905321112233", str(calls(r.tr, "/v1/client/mfa/sms/setup").get(0), "phone"));

            FoxLoginException denied = assertThrows(FoxLoginException.class,
                    () -> fox.handleRedirect("https://app.example/cb?fox_error=email_not_verified&state=s1", "s1"));
            assertEquals("email_not_verified", denied.getCode());
            assertFalse(denied.isRetryable());
            assertTrue(denied.getMessage().contains("sign-in did not finish"));
            assertTrue(assertThrows(FoxLoginException.class,
                    () -> fox.handleRedirect("https://app.example/cb?fox_error=server_error&state=s1", "s1")).isRetryable());
        }
    }

    @Test
    void smsSetupDuringASignInFinishesTheSignIn() throws IOException {
        Map<String, Object> enabled = new LinkedHashMap<>(trSession(6));
        enabled.put("phone", "+905321112233");
        try (Regions r = new Regions(tr -> Map.of(
                "/v1/client/locate", c -> ok(Map.of("region", "TR", "host", "https://tr.auth.foxlogin.app"))),
                Map.of(
                        "/v1/client/sign_in", c -> ok(Map.of("status", "mfa_setup_required", "mfa_token", "mfa_s1",
                                "factors", List.of("totp", "sms"))),
                        "/v1/client/mfa/sms/setup", c -> "mfa_s1".equals(str(c, "mfa_token"))
                                ? ok(Map.of("status", "code_sent")) : TestHttpServer.Response.json(401, NOT_FOUND),
                        "/v1/client/mfa/sms/enable", c -> ok("mfa_s1".equals(str(c, "mfa_token")) ? enabled : Map.of())))) {
            FoxLoginClient fox = r.fox;
            SignInResult.MfaSetupRequired setup = assertInstanceOf(SignInResult.MfaSetupRequired.class,
                    fox.signIn("a@b.com", "pw"));
            assertEquals(List.of("totp", "sms"), setup.factors());
            fox.setupSmsMfa("+905321112233", "mfa_s1");
            SmsMfaEnabled done = fox.enableSmsMfa("123456", "mfa_s1");
            assertEquals("+905321112233", done.phone());
            assertEquals("usr_tr_1", done.user().id());
            assertEquals("at6", fox.getToken());
        }
    }

    @Test
    void passkeysRegisterListRenameDeleteAndSignIn() throws IOException {
        Map<String, Object> passkey = new LinkedHashMap<>();
        passkey.put("id", "pk_1");
        passkey.put("name", "Laptop");
        passkey.put("backed_up", true);
        passkey.put("created_at", "2026-12-10T00:00:00Z");
        passkey.put("last_used_at", null);
        Map<String, Object> challenge = Map.of("passkey_token", "pkt_1",
                "options", Map.of("publicKey", Map.of("challenge", "abc")), "expires_in", 300);
        try (Regions r = new Regions(tr -> Map.of(
                "/v1/client/locate", c -> ok(Map.of("region", "TR", "host", "https://tr.auth.foxlogin.app")),
                "/v1/client/sign_in/passkey", c -> ok(challenge),
                "/v1/client/sign_in/passkey/verify", c -> ok(trSession(8))),
                Map.of(
                        "/v1/client/sign_in", c -> ok(Map.of("status", "mfa_required", "mfa_token", "mfa_p", "factors", List.of("passkey"))),
                        "/v1/client/sign_in/mfa/passkey", c -> ok(challenge),
                        "/v1/client/sign_in/mfa/passkey/verify", c -> ok("pkt_1".equals(str(c, "passkey_token"))
                                && "cred".equals(body(c).get("credential").get("id").asText()) ? trSession(7) : Map.of()),
                        "/v1/client/passkeys/register/start", c -> ok(challenge),
                        "/v1/client/passkeys/register/finish", c -> ok(passkey),
                        "/v1/client/passkeys", c -> ok(Map.of("data", List.of(passkey))),
                        "/v1/client/passkeys/pk_1", c -> "DELETE".equals(c.method()) ? noContent()
                                : ok(Map.of("id", "pk_1", "name", str(c, "name"), "backed_up", true, "created_at", "x"))))) {
            FoxLoginClient fox = r.fox;
            JsonNode credential = MAPPER.readTree("{\"id\":\"cred\",\"type\":\"public-key\",\"response\":{}}");

            SignInResult.MfaRequired signIn = assertInstanceOf(SignInResult.MfaRequired.class, fox.signIn("a@b.com", "pw"));
            assertEquals(List.of("passkey"), signIn.factors());
            PasskeyChallenge mfa = fox.startPasskeyMfa("mfa_p");
            assertEquals("abc", mfa.options().get("publicKey").get("challenge").asText());
            assertEquals("usr_tr_1", fox.finishPasskeyMfa("mfa_p", mfa.passkeyToken(), credential).id());

            PasskeyChallenge start = fox.startPasskeyRegistration();
            Passkey created = fox.finishPasskeyRegistration(start.passkeyToken(), credential, "Laptop");
            assertEquals("pk_1", created.id());
            assertTrue(created.backedUp());
            assertEquals("Laptop", str(calls(r.tr, "/v1/client/passkeys/register/finish").get(0), "name"));
            assertEquals(1, fox.listPasskeys().size());
            assertEquals("Work", fox.renamePasskey("pk_1", "Work").name());
            fox.deletePasskey("pk_1");
            assertEquals(List.of("PATCH", "DELETE"),
                    calls(r.tr, "/v1/client/passkeys/pk_1").stream().map(TestHttpServer.RecordedCall::method).toList());
            r.tr.calls().stream().filter(c -> c.path().startsWith("/v1/client/passkeys"))
                    .forEach(c -> assertEquals("Bearer at7", header(c, "Authorization")));

            fox.signOut();
            PasskeyChallenge anon = fox.startPasskeySignIn();
            assertInstanceOf(SignInResult.SignedIn.class, fox.finishPasskeySignIn(anon.passkeyToken(), credential));
            assertEquals("at8", fox.getToken());
        }
    }

    @Test
    void hostedPagesUseS256PkceCheckTheStateAndExchangeAtTheReturnedRegion() throws Exception {
        try (Regions r = new Regions(tr -> Map.of(), Map.of(
                "/v1/client/hosted/token", c -> ok("hc_1".equals(str(c, "code")) && "verifier".equals(str(c, "code_verifier"))
                        && "https://app.example/cb".equals(str(c, "redirect_uri")) ? trSession(9) : Map.of())))) {
            FoxLoginClient fox = r.fox;

            Pkce pkce = FoxLoginClient.createPkce();
            assertEquals(43, pkce.codeVerifier().length());
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(pkce.codeVerifier().getBytes(StandardCharsets.US_ASCII));
            assertEquals(Base64.getUrlEncoder().withoutPadding().encodeToString(digest), pkce.codeChallenge());
            assertNotEquals(pkce.codeVerifier(), FoxLoginClient.createPkce().codeVerifier());
            assertFalse(pkce.toString().contains(pkce.codeVerifier()), "the verifier is not logged");

            String url = fox.hostedSignInUrl("https://app.example/cb", "s1", pkce.codeChallenge(), "sign-up", "tr");
            assertEquals(r.eu.baseUrl() + "/hosted/sign-up", pathOf(url));
            Map<String, String> expected = new LinkedHashMap<>();
            expected.put("publishable_key", "pk_live_eu_x");
            expected.put("redirect_uri", "https://app.example/cb");
            expected.put("state", "s1");
            expected.put("code_challenge", pkce.codeChallenge());
            expected.put("code_challenge_method", "S256");
            expected.put("locale", "tr");
            assertEquals(expected, query(url));
            assertEquals("/hosted/sign-in", URI.create(fox.hostedSignInUrl("https://app.example/cb", "s1", "c", null, null)).getPath());
            assertEquals("invalid_field", assertThrows(FoxLoginException.class,
                    () -> fox.hostedSignInUrl("https://app.example/cb", "s1", "c", "admin", null)).getCode());
            assertEquals("invalid_state", assertThrows(FoxLoginException.class,
                    () -> fox.hostedSignInUrl("https://app.example/cb", "", "c", null, null)).getCode());

            assertNull(fox.handleHostedRedirect("https://app.example/cb?x=1", "s1", "verifier", "https://app.example/cb"));
            FoxLoginException forged = assertThrows(FoxLoginException.class, () -> fox.handleHostedRedirect(
                    "https://app.example/cb?code=hc_1&state=s2&fox_region=tr", "s1", "verifier", "https://app.example/cb"));
            assertEquals("invalid_state", forged.getCode());
            assertEquals(400, forged.getStatus());
            assertEquals(0, r.tr.calls().size() + r.eu.calls().size());

            SignInResult result = fox.handleHostedRedirect("https://app.example/cb?code=hc_1&state=s1&fox_region=tr", "s1",
                    "verifier", "https://app.example/cb");
            assertInstanceOf(SignInResult.SignedIn.class, result);
            assertEquals("at9", fox.getToken());

            String signOut = fox.hostedSignOutUrl("https://app.example/", "s3", null);
            assertEquals(r.tr.baseUrl() + "/hosted/sign-out", pathOf(signOut));
            assertEquals("ses_tr_9", query(signOut).get("session_id"));
            assertEquals("s3", query(signOut).get("state"));
        }
    }

    @Test
    void olderSessionsWithoutAnIdHaveNoHostedSignOutUrl() throws IOException {
        MemorySessionStorage storage = new MemorySessionStorage();
        Map<String, Object> stored = new LinkedHashMap<>();
        stored.put("host", null);
        stored.put("user", trUser());
        stored.put("refreshToken", "rt");
        stored.put("accessToken", "at");
        stored.put("expiresAtMillis", System.currentTimeMillis() + 600_000);
        storage.set("foxlogin:pk_live_eu_x", json(stored));
        try (Regions r = new Regions(tr -> Map.of(), Map.of(), storage)) {
            assertEquals("usr_tr_1", r.fox.getUser().id());
            assertNull(r.fox.hostedSignOutUrl("https://app.example/", null, null));
        }
    }

    @Test
    void appConfigCarriesTheNewSettings() throws IOException {
        Map<String, Object> config = new LinkedHashMap<>();
        config.put("id", "app_1");
        config.put("name", "Anka");
        config.put("region", "EU");
        config.put("sign_in", Map.of("password", true, "email_code", false, "magic_link", true));
        config.put("providers", Map.of("google", Map.of("enabled", true), "github", Map.of("enabled", true)));
        config.put("sign_up", Map.of("mode", "invitation_only"));
        config.put("password_reset", Map.of("method", "link"));
        config.put("passkeys", Map.of("enabled", true, "rp_id", "app.example"));
        try (Regions r = new Regions(tr -> Map.of("/v1/client/app", c -> ok(config)), Map.of())) {
            AppConfig cfg = r.fox.getAppConfig();
            assertTrue(cfg.signIn().magicLink());
            assertTrue(cfg.providers().github().enabled());
            assertNull(cfg.providers().apple());
            assertEquals("invitation_only", cfg.signUp().mode());
            assertEquals("link", cfg.passwordReset().method());
            assertTrue(cfg.passkeys().enabled());
            assertEquals("app.example", cfg.passkeys().rpId());
        }
    }
}
