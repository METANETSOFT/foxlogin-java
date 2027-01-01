package app.foxlogin;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class FoxLoginClientTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static Map<String, Object> userMap() {
        Map<String, Object> user = new LinkedHashMap<>();
        user.put("id", "usr_eu_1");
        user.put("region", "EU");
        user.put("email", "a@b.com");
        user.put("email_verified", true);
        user.put("name", null);
        user.put("country", "DE");
        user.put("status", "active");
        user.put("labels", Map.of());
        user.put("created_at", "2026-12-02T00:00:00Z");
        user.put("last_sign_in_at", null);
        return user;
    }

    private static Map<String, Object> sessionMap(String accessToken, String refreshToken, long expiresIn) {
        Map<String, Object> session = new LinkedHashMap<>(userWrapped());
        session.put("session_id", "ses_1");
        session.put("access_token", accessToken);
        session.put("refresh_token", refreshToken);
        session.put("token_type", "Bearer");
        session.put("expires_in", expiresIn);
        return session;
    }

    private static Map<String, Object> userWrapped() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("user", userMap());
        return m;
    }

    private static String json(Object o) {
        try {
            return MAPPER.writeValueAsString(o);
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }

    @Test
    void regionComesFromThePublishableKey() {
        assertEquals("tr", FoxLoginClient.regionFromPublishableKey("pk_live_tr_abc"));

        FoxLoginClient client = FoxLoginClient.builder("pk_live_eu_x").build();
        assertEquals("https://eu.auth.foxlogin.app", client.getBaseUrl());

        assertThrows(FoxLoginException.class, () -> FoxLoginClient.regionFromPublishableKey("pk_live_abc"));
    }

    @Test
    void signInStoresSessionAndSendsPublishableKey() throws IOException {
        try (TestHttpServer server = new TestHttpServer(Map.of(
                "/v1/client/sign_in", call -> TestHttpServer.Response.json(200, json(sessionMap("at1", "rt1", 600)))))) {

            FoxLoginClient fox = FoxLoginClient.builder("pk_live_eu_x").baseUrl(server.baseUrl()).build();
            List<String> states = new CopyOnWriteArrayList<>();
            fox.onChange(s -> states.add(s instanceof AuthState.SignedIn ? "signed_in" : "signed_out"));

            SignInResult result = fox.signIn("a@b.com", "pw");
            assertTrue(result instanceof SignInResult.SignedIn);
            User user = ((SignInResult.SignedIn) result).user();
            assertEquals("usr_eu_1", user.id());

            String sentKey = server.calls().get(0).headers().get("X-Fox-Publishable-Key") != null
                    ? server.calls().get(0).headers().get("X-Fox-Publishable-Key").get(0)
                    : null;
            assertEquals("pk_live_eu_x", sentKey);

            assertEquals("at1", fox.getToken());
            assertEquals(List.of("signed_in"), states);
        }
    }

    @Test
    void concurrentGetTokenCallsShareOneRefresh() throws Exception {
        AtomicInteger n = new AtomicInteger(1);
        try (TestHttpServer server = new TestHttpServer(Map.of(
                "/v1/client/sign_in", call -> TestHttpServer.Response.json(200, json(sessionMap("at1", "rt1", 30))),
                "/v1/client/token", call -> {
                    try {
                        Thread.sleep(50);
                    } catch (InterruptedException ignored) {
                        Thread.currentThread().interrupt();
                    }
                    int next = n.incrementAndGet();
                    Map<String, Object> pair = new LinkedHashMap<>();
                    pair.put("session_id", "ses_1");
                    pair.put("access_token", "at" + next);
                    pair.put("refresh_token", "rt" + next);
                    pair.put("token_type", "Bearer");
                    pair.put("expires_in", 600);
                    return TestHttpServer.Response.json(200, json(pair));
                }))) {

            FoxLoginClient fox = FoxLoginClient.builder("pk_live_eu_x").baseUrl(server.baseUrl()).build();
            fox.signIn("a@b.com", "pw");

            ExecutorService pool = Executors.newFixedThreadPool(3);
            CountDownLatch start = new CountDownLatch(1);
            List<Future<String>> futures = new CopyOnWriteArrayList<>();
            for (int i = 0; i < 3; i++) {
                futures.add(pool.submit(() -> {
                    start.await();
                    return fox.getToken();
                }));
            }
            start.countDown();
            for (Future<String> f : futures) {
                assertEquals("at2", f.get());
            }
            pool.shutdown();

            assertEquals(1, server.countCallsTo("/v1/client/token"));
        }
    }

    @Test
    void invalidRefreshTokenSignsOut() throws IOException {
        try (TestHttpServer server = new TestHttpServer(Map.of(
                "/v1/client/sign_in", call -> TestHttpServer.Response.json(200, json(sessionMap("at1", "rt1", 1))),
                "/v1/client/token", call -> TestHttpServer.Response.json(401,
                        "{\"error\":{\"code\":\"invalid_refresh_token\",\"message\":\"x\"}}")))) {

            FoxLoginClient fox = FoxLoginClient.builder("pk_live_eu_x").baseUrl(server.baseUrl()).build();
            fox.signIn("a@b.com", "pw");

            assertNull(fox.getToken());
            assertTrue(fox.getState() instanceof AuthState.SignedOut);
        }
    }

    @Test
    void errorsCarryCodeStatusAndRetryAfter() throws IOException {
        try (TestHttpServer server = new TestHttpServer(Map.of(
                "/v1/client/sign_in", call -> new TestHttpServer.Response(429,
                        "{\"error\":{\"code\":\"rate_limited\",\"message\":\"slow\",\"retryable\":true}}",
                        Map.of("Retry-After", "60"))))) {

            FoxLoginClient fox = FoxLoginClient.builder("pk_live_tr_x").baseUrl(server.baseUrl()).build();

            FoxLoginException e = assertThrows(FoxLoginException.class, () -> fox.signIn("a@b.com", "pw"));
            assertEquals("rate_limited", e.getCode());
            assertEquals(429, e.getStatus());
            assertEquals(60L, e.getRetryAfter());
            assertTrue(e.isRetryable());
        }
    }

    @Test
    void passwordlessAndResetCallsHitTheRightPathsAndStoreTheSession() throws IOException {
        try (TestHttpServer server = new TestHttpServer(Map.of(
                "/v1/client/sign_in/email_code", call -> TestHttpServer.Response.json(202, "{\"status\":\"code_sent\"}"),
                "/v1/client/sign_in/email_code/verify", call -> TestHttpServer.Response.json(200, json(sessionMap("at7", "rt7", 600))),
                "/v1/client/password_reset", call -> TestHttpServer.Response.json(202, "{\"status\":\"code_sent\"}"),
                "/v1/client/password_reset/confirm", call -> TestHttpServer.Response.json(200, json(sessionMap("at8", "rt8", 600)))))) {

            FoxLoginClient fox = FoxLoginClient.builder("pk_live_tr_x").baseUrl(server.baseUrl()).build();

            assertEquals("code_sent", fox.sendSignInCode("a@b.com").status());
            fox.signInWithCode("a@b.com", "123456");
            assertEquals("at7", fox.getToken());

            assertEquals("code_sent", fox.startPasswordReset("a@b.com").status());
            fox.confirmPasswordReset("a@b.com", "654321", "new-password");
            assertEquals("at8", fox.getToken());
        }
    }

    @Test
    void mfaRequiredIsReturnedNothingIsStoredAndVerifyMfaFinishesTheSignIn() throws IOException {
        try (TestHttpServer server = new TestHttpServer(Map.of(
                "/v1/client/sign_in", call -> TestHttpServer.Response.json(200, "{\"status\":\"mfa_required\",\"mfa_token\":\"mfa_abc\"}"),
                "/v1/client/sign_in/mfa", call -> {
                    try {
                        Map<?, ?> body = MAPPER.readValue(call.body(), Map.class);
                        boolean ok = "mfa_abc".equals(body.get("mfa_token")) && "123456".equals(body.get("code"));
                        return TestHttpServer.Response.json(200, ok ? json(sessionMap("at9", "rt9", 600)) : "{}");
                    } catch (IOException e) {
                        throw new RuntimeException(e);
                    }
                }))) {

            FoxLoginClient fox = FoxLoginClient.builder("pk_live_eu_x").baseUrl(server.baseUrl()).build();

            SignInResult result = fox.signIn("a@b.com", "pw");
            assertTrue(result instanceof SignInResult.MfaRequired);
            String mfaToken = ((SignInResult.MfaRequired) result).mfaToken();
            assertEquals("mfa_abc", mfaToken);
            assertTrue(fox.getState() instanceof AuthState.SignedOut);

            User user = fox.verifyMfa(mfaToken, "123456");
            assertEquals("usr_eu_1", user.id());
            assertEquals("at9", fox.getToken());
        }
    }

    private static final String APP_CONFIG = "{\"id\":\"app_1\",\"name\":\"A\",\"region\":\"EU\","
            + "\"sign_in\":{\"password\":true,\"email_code\":false},\"providers\":{\"google\":{\"enabled\":true}},"
            + "\"user_fields\":{\"fields\":{\"username\":{\"mode\":\"required\",\"editable\":true}},"
            + "\"custom\":[{\"key\":\"plan\",\"label\":\"Plan\",\"type\":\"select\",\"mode\":\"optional\",\"editable\":true,\"options\":[\"free\",\"pro\"]}]},"
            + "\"country_restriction\":{\"mode\":\"all\",\"countries\":[]}}";

    private static Map<?, ?> body(TestHttpServer.RecordedCall call) {
        try {
            return MAPPER.readValue(call.body(), Map.class);
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }

    @Test
    void googleStartUrlCodeExchangeCountryStepAndAppConfig() throws IOException {
        Map<String, Object> newUser = sessionMap("at8", "rt8", 600);
        Map<String, Object> u = new LinkedHashMap<>(userMap());
        u.put("country", "TR");
        u.put("profile", Map.of("username", "ayse"));
        newUser.put("user", u);
        try (TestHttpServer server = new TestHttpServer(Map.of(
                "/v1/client/oauth/token", call -> TestHttpServer.Response.json(200,
                        "fx1".equals(body(call).get("code")) ? json(sessionMap("at7", "rt7", 600)) : "{}"),
                "/v1/client/oauth/complete", call -> TestHttpServer.Response.json(200, json(newUser)),
                "/v1/client/app", call -> TestHttpServer.Response.json(200, APP_CONFIG)))) {

            FoxLoginClient eu = FoxLoginClient.builder("pk_live_eu_x").build();
            assertEquals("https://eu.auth.foxlogin.app/v1/oauth/google/start?publishable_key=pk_live_eu_x"
                            + "&redirect_uri=https%3A%2F%2Fa.example%2Fcb&state=s1&code_challenge=abc&code_challenge_method=S256&country=TR",
                    eu.googleSignInUrl("https://a.example/cb", "s1", "TR", "abc"));
            assertTrue(eu.googleSignInUrl("https://a.example/cb").contains("&state="));

            FoxLoginClient fox = FoxLoginClient.builder("pk_live_eu_x").baseUrl(server.baseUrl()).build();
            assertTrue(fox.exchangeGoogleCode("fx1") instanceof SignInResult.SignedIn);
            assertEquals("at7", fox.getToken());

            SignInResult done = fox.completeGoogleSignUp("fxc_1", "TR");
            User user = ((SignInResult.SignedIn) done).user();
            assertEquals("TR", user.country());
            assertEquals("ayse", user.profile().get("username"));
            assertEquals(Map.of("ticket", "fxc_1", "country", "TR"), body(server.calls().get(1)));

            AppConfig app = fox.getAppConfig();
            TestHttpServer.RecordedCall call = server.calls().get(2);
            assertEquals("GET", call.method());
            assertEquals(List.of("pk_live_eu_x"), call.headers().get("X-fox-publishable-key"));
            assertTrue(!app.signIn().emailCode());
            assertTrue(app.providers().google().enabled());
            assertEquals("required", app.userFields().fields().get("username").mode());
            assertEquals(List.of("free", "pro"), app.userFields().custom().get(0).options());
        }
    }

    @Test
    void signUpSendsProfileAndFieldErrorsExposeDetails() throws IOException {
        try (TestHttpServer server = new TestHttpServer(Map.of(
                "/v1/client/sign_up", call -> {
                    Map<?, ?> profile = (Map<?, ?>) body(call).get("profile");
                    return "ayse".equals(profile.get("username"))
                            ? TestHttpServer.Response.json(202, "{\"status\":\"verification_sent\"}")
                            : TestHttpServer.Response.json(409, "{\"error\":{\"code\":\"field_taken\",\"message\":\"Taken\",\"details\":{\"field\":\"username\"}}}");
                }))) {

            FoxLoginClient fox = FoxLoginClient.builder("pk_live_eu_x").baseUrl(server.baseUrl())
                    .regionHosts(Map.of("TR", server.baseUrl())).build();
            fox.signUp("a@b.com", "pw", "TR", null, Map.of("username", "ayse", "plan", "pro"));
            assertEquals(Map.of("username", "ayse", "plan", "pro"), body(lastCallTo(server, "/v1/client/sign_up")).get("profile"));

            FoxLoginException e = assertThrows(FoxLoginException.class,
                    () -> fox.signUp("b@b.com", "pw", "TR", null, Map.of("username", "taken")));
            assertEquals(409, e.getStatus());
            assertEquals("field_taken", e.getCode());
            assertEquals("username", e.getDetails().get("field"));
        }
    }

    private static TestHttpServer.RecordedCall lastCallTo(TestHttpServer server, String path) {
        List<TestHttpServer.RecordedCall> calls = server.calls().stream().filter(c -> c.path().equals(path)).toList();
        return calls.get(calls.size() - 1);
    }

    @Test
    void profileReadAndUpdateWithTheAccessToken() throws IOException {
        try (TestHttpServer server = new TestHttpServer(Map.of(
                "/v1/client/sign_in", call -> TestHttpServer.Response.json(200, json(sessionMap("at1", "rt1", 600))),
                "/v1/client/profile", call -> {
                    Map<String, Object> u = new LinkedHashMap<>(userMap());
                    if ("PATCH".equals(call.method())) {
                        u.put("name", body(call).get("name"));
                        u.put("profile", body(call).get("profile"));
                    } else {
                        u.put("profile", Map.of("username", "a"));
                    }
                    return TestHttpServer.Response.json(200, json(u));
                }))) {

            FoxLoginClient fox = FoxLoginClient.builder("pk_live_eu_x").baseUrl(server.baseUrl()).build();
            FoxLoginException e = assertThrows(FoxLoginException.class, fox::getProfile);
            assertEquals("signed_out", e.getCode());
            assertEquals(401, e.getStatus());

            fox.signIn("a@b.com", "pw");
            assertEquals("a", fox.getProfile().profile().get("username"));
            List<String> states = new CopyOnWriteArrayList<>();
            fox.onChange(s -> states.add(s instanceof AuthState.SignedIn ? "signed_in" : "signed_out"));
            User u = fox.updateProfile("Ece", Map.of("username", "ece"));
            assertEquals("Ece", u.name());
            assertEquals("ece", fox.getUser().profile().get("username"));
            assertEquals(List.of("signed_in"), states);

            TestHttpServer.RecordedCall call = lastCallTo(server, "/v1/client/profile");
            assertEquals("PATCH", call.method());
            assertEquals(List.of("Bearer at1"), call.headers().get("Authorization"));
            assertEquals(Map.of("name", "Ece", "profile", Map.of("username", "ece")), body(call));
        }
    }

    @Test
    void multiRegionSignUpGoesToTheCountrysRegionSignInToTheAddresssRegion() throws IOException {
        Map<String, Object> trSession = sessionMap("at3", "rt3", 600);
        Map<String, Object> trUser = new LinkedHashMap<>(userMap());
        trUser.put("id", "usr_tr_1");
        trUser.put("region", "TR");
        trUser.put("country", "TR");
        trSession.put("user", trUser);
        Map<String, Object> pair = new LinkedHashMap<>(sessionMap("at4", "rt4", 600));
        pair.remove("user");
        String wrongRegion = "{\"error\":{\"code\":\"wrong_region\",\"message\":\"x\","
                + "\"details\":{\"region\":\"TR\",\"host\":\"https://tr.auth.foxlogin.app\"}}}";
        String invalidCredentials = "{\"error\":{\"code\":\"invalid_credentials\",\"message\":\"x\"}}";

        try (TestHttpServer tr = new TestHttpServer(Map.of(
                "/v1/client/sign_up", call -> TestHttpServer.Response.json(202, "{\"status\":\"verification_sent\"}"),
                "/v1/client/sign_up/verify", call -> TestHttpServer.Response.json(200, json(trSession)),
                "/v1/client/sign_in", call -> TestHttpServer.Response.json(200, json(trSession)),
                "/v1/client/token", call -> TestHttpServer.Response.json(200, json(pair)),
                "/v1/client/sign_out", call -> new TestHttpServer.Response(204, null, Map.of())));
             TestHttpServer eu = new TestHttpServer(Map.of(
                "/v1/client/app", call -> TestHttpServer.Response.json(200, "{\"regions\":{\"hosts\":{"
                        + "\"EU\":\"https://eu.auth.foxlogin.app\",\"TR\":\"https://tr.auth.foxlogin.app\"},"
                        + "\"countries\":{\"TR\":\"TR\"},\"default\":\"EU\"}}"),
                "/v1/client/sign_up", call -> TestHttpServer.Response.json(409, wrongRegion),
                "/v1/client/sign_up/verify", call -> TestHttpServer.Response.json(401, invalidCredentials),
                "/v1/client/sign_in", call -> TestHttpServer.Response.json(401, invalidCredentials),
                "/v1/client/locate", call -> {
                    boolean isTr = ((String) body(call).get("email")).endsWith(".tr");
                    return TestHttpServer.Response.json(200, isTr
                            ? "{\"region\":\"TR\",\"host\":\"https://tr.auth.foxlogin.app\"}"
                            : "{\"region\":\"EU\",\"host\":\"https://eu.auth.foxlogin.app\"}");
                }))) {

            Map<String, String> hosts = Map.of("eu", eu.baseUrl(), "TR", tr.baseUrl() + "/");
            FoxLoginClient fox = FoxLoginClient.builder("pk_live_eu_x").baseUrl(eu.baseUrl()).regionHosts(hosts).build();
            assertEquals("TR", fox.regionForCountry("tr"));
            assertEquals("EU", fox.regionForCountry("DE"));

            fox.signUp("ayse@anka.com.tr", "correct horse battery", "tr", null);
            assertEquals(1, tr.countCallsTo("/v1/client/sign_up"));
            assertEquals(0, eu.countCallsTo("/v1/client/sign_up"), "never sent to the wrong region");
            assertEquals(1, eu.countCallsTo("/v1/client/app"), "app config is cached");

            fox.verifySignUp("ayse@anka.com.tr", "123456");
            assertEquals(0, eu.countCallsTo("/v1/client/locate"), "the sign-up host is remembered");
            assertEquals("TR", fox.getUser().region());
            assertEquals("at4", fox.refresh());
            assertEquals(1, tr.countCallsTo("/v1/client/token"), "refresh at the session's region");
            fox.signOut();
            assertEquals(1, tr.countCallsTo("/v1/client/sign_out"));

            // A country the app config maps to EU, but EU answers wrong_region: retried once at TR.
            fox.signUp("mehmet@anka.com.tr", "correct horse battery", "DE", null);
            assertEquals(1, eu.countCallsTo("/v1/client/sign_up"));
            assertEquals(2, tr.countCallsTo("/v1/client/sign_up"));

            FoxLoginClient fresh = FoxLoginClient.builder("pk_live_eu_x").baseUrl(eu.baseUrl()).regionHosts(hosts).build();
            fresh.signIn("ayse@anka.com.tr", "correct horse battery");
            assertEquals(1, eu.countCallsTo("/v1/client/locate"));
            assertEquals(0, eu.countCallsTo("/v1/client/sign_in"));
            assertEquals("usr_tr_1", fresh.getUser().id());

            int before = eu.calls().size() + tr.calls().size();
            FoxLoginException badEmail = assertThrows(FoxLoginException.class,
                    () -> fresh.signUp("not-an-email", "x".repeat(10), "DE", null));
            assertEquals("invalid_email", badEmail.getCode());
            assertEquals(0, badEmail.getStatus());
            assertEquals("email", badEmail.getDetails().get("field"));
            FoxLoginException badPhone = assertThrows(FoxLoginException.class,
                    () -> fresh.signUp("a@b.co", "x".repeat(10), "DE", null, Map.of("phone", "0532 123")));
            assertEquals("invalid_field", badPhone.getCode());
            assertEquals(0, badPhone.getStatus());
            assertEquals("phone", badPhone.getDetails().get("field"));
            assertEquals(before, eu.calls().size() + tr.calls().size(), "nothing sent");
        }
    }

    @Test
    void checkAvailabilityPostsFieldAndValue() throws IOException {
        try (TestHttpServer server = new TestHttpServer(Map.of(
                "/v1/client/check", call -> TestHttpServer.Response.json(200,
                        "{\"field\":\"username\",\"value\":\"ece\",\"available\":true}")))) {
            FoxLoginClient fox = FoxLoginClient.builder("pk_live_eu_x").baseUrl(server.baseUrl()).build();
            Availability a = fox.checkAvailability("username", "ece");
            assertTrue(a.available());
            assertEquals("ece", a.value());
            assertEquals(Map.of("field", "username", "value", "ece"), body(server.calls().get(0)));
        }
    }

    @Test
    void validators() {
        assertTrue(Validators.isValidEmail("ayse@anka.com.tr"));
        assertFalse(Validators.isValidEmail("ayse@anka"));
        assertFalse(Validators.isValidEmail("a b@c.de"));
        assertFalse(Validators.isValidEmail("a@b..co"));
        assertEquals("+905321234567", Validators.normalizePhone("+90 (532) 123-45-67"));
        assertFalse(Validators.isValidPhone("05321234567"), "needs + and the country code");
        assertTrue(Validators.isValidPhone("+1 415 555 2671"));
        assertTrue(Validators.isValidUsername("ece_k"));
        assertFalse(Validators.isValidUsername("ec"));
        assertFalse(Validators.isValidUsername("a@b"));
    }

    private static String header(TestHttpServer.RecordedCall call, String name) {
        List<String> v = call.headers().get(name);
        return v == null || v.isEmpty() ? null : v.get(0);
    }

    @Test
    void twoFactorRequiredByApplicationSetupAndEnableWithMfaTokenFinishSignIn() throws IOException {
        Map<String, Object> enabled = new LinkedHashMap<>(sessionMap("at9", "rt9", 600));
        enabled.put("recovery_codes", List.of());
        try (TestHttpServer server = new TestHttpServer(Map.of(
                "/v1/client/sign_in", call -> TestHttpServer.Response.json(200,
                        "{\"status\":\"mfa_setup_required\",\"mfa_token\":\"mfa_s1\"}"),
                "/v1/client/mfa/totp/setup", call -> TestHttpServer.Response.json(
                        "mfa_s1".equals(body(call).get("mfa_token")) ? 200 : 401,
                        "{\"secret\":\"ABC\",\"otpauth_url\":\"otpauth://totp/x\"}"),
                "/v1/client/mfa/totp/enable", call -> {
                    Map<?, ?> b = body(call);
                    boolean ok = "mfa_s1".equals(b.get("mfa_token")) && "123456".equals(b.get("code"));
                    return TestHttpServer.Response.json(200, ok ? json(enabled) : "{}");
                },
                "/v1/client/mfa/totp/disable", call -> new TestHttpServer.Response(204, "", Map.of())))) {
            FoxLoginClient fox = FoxLoginClient.builder("pk_live_eu_x").baseUrl(server.baseUrl()).build();

            SignInResult r = fox.signIn("a@b.com", "pw");
            assertEquals(new SignInResult.MfaSetupRequired("mfa_s1"), r);
            assertTrue(fox.getState() instanceof AuthState.SignedOut);

            assertEquals(new TotpSetup("ABC", "otpauth://totp/x"), fox.setupTotp("mfa_s1"));
            TotpEnabled done = fox.enableTotp("123456", "mfa_s1");
            assertEquals(List.of(), done.recoveryCodes());
            assertEquals("usr_eu_1", done.user().id());
            assertEquals("at9", fox.getToken());

            // Signed in: the same calls use the access token.
            fox.disableTotp("654321");
            TestHttpServer.RecordedCall disable = server.calls().stream()
                    .filter(c -> c.path().equals("/v1/client/mfa/totp/disable")).findFirst().orElseThrow();
            assertEquals("Bearer at9", header(disable, "Authorization"));
            assertEquals(Map.of("code", "654321"), body(disable));
        }
    }

    @Test
    void totpCallsNeedASessionWithoutMfaToken() {
        FoxLoginClient fox = FoxLoginClient.builder("pk_live_eu_x").baseUrl("http://127.0.0.1:1").build();
        FoxLoginException e = assertThrows(FoxLoginException.class, fox::setupTotp);
        assertEquals("signed_out", e.getCode());
        assertEquals(401, e.getStatus());
    }

    @Test
    void googleProfileRequiredCarriesFieldsAndCompleteGoogleSignUpSendsThem() throws IOException {
        Map<String, Object> done = new LinkedHashMap<>(sessionMap("at5", "rt5", 600));
        Map<String, Object> u = new LinkedHashMap<>(userMap());
        u.put("profile", Map.of("username", "ada"));
        done.put("user", u);
        try (TestHttpServer server = new TestHttpServer(Map.of(
                "/v1/client/oauth/complete", call -> {
                    Object profile = body(call).get("profile");
                    boolean ok = profile instanceof Map<?, ?> m && "ada".equals(m.get("username"));
                    return TestHttpServer.Response.json(200, ok ? json(done) : "{}");
                }))) {
            FoxLoginClient fox = FoxLoginClient.builder("pk_live_eu_x").baseUrl(server.baseUrl()).build();

            GoogleRedirectResult r = fox.handleRedirect(
                    "https://a.example/cb?fox_status=profile_required&fox_ticket=fxc_2&fox_fields=username,phone&fox_country=DE&state=s1", "s1");
            assertEquals(new GoogleRedirectResult.ProfileRequired("fxc_2", List.of("username", "phone"), "DE"), r);

            FoxLoginException bad = assertThrows(FoxLoginException.class,
                    () -> fox.completeGoogleSignUp("fxc_2", null, Map.of("username", "ada", "phone", "0532")));
            assertEquals("invalid_field", bad.getCode());
            assertEquals(0, server.calls().size(), "nothing sent");

            SignInResult s = fox.completeGoogleSignUp("fxc_2", null, Map.of("username", "ada", "phone", "+905321112233"));
            assertEquals("ada", ((SignInResult.SignedIn) s).user().profile().get("username"));
            Map<?, ?> sent = body(server.calls().get(0));
            assertEquals("fxc_2", sent.get("ticket"));
            assertFalse(sent.containsKey("country"), "country is optional");
        }
    }

    @Test
    void handleRedirectCountryRequiredErrorsStateAndForeignUrls() {
        FoxLoginClient fox = FoxLoginClient.builder("pk_live_eu_x").baseUrl("http://127.0.0.1:1").build();
        assertNull(fox.handleRedirect("https://a.example/cb?x=1"));
        assertEquals(new GoogleRedirectResult.CountryRequired("fxc_1"),
                fox.handleRedirect("https://a.example/cb?fox_status=country_required&fox_ticket=fxc_1&state=s1", "s1"));
        GoogleRedirectResult noCountry = fox.handleRedirect(
                "https://a.example/cb?fox_status=profile_required&fox_ticket=t&fox_fields=&state=s1", "s1");
        assertEquals(new GoogleRedirectResult.ProfileRequired("t", List.of(), null), noCountry);
        FoxLoginException denied = assertThrows(FoxLoginException.class,
                () -> fox.handleRedirect("https://a.example/cb?fox_error=access_denied"));
        assertEquals("access_denied", denied.getCode());
        assertFalse(denied.isRetryable());
        FoxLoginException state = assertThrows(FoxLoginException.class,
                () -> fox.handleRedirect("https://a.example/cb?fox_status=country_required&fox_ticket=t&state=a", "b"));
        assertEquals("invalid_state", state.getCode());
    }

    @Test
    void checkIpReadsTheIpCountryDecision() throws IOException {
        try (TestHttpServer server = new TestHttpServer(Map.of(
                "/v1/client/ip", call -> TestHttpServer.Response.json(200,
                        "{\"country\":\"US\",\"sign_up_allowed\":false,\"sign_in_allowed\":true,\"ip_check\":true}")))) {
            FoxLoginClient fox = FoxLoginClient.builder("pk_live_eu_x").baseUrl(server.baseUrl()).build();
            assertEquals(new IpCheck("US", false, true, true), fox.checkIp());
            assertEquals("GET", server.calls().get(0).method());
            assertEquals("pk_live_eu_x", header(server.calls().get(0), "X-Fox-Publishable-Key"));
        }
    }

    @Test
    void smsSignInLocatesByPhoneSendsAndVerifies() throws IOException {
        Map<String, Object> trSession = new LinkedHashMap<>(sessionMap("at3", "rt3", 600));
        Map<String, Object> trUser = new LinkedHashMap<>(userMap());
        trUser.put("region", "TR");
        trSession.put("user", trUser);
        try (TestHttpServer tr = new TestHttpServer(Map.of(
                "/v1/client/sign_in/sms", call -> TestHttpServer.Response.json(202, "{\"status\":\"code_sent\"}"),
                "/v1/client/sign_in/sms/verify", call -> TestHttpServer.Response.json(200,
                        "123456".equals(body(call).get("code")) ? json(trSession) : "{}")));
             TestHttpServer eu = new TestHttpServer(Map.of(
                "/v1/client/locate", call -> TestHttpServer.Response.json(200,
                        "+905321234567".equals(body(call).get("phone"))
                                ? "{\"region\":\"TR\",\"host\":\"https://tr.auth.foxlogin.app\"}" : "{}")))) {
            FoxLoginClient fox = FoxLoginClient.builder("pk_live_eu_x").baseUrl(eu.baseUrl())
                    .regionHosts(Map.of("TR", tr.baseUrl())).build();

            FoxLoginException bad = assertThrows(FoxLoginException.class, () -> fox.sendSmsCode("0532"));
            assertEquals("invalid_field", bad.getCode());
            assertEquals("phone", bad.getDetails().get("field"));
            assertEquals(0, eu.calls().size() + tr.calls().size(), "nothing sent");

            assertEquals("code_sent", fox.sendSmsCode("+90 532 123 45 67").status());
            assertEquals(1, tr.countCallsTo("/v1/client/sign_in/sms"));
            assertEquals(Map.of("phone", "+905321234567"), body(tr.calls().get(0)));

            SignInResult r = fox.signInWithSms("+905321234567", "123456");
            assertTrue(r instanceof SignInResult.SignedIn);
            assertEquals("at3", fox.getToken());
            assertEquals(1, eu.countCallsTo("/v1/client/locate"), "located once, then cached");
        }
    }
}
