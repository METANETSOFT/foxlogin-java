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
                            + "&redirect_uri=https%3A%2F%2Fa.example%2Fcb&state=s1&country=TR",
                    eu.googleSignInUrl("https://a.example/cb", "s1", "TR"));
            assertTrue(!eu.googleSignInUrl("https://a.example/cb").contains("state="));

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

            FoxLoginClient fox = FoxLoginClient.builder("pk_live_eu_x").baseUrl(server.baseUrl()).build();
            fox.signUp("a@b.com", "pw", "TR", null, Map.of("username", "ayse", "plan", "pro"));
            assertEquals(Map.of("username", "ayse", "plan", "pro"), body(server.calls().get(0)).get("profile"));

            FoxLoginException e = assertThrows(FoxLoginException.class,
                    () -> fox.signUp("b@b.com", "pw", "TR", null, Map.of("username", "taken")));
            assertEquals(409, e.getStatus());
            assertEquals("field_taken", e.getCode());
            assertEquals("username", e.getDetails().get("field"));
        }
    }
}
