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

            User user = fox.signIn("a@b.com", "pw");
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
}
