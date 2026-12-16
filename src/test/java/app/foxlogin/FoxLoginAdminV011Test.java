package app.foxlogin;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Contract 0.11 management additions: tokens.verify, token_alg on create, sign_in.username, claim link. */
class FoxLoginAdminV011Test {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static TestHttpServer.Response ok(Object body) {
        try {
            return TestHttpServer.Response.json(200, MAPPER.writeValueAsString(body));
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }

    private static TestHttpServer.Response error(int status, String code) {
        return TestHttpServer.Response.json(status, "{\"error\":{\"code\":\"" + code + "\",\"message\":\"x\"}}");
    }

    private static JsonNode body(TestHttpServer.RecordedCall call) {
        try {
            return MAPPER.readTree(call.body());
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }

    private static String header(TestHttpServer.RecordedCall call, String name) {
        for (Map.Entry<String, List<String>> e : call.headers().entrySet()) {
            if (e.getKey().equalsIgnoreCase(name)) {
                return e.getValue().get(0);
            }
        }
        return null;
    }

    private static Map<String, Object> application(String alg) {
        Map<String, Object> app = new LinkedHashMap<>();
        app.put("id", "app_1");
        app.put("name", "Anka");
        app.put("region", "EU");
        app.put("token_alg", alg);
        return app;
    }

    @Test
    void tokensVerifyPostsTheTokenAndReturnsAlgAndClaims() throws IOException {
        Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> routes = new HashMap<>();
        routes.put("/v1/applications/app_1/tokens/verify", c -> body(c).get("token").asText().equals("good")
                ? ok(Map.of("valid", true, "alg", "ML-DSA-44",
                        "claims", Map.of("sub", "usr_eu_1", "app", "app_1", "rgn", "EU", "exp", 1_900_000_000L)))
                : error(401, "invalid_token"));
        try (TestHttpServer server = new TestHttpServer(routes)) {
            FoxLoginAdmin admin = FoxLoginAdmin.builder("sk_live_eu_x").baseUrl(server.baseUrl()).build();

            TokenVerification v = admin.tokens().verify("app_1", "good");
            assertTrue(v.valid());
            assertEquals("ML-DSA-44", v.alg());
            assertEquals("usr_eu_1", v.claims().get("sub"));
            assertEquals(1_900_000_000L, ((Number) v.claims().get("exp")).longValue());

            TestHttpServer.RecordedCall call = server.calls().get(0);
            assertEquals("POST", call.method());
            assertEquals("Bearer sk_live_eu_x", header(call, "Authorization"));
            assertNull(header(call, "Origin"));
            assertNull(header(call, "Sec-Fetch-Site"));

            FoxLoginException bad = assertThrows(FoxLoginException.class, () -> admin.tokens().verify("app_1", "bad"));
            assertEquals(401, bad.getStatus());
            assertEquals("invalid_token", bad.getCode());
        }
    }

    @Test
    void secretKeyInBrowserIsPassedThrough() throws IOException {
        Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> routes = new HashMap<>();
        routes.put("/v1/applications/app_1/tokens/verify", c -> error(403, "secret_key_in_browser"));
        try (TestHttpServer server = new TestHttpServer(routes)) {
            FoxLoginAdmin admin = FoxLoginAdmin.builder("sk_live_eu_x").baseUrl(server.baseUrl()).build();
            assertEquals("secret_key_in_browser",
                    assertThrows(FoxLoginException.class, () -> admin.tokens().verify("app_1", "t")).getCode());
        }
    }

    @Test
    void createSendsTokenAlgOnlyWhenGiven() throws IOException {
        Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> routes = new HashMap<>();
        routes.put("/v1/applications", c -> ok(application(body(c).has("token_alg") ? body(c).get("token_alg").asText() : "EdDSA")));
        try (TestHttpServer server = new TestHttpServer(routes)) {
            FoxLoginAdmin admin = FoxLoginAdmin.builder("fk_live_x").baseUrl(server.baseUrl()).build();

            Application ml = admin.applications().create("Anka", "EU", null, null, null, "ML-DSA-44");
            assertEquals("ML-DSA-44", ml.tokenAlg());
            assertEquals("ML-DSA-44", body(server.calls().get(0)).get("token_alg").asText());

            Application ed = admin.applications().create("Anka", "EU", null, null, null);
            assertEquals("EdDSA", ed.tokenAlg());
            assertFalse(body(server.calls().get(1)).has("token_alg"));
        }
    }

    @Test
    void updateTurnsUsernameSignInOn() throws IOException {
        Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> routes = new HashMap<>();
        routes.put("/v1/applications/app_1", c -> body(c).get("name") != null && "Off".equals(body(c).get("name").asText())
                ? error(400, "username_field_off")
                : ok(application("EdDSA")));
        try (TestHttpServer server = new TestHttpServer(routes)) {
            FoxLoginAdmin admin = FoxLoginAdmin.builder("sk_live_eu_x").baseUrl(server.baseUrl()).build();

            Application app = admin.applications().update("app_1", ApplicationUpdate.builder().usernameSignIn(true).build());
            assertEquals("app_1", app.id());
            TestHttpServer.RecordedCall call = server.calls().get(0);
            assertEquals("PATCH", call.method());
            assertTrue(body(call).get("sign_in").get("username").asBoolean());
            assertEquals(1, body(call).size());

            FoxLoginException off = assertThrows(FoxLoginException.class, () -> admin.applications().update("app_1",
                    ApplicationUpdate.builder().field("name", "Off").usernameSignIn(true).build()));
            assertEquals("username_field_off", off.getCode());
            assertEquals(400, off.getStatus());
        }
    }

    @Test
    void updateSendsEverySetFieldAndOmitsUnsetOnes() throws IOException {
        Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> routes = new HashMap<>();
        routes.put("/v1/applications/app_1", c -> ok(application("EdDSA")));
        try (TestHttpServer server = new TestHttpServer(routes)) {
            FoxLoginAdmin admin = FoxLoginAdmin.builder("sk_live_eu_x").baseUrl(server.baseUrl()).build();
            admin.applications().update("app_1", ApplicationUpdate.builder()
                    .description("Shop")
                    .multiEmail(true).defaultCallingCode(null)
                    .signInMagicLink(true).signInEmailDelivery("api")
                    .passwordMinLength(10).passwordRequireSymbol(true).passwordLeakedCheck(false)
                    .lockoutEnabled(true).lockoutMaxAttempts(5)
                    .sessionIdleTimeoutMinutes(null)
                    .blockDisposableEmail(true)
                    .passwordResetMethod("link")
                    .signUpMode("invitation_only")
                    .mfaPolicy("required").mfaEmail(true)
                    .redirectUrls(List.of("https://a.example/cb"))
                    .allowedOrigins(List.of())
                    .hosted(Map.of("theme", "dark"))
                    .passkeys(Map.of("enabled", false))
                    .build());
            admin.applications().update("app_1", ApplicationUpdate.builder().build());

            JsonNode expected = MAPPER.readTree("""
                    {"description":"Shop","identifiers":{"multi_email":true,"default_calling_code":null},
                     "sign_in":{"magic_link":true,"email_delivery":"api"},
                     "password":{"min_length":10,"require_symbol":true,"leaked_check":false},
                     "lockout":{"enabled":true,"max_attempts":5},"session":{"idle_timeout_minutes":null},
                     "block_disposable_email":true,"password_reset":{"method":"link"},
                     "sign_up":{"mode":"invitation_only"},"mfa":{"policy":"required","email":true},
                     "redirect_urls":["https://a.example/cb"],"allowed_origins":[],
                     "hosted":{"theme":"dark"},"passkeys":{"enabled":false}}
                    """);
            assertEquals(expected, body(server.calls().get(0)));
            assertEquals(0, body(server.calls().get(1)).size());
        }
    }

    @Test
    void organizationClaimLink() throws IOException {
        Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> routes = new HashMap<>();
        routes.put("/v1/claim-link", c -> ok(Map.of("claim_url", "https://foxlogin.app/claim/tok")));
        try (TestHttpServer server = new TestHttpServer(routes)) {
            FoxLoginAdmin admin = FoxLoginAdmin.builder("fk_live_x").baseUrl(server.baseUrl()).build();
            assertEquals("https://foxlogin.app/claim/tok", admin.organization().claimLink().claimUrl());
            TestHttpServer.RecordedCall call = server.calls().get(0);
            assertEquals("POST", call.method());
            assertEquals("Bearer fk_live_x", header(call, "Authorization"));
        }
        Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> claimed = new HashMap<>();
        claimed.put("/v1/claim-link", c -> error(409, "already_claimed"));
        try (TestHttpServer server = new TestHttpServer(claimed)) {
            FoxLoginAdmin admin = FoxLoginAdmin.builder("fk_live_x").baseUrl(server.baseUrl()).build();
            assertEquals("already_claimed",
                    assertThrows(FoxLoginException.class, () -> admin.organization().claimLink()).getCode());
        }
    }
}
