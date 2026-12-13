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
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Contract 0.11 client additions: sign-in with an identifier, locate by username, {@code sign_in.username}. */
class FoxLoginClientV011Test {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static TestHttpServer.Response ok(Object body) {
        try {
            return TestHttpServer.Response.json(200, MAPPER.writeValueAsString(body));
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

    private static List<TestHttpServer.RecordedCall> calls(TestHttpServer server, String path) {
        return server.calls().stream().filter(c -> c.path().equals(path)).toList();
    }

    private static Map<String, Object> session() {
        Map<String, Object> user = new LinkedHashMap<>();
        user.put("id", "usr_tr_1");
        user.put("region", "TR");
        user.put("email", "a@b.com");
        user.put("email_verified", true);
        user.put("country", "TR");
        user.put("status", "active");
        user.put("labels", Map.of());
        user.put("created_at", "2026-12-13T00:00:00Z");
        Map<String, Object> s = new LinkedHashMap<>();
        s.put("user", user);
        s.put("session_id", "ses_tr_1");
        s.put("access_token", "at1");
        s.put("refresh_token", "rt1");
        s.put("token_type", "Bearer");
        s.put("expires_in", 600);
        return s;
    }

    private static Map<String, Object> appInfo(boolean username) {
        Map<String, Object> config = new LinkedHashMap<>();
        config.put("id", "app_1");
        config.put("name", "Anka");
        config.put("region", "EU");
        config.put("sign_in", Map.of("password", true, "email_code", false, "magic_link", false, "username", username));
        return config;
    }

    /** EU entry host (app info, locate) and TR (sign-in). */
    private static final class Regions implements AutoCloseable {
        final TestHttpServer eu;
        final TestHttpServer tr;
        final FoxLoginClient fox;

        Regions(boolean usernameSignIn, Function<TestHttpServer.RecordedCall, TestHttpServer.Response> signIn) throws IOException {
            Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> trRoutes = new HashMap<>();
            trRoutes.put("/v1/client/sign_in", signIn);
            this.tr = new TestHttpServer(trRoutes);
            Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> euRoutes = new HashMap<>();
            euRoutes.put("/v1/client/app", c -> ok(appInfo(usernameSignIn)));
            euRoutes.put("/v1/client/locate", c -> ok(Map.of("region", "TR", "host", "https://tr.auth.foxlogin.app")));
            euRoutes.put("/v1/client/sign_in", c -> ok(session()));
            this.eu = new TestHttpServer(euRoutes);
            this.fox = FoxLoginClient.builder("pk_live_eu_x").baseUrl(eu.baseUrl())
                    .regionHosts(Map.of("EU", eu.baseUrl(), "TR", tr.baseUrl()))
                    .storage(new MemorySessionStorage())
                    .build();
        }

        @Override
        public void close() {
            eu.close();
            tr.close();
        }
    }

    @Test
    void appInfoExposesUsernameSignIn() throws IOException {
        try (Regions r = new Regions(true, c -> ok(session()))) {
            assertTrue(r.fox.getAppConfig().signIn().username());
        }
        try (Regions r = new Regions(false, c -> ok(session()))) {
            assertFalse(r.fox.getAppConfig().signIn().username());
        }
        assertFalse(new AppConfig.SignIn(true, true, true).username());
    }

    @Test
    void aUsernameIsLocatedAndSentAsTheIdentifier() throws IOException {
        try (Regions r = new Regions(true, c -> ok(session()))) {
            SignInResult result = r.fox.signInWithIdentifier("ada", "pw");
            assertInstanceOf(SignInResult.SignedIn.class, result);

            JsonNode locate = body(calls(r.eu, "/v1/client/locate").get(0));
            assertEquals("ada", locate.get("username").asText());
            assertNull(locate.get("email"));

            JsonNode sent = body(calls(r.tr, "/v1/client/sign_in").get(0));
            assertEquals("ada", sent.get("identifier").asText());
            assertEquals("pw", sent.get("password").asText());
            assertNull(sent.get("email"));
            assertTrue(calls(r.eu, "/v1/client/sign_in").isEmpty());
        }
    }

    @Test
    void anEmailIdentifierIsLocatedByEmail() throws IOException {
        try (Regions r = new Regions(true, c -> ok(session()))) {
            r.fox.signInWithIdentifier("a@b.com", "pw");
            assertEquals("a@b.com", body(calls(r.eu, "/v1/client/locate").get(0)).get("email").asText());
            assertEquals("a@b.com", body(calls(r.tr, "/v1/client/sign_in").get(0)).get("identifier").asText());
        }
    }

    @Test
    void withUsernameSignInOffTheIdentifierGoesToTheEntryHostWithoutLocate() throws IOException {
        try (Regions r = new Regions(false, c -> ok(session()))) {
            r.fox.signInWithIdentifier("ada", "pw");
            assertTrue(calls(r.eu, "/v1/client/locate").isEmpty());
            assertEquals("ada", body(calls(r.eu, "/v1/client/sign_in").get(0)).get("identifier").asText());
        }
    }

    @Test
    void signInWithAnEmailStillSendsEmail() throws IOException {
        try (Regions r = new Regions(true, c -> ok(session()))) {
            r.fox.signIn("a@b.com", "pw");
            JsonNode sent = body(calls(r.tr, "/v1/client/sign_in").get(0));
            assertEquals("a@b.com", sent.get("email").asText());
            assertNull(sent.get("identifier"));
        }
    }

    @Test
    void aWrongUsernameFailsLikeAWrongPassword() throws IOException {
        try (Regions r = new Regions(true, c -> TestHttpServer.Response.json(401,
                "{\"error\":{\"code\":\"invalid_credentials\",\"message\":\"Wrong username or password.\"}}"))) {
            FoxLoginException e = assertThrows(FoxLoginException.class, () -> r.fox.signInWithIdentifier("nobody", "pw"));
            assertEquals("invalid_credentials", e.getCode());
            assertEquals(401, e.getStatus());
        }
    }
}
