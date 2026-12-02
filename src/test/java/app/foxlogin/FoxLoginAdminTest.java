package app.foxlogin;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class FoxLoginAdminTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static Map<String, Object> userMap(String email) {
        Map<String, Object> user = new LinkedHashMap<>();
        user.put("id", "usr_eu_1");
        user.put("region", "EU");
        user.put("email", email);
        user.put("email_verified", false);
        user.put("name", null);
        user.put("country", "DE");
        user.put("status", "active");
        user.put("labels", Map.of());
        user.put("created_at", "2026-12-02T00:00:00Z");
        user.put("last_sign_in_at", null);
        return user;
    }

    private static String json(Object o) throws IOException {
        return MAPPER.writeValueAsString(o);
    }

    @Test
    void rejectsKeysThatAreNotSecretOrOrganizationKeys() {
        for (String key : new String[] {"not_a_key", "pk_live_eu_x", null}) {
            FoxLoginException e = assertThrows(FoxLoginException.class, () -> new FoxLoginAdmin(key));
            assertEquals("invalid_api_key", e.getCode());
            assertEquals("Use a secret key (sk_live_…) or an organization API key (fk_live_…).", e.getMessage());
        }
        assertThrows(FoxLoginException.class, () -> FoxLoginAdmin.builder("pk_live_eu_x").build());
    }

    @Test
    void acceptsSecretKeyAndSendsItAsBearer() throws Exception {
        try (TestHttpServer server = new TestHttpServer(Map.of(
                "/v1/applications/app_1/users/usr_eu_1", call -> {
                    try {
                        return TestHttpServer.Response.json(200, json(userMap("a@b.com")));
                    } catch (IOException ex) {
                        throw new RuntimeException(ex);
                    }
                }))) {

            FoxLoginAdmin admin = FoxLoginAdmin.builder("sk_live_eu_x").baseUrl(server.baseUrl()).build();
            assertEquals("usr_eu_1", admin.users().get("app_1", "usr_eu_1").id());
            assertEquals("Bearer sk_live_eu_x", server.calls().get(0).headers().get("Authorization").get(0));
        }
    }

    @Test
    void sendsApiKeyAndMaps409ToEmailExists() throws Exception {
        try (TestHttpServer server = new TestHttpServer(Map.of(
                "/v1/applications/app_1/users", call -> {
                    try {
                        Map<?, ?> body = MAPPER.readValue(call.body(), Map.class);
                        if ("dup@b.com".equals(body.get("email"))) {
                            return TestHttpServer.Response.json(409,
                                    "{\"error\":{\"code\":\"email_exists\",\"message\":\"exists\",\"details\":{\"user_id\":\"usr_eu_9\"}}}");
                        }
                        return TestHttpServer.Response.json(201, json(userMap((String) body.get("email"))));
                    } catch (IOException ex) {
                        throw new RuntimeException(ex);
                    }
                }))) {

            FoxLoginAdmin admin = new FoxLoginAdmin("fk_live_x", server.baseUrl(), null);

            User created = admin.users().create("app_1", "a@b.com", "DE", null, null, null, false);
            assertEquals("usr_eu_1", created.id());

            String auth = server.calls().get(0).headers().get("Authorization") != null
                    ? server.calls().get(0).headers().get("Authorization").get(0)
                    : null;
            assertEquals("Bearer fk_live_x", auth);

            FoxLoginException e = assertThrows(FoxLoginException.class,
                    () -> admin.users().create("app_1", "dup@b.com", "DE", null, null, null, false));
            assertEquals("email_exists", e.getCode());
            assertEquals("usr_eu_9", e.getDetails().get("user_id"));
        }
    }

    @Test
    void applicationsCreateHappyPath() throws Exception {
        Map<String, Object> app = new LinkedHashMap<>();
        app.put("id", "app_1");
        app.put("name", "My App");
        app.put("region", "EU");
        app.put("multi_region", false);
        app.put("block", "b1");
        app.put("sector", null);
        app.put("user_countries", java.util.List.of());
        app.put("country_restriction", Map.of("mode", "all", "countries", java.util.List.of()));
        app.put("publishable_key", "pk_live_eu_abc");
        app.put("created_at", "2026-12-02T00:00:00Z");

        try (TestHttpServer server = new TestHttpServer(Map.of(
                "/v1/applications", call -> {
                    try {
                        return TestHttpServer.Response.json(201, json(app));
                    } catch (IOException ex) {
                        throw new RuntimeException(ex);
                    }
                }))) {

            FoxLoginAdmin admin = new FoxLoginAdmin("fk_live_x", server.baseUrl(), null);
            Application created = admin.applications().create("My App", "EU", null, null, null);
            assertEquals("app_1", created.id());
            assertTrue(created.publishableKey().startsWith("pk_live_eu_"));
        }
    }
}
