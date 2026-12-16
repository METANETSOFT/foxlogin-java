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
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Contract 0.10 management calls: users/batch, user passkeys, invitations, providers, token_alg. */
class FoxLoginAdminV010Test {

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

    private static Map<String, Object> invitation(String id, String status) {
        Map<String, Object> inv = new LinkedHashMap<>();
        inv.put("id", id);
        inv.put("region", "TR");
        inv.put("email", "a@b.com");
        inv.put("country", "TR");
        inv.put("labels", Map.of("plan", "pro"));
        inv.put("status", status);
        inv.put("created_at", "2026-12-10T00:00:00Z");
        inv.put("expires_at", "2026-12-17T00:00:00Z");
        inv.put("send_count", 1);
        return inv;
    }

    private static Map<String, Object> provider(String name, boolean enabled, String mode) {
        Map<String, Object> p = new LinkedHashMap<>();
        p.put("provider", name);
        p.put("enabled", enabled);
        p.put("mode", mode);
        p.put("client_id", "custom".equals(mode) ? "cid" : null);
        p.put("secret_set", "custom".equals(mode));
        p.put("status", "ready");
        p.put("redirect_url", "https://api.foxlogin.app/v1/oauth/" + name + "/callback");
        return p;
    }

    @Test
    void usersInvitationsProvidersAndTheTokenAlgorithm() throws IOException {
        Map<String, Object> user = new LinkedHashMap<>();
        user.put("id", "usr_tr_1");
        user.put("region", "TR");
        user.put("email", "a@b.com");
        user.put("email_verified", true);
        user.put("country", "TR");
        user.put("status", "active");
        user.put("labels", Map.of());
        user.put("created_at", "2026-12-10T00:00:00Z");
        Map<String, Object> application = new LinkedHashMap<>();
        application.put("id", "app_1");
        application.put("name", "Anka");
        application.put("region", "EU");
        application.put("token_alg", "ML-DSA-44");
        Map<String, Object> passkey = Map.of("id", "pk_1", "name", "Laptop", "backed_up", false, "created_at", "x");

        Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> routes = new HashMap<>();
        routes.put("/v1/applications/app_1", c -> ok(application));
        routes.put("/v1/applications/app_1/users/batch", c -> ok(Map.of("data", List.of(user), "not_found", List.of("usr_eu_9"),
                "regions_unavailable", List.of(), "partial", false)));
        routes.put("/v1/applications/app_1/users/usr_tr_1/passkeys", c -> ok(Map.of("data", List.of(passkey))));
        routes.put("/v1/applications/app_1/users/usr_tr_1/passkeys/pk_1", c -> new TestHttpServer.Response(204, null, Map.of()));
        routes.put("/v1/applications/app_1/invitations", c -> "POST".equals(c.method())
                ? ok(invitation("inv_1", "pending"))
                : ok(Map.of("data", List.of(invitation("inv_1", "pending")), "next_cursor", "cur_2", "partial", false,
                        "regions_unavailable", List.of(), "counts", Map.of("pending", 1))));
        routes.put("/v1/applications/app_1/invitations/bulk", c -> {
            Map<String, Object> failed = new LinkedHashMap<>();
            failed.put("email", "bad@");
            failed.put("status", "failed");
            failed.put("error", Map.of("code", "invalid_email", "message", "Enter a valid email address."));
            return ok(Map.of("data", List.of(Map.of("email", "a@b.com", "status", "created", "invitation",
                    invitation("inv_2", "pending")), failed), "created", 1, "failed", 1));
        });
        routes.put("/v1/applications/app_1/invitations/inv_1", c -> ok(invitation("inv_1", "pending")));
        routes.put("/v1/applications/app_1/invitations/inv_1/revoke", c -> ok(invitation("inv_1", "revoked")));
        routes.put("/v1/applications/app_1/invitations/inv_1/resend", c -> ok(invitation("inv_1", "pending")));
        routes.put("/v1/applications/app_1/providers", c -> ok(Map.of("data", List.of(provider("google", true, "platform"),
                provider("apple", false, "platform")))));
        routes.put("/v1/applications/app_1/providers/github", c -> "PUT".equals(c.method())
                ? ok(provider("github", true, "custom"))
                : ok(provider("github", false, "platform")));

        try (TestHttpServer server = new TestHttpServer(routes)) {
            FoxLoginAdmin admin = FoxLoginAdmin.builder("sk_live_eu_x").baseUrl(server.baseUrl()).build();

            Application app = admin.applications().get("app_1");
            assertEquals("ML-DSA-44", app.tokenAlg());

            UserBatch batch = admin.users().batch("app_1", List.of("usr_tr_1", "usr_eu_9"));
            assertEquals("usr_tr_1", batch.data().get(0).id());
            assertEquals(List.of("usr_eu_9"), batch.notFound());
            assertFalse(batch.partial());
            assertEquals(List.of("usr_tr_1", "usr_eu_9"),
                    MAPPER.convertValue(body(server.calls().get(1)).get("ids"), List.class));

            assertEquals("pk_1", admin.users().listPasskeys("app_1", "usr_tr_1").get(0).id());
            admin.users().deletePasskey("app_1", "usr_tr_1", "pk_1");
            assertEquals("DELETE", server.calls().get(3).method());

            UserInvitation created = admin.invitations().create("app_1", "a@b.com", "TR", "Ada", Map.of("username", "ada"),
                    InvitationOptions.builder().labels(Map.of("plan", "pro")).redirectUrl("https://app.example/invite")
                            .expiresInDays(14).inviterName("Mehmet").build());
            assertEquals("inv_1", created.id());
            assertEquals(Map.of("plan", LabelValue.of("pro")), created.labels());
            JsonNode sent = body(server.calls().get(4));
            assertEquals("TR", sent.get("country").asText());
            assertEquals("ada", sent.get("profile").get("username").asText());
            assertEquals("https://app.example/invite", sent.get("redirect_url").asText());
            assertEquals(14, sent.get("expires_in_days").asInt());
            assertEquals("Mehmet", sent.get("inviter_name").asText());

            admin.invitations().create("app_1", "b@b.com", "DE", null, null, null);
            JsonNode bare = body(server.calls().get(5));
            assertFalse(bare.has("name") || bare.has("profile") || bare.has("labels") || bare.has("expires_in_days"));

            BulkInvitationsResult bulk = admin.invitations().bulk("app_1", List.of("a@b.com", "bad@"), "TR",
                    InvitationOptions.none());
            assertEquals(1, bulk.created());
            assertEquals("inv_2", bulk.data().get(0).invitation().id());
            assertEquals("invalid_email", bulk.data().get(1).error().code());
            assertEquals(2, body(server.calls().get(6)).get("emails").size());

            InvitationList list = admin.invitations().list("app_1", "pending", "a@b.com", 50, "cur_1");
            assertEquals("cur_2", list.nextCursor());
            assertEquals(1, list.counts().get("pending"));
            assertEquals("status=pending&email=a%40b.com&limit=50&cursor=cur_1", server.calls().get(7).query());
            admin.invitations().list("app_1");
            assertNull(server.calls().get(8).query());

            assertEquals("pending", admin.invitations().get("app_1", "inv_1").status());
            assertEquals("revoked", admin.invitations().revoke("app_1", "inv_1").status());
            assertEquals("pending", admin.invitations().resend("app_1", "inv_1").status());
            assertEquals("POST", server.calls().get(11).method());

            List<SocialProvider> providers = admin.providers().list("app_1");
            assertEquals(2, providers.size());
            assertEquals("google", providers.get(0).provider());
            assertFalse(admin.providers().get("app_1", "github").enabled());

            ProviderUpdate update = ProviderUpdate.builder().enabled(true).mode("custom").clientId("cid")
                    .clientSecret("from-env-in-real-code").build();
            assertFalse(update.toString().contains("from-env-in-real-code"), "secrets are not logged");
            SocialProvider github = admin.providers().update("app_1", "github", update);
            assertTrue(github.secretSet());
            TestHttpServer.RecordedCall put = server.calls().get(14);
            assertEquals("PUT", put.method());
            JsonNode putBody = body(put);
            assertTrue(putBody.get("enabled").asBoolean());
            assertEquals("custom", putBody.get("mode").asText());
            assertEquals("cid", putBody.get("credentials").get("client_id").asText());
            assertEquals(2, putBody.get("credentials").size());

            admin.providers().update("app_1", "github", ProviderUpdate.builder().enabled(false).build());
            JsonNode off = body(server.calls().get(15));
            assertEquals(1, off.size());
            assertFalse(off.get("enabled").asBoolean());

            server.calls().forEach(c -> assertEquals("Bearer sk_live_eu_x", c.headers().get("Authorization").get(0)));
        }
    }
}
