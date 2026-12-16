package app.foxlogin;

import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;

import static app.foxlogin.DiscoveryFixtures.PATH;
import static app.foxlogin.DiscoveryFixtures.doc;
import static app.foxlogin.DiscoveryFixtures.json;
import static app.foxlogin.DiscoveryFixtures.op;
import static app.foxlogin.DiscoveryFixtures.serve;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * SDK contract 0.11: the client sends calls where the deployment's discovery document says,
 * with no code change. These tests use only the API of earlier versions, so they also run
 * against code without discovery (and fail there).
 */
class DiscoveryRegionsTest {

    static Map<String, Object> user(String region) {
        Map<String, Object> u = new LinkedHashMap<>();
        u.put("id", "usr_" + region.toLowerCase() + "_1");
        u.put("region", region);
        u.put("email", "ana@example.com");
        u.put("email_verified", true);
        u.put("country", "US");
        u.put("status", "active");
        u.put("created_at", "2026-12-02T00:00:00Z");
        return u;
    }

    static Map<String, Object> session(String region) {
        Map<String, Object> s = new LinkedHashMap<>();
        s.put("user", user(region));
        s.put("session_id", "ses_1");
        s.put("access_token", "at1");
        s.put("refresh_token", "rt1");
        s.put("token_type", "Bearer");
        s.put("expires_in", 600);
        return s;
    }

    /** A region that exists only in the document (US) is where the account's calls go. */
    @Test
    void aRegionOnlyInTheDocumentIsUsed() throws Exception {
        try (TestHttpServer us = new TestHttpServer(Map.of(
                "/v1/client/profile", c -> TestHttpServer.Response.json(200, json(user("US")))))) {
            AtomicReference<String> euBase = new AtomicReference<>();
            Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> euRoutes = new LinkedHashMap<>();
            euRoutes.put(PATH, c -> serve(doc(euBase.get(), Map.of("EU", euBase.get(), "US", us.baseUrl()), Map.of()),
                    "\"d1\"", 300));
            euRoutes.put("/v1/client/locate", c -> TestHttpServer.Response.json(404, "{}"));
            euRoutes.put("/v1/client/sign_in", c -> TestHttpServer.Response.json(200, json(session("US"))));
            try (TestHttpServer eu = new TestHttpServer(euRoutes)) {
                euBase.set(eu.baseUrl());
                FoxLoginClient fox = FoxLoginClient.builder("pk_live_eu_x").baseUrl(eu.baseUrl()).build();
                fox.signIn("ana@example.com", "pw");
                assertEquals(us.baseUrl(), fox.accountHost());
                assertEquals("US", fox.getProfile().region());
                assertEquals(1, us.countCallsTo("/v1/client/profile"));
            }
        }
    }

    /** A path moved in the document is where the typed method sends the call. */
    @Test
    void aPathMovedInTheDocumentIsUsed() throws Exception {
        AtomicReference<String> base = new AtomicReference<>();
        Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> routes = new LinkedHashMap<>();
        routes.put(PATH, c -> serve(doc(base.get(), Map.of("EU", base.get()), Map.of(
                "client.sign_in", op("POST", "/v2/client/sign-in", "region"),
                "client.profile.get", op("GET", "/v2/client/me", "region"))), "\"d1\"", 300));
        routes.put("/v1/client/locate", c -> TestHttpServer.Response.json(404, "{}"));
        routes.put("/v2/client/sign-in", c -> TestHttpServer.Response.json(200, json(session("EU"))));
        routes.put("/v2/client/me", c -> TestHttpServer.Response.json(200, json(user("EU"))));
        try (TestHttpServer eu = new TestHttpServer(routes)) {
            base.set(eu.baseUrl());
            FoxLoginClient fox = FoxLoginClient.builder("pk_live_eu_x").baseUrl(eu.baseUrl()).build();
            fox.signIn("ana@example.com", "pw");
            fox.getProfile();
            assertEquals(1, eu.countCallsTo("/v2/client/sign-in"));
            assertEquals(1, eu.countCallsTo("/v2/client/me"));
            assertEquals(0, eu.countCallsTo("/v1/client/sign_in"));
        }
    }

    /** The Management API host and a moved path come from the document. */
    @Test
    void theManagementApiAndItsPathsComeFromTheDocument() throws Exception {
        try (TestHttpServer api = new TestHttpServer(Map.of(
                "/v2/apps/app_1/people/usr_eu_1", c -> TestHttpServer.Response.json(200, json(user("EU")))))) {
            AtomicReference<String> base = new AtomicReference<>();
            try (TestHttpServer entry = new TestHttpServer(Map.of(PATH, c -> serve(doc(api.baseUrl(),
                    Map.of("EU", "https://eu.auth.foxlogin.app"),
                    Map.of("users.get", op("GET", "/v2/apps/{app_id}/people/{user_id}", "management"))), "\"d1\"", 300)))) {
                base.set(entry.baseUrl());
                FoxLoginAdmin admin = FoxLoginAdmin.builder("sk_live_eu_x").baseUrl(entry.baseUrl()).build();
                assertEquals("EU", admin.users().get("app_1", "usr_eu_1").region());
                assertEquals(1, api.countCallsTo("/v2/apps/app_1/people/usr_eu_1"));
            }
        }
    }
}
