package app.foxlogin;

import org.junit.jupiter.api.Test;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Signature;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;

import static app.foxlogin.DiscoveryFixtures.PATH;
import static app.foxlogin.DiscoveryFixtures.doc;
import static app.foxlogin.DiscoveryFixtures.json;
import static app.foxlogin.DiscoveryFixtures.op;
import static app.foxlogin.DiscoveryFixtures.serve;
import static app.foxlogin.DiscoveryRegionsTest.session;
import static app.foxlogin.DiscoveryRegionsTest.user;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** SDK contract 0.11: the discovery document (cache, fallback, host check, request, key sets). */
class DiscoveryTest {

    private static final String KEY = "pk_live_eu_x";

    /** A stub region whose discovery answer a test can change. */
    private static final class Stub implements AutoCloseable {
        final AtomicReference<Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> discovery = new AtomicReference<>();
        final TestHttpServer server;

        Stub(Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> routes) throws Exception {
            Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> all = new LinkedHashMap<>(routes);
            all.put(PATH, c -> discovery.get().apply(c));
            all.putIfAbsent("/v1/client/locate", c -> TestHttpServer.Response.json(404, "{}"));
            server = new TestHttpServer(all);
        }

        String base() {
            return server.baseUrl();
        }

        long discoveryCalls() {
            return server.countCallsTo(PATH);
        }

        @Override
        public void close() {
            server.close();
        }
    }

    private static TestHttpServer.Response unavailable(TestHttpServer.RecordedCall c) {
        return TestHttpServer.Response.json(503, "{\"error\":{\"code\":\"discovery_unavailable\",\"message\":\"down\"}}");
    }

    private static Map<String, Object> moved(String signInPath) {
        return Map.of("client.sign_in", op("POST", signInPath, "region"));
    }

    private static Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> signInRoutes() {
        Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> r = new LinkedHashMap<>();
        for (String p : List.of("/v1/client/sign_in", "/v2/sign-in", "/v3/sign-in")) {
            r.put(p, c -> TestHttpServer.Response.json(200, json(session("EU"))));
        }
        return r;
    }

    private static FoxLoginClient client(Stub stub, AtomicLong clock, SessionStorage storage) {
        FoxLoginClient.Builder b = FoxLoginClient.builder(KEY).baseUrl(stub.base());
        if (storage != null) {
            b.storage(storage);
        }
        FoxLoginClient fox = b.build();
        fox.discovery().setClock(clock::get);
        return fox;
    }

    @Test
    void requestReachesAnOperationTheSdkHasNoMethodFor() throws Exception {
        AtomicReference<TestHttpServer.RecordedCall> seen = new AtomicReference<>();
        Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> routes = signInRoutes();
        routes.put("/v1/client/widgets/a b/c", c -> { // the server decodes the path
            seen.set(c);
            return TestHttpServer.Response.json(200, "{\"widget\":\"ok\",\"n\":[1,2]}");
        });
        try (Stub stub = new Stub(routes)) {
            stub.discovery.set(c -> serve(doc(stub.base(), Map.of("EU", stub.base()), Map.of(
                    "client.widgets.get", op("GET", "/v1/client/widgets/{widget_id}", "region"),
                    "users.get", op("GET", "/v1/applications/{app_id}/users/{user_id}", "management"))), "\"d1\"", 300));
            FoxLoginClient fox = client(stub, new AtomicLong(), null);
            fox.signIn("ana@example.com", "pw");

            Object answer = fox.request("client.widgets.get", Map.of("widget_id", "a b/c"), Map.of("view", "full x"), null);
            assertEquals(Map.of("widget", "ok", "n", List.of(1, 2)), answer);
            assertEquals("GET", seen.get().method());
            assertEquals("a%20b%2Fc", Discovery.encodeSegment("a b/c"));
            assertEquals("view=full%20x", seen.get().query());
            assertEquals(List.of("Bearer at1"), seen.get().headers().get("Authorization"));
            assertEquals(List.of(KEY), seen.get().headers().get("X-fox-publishable-key"));

            FoxLoginException unknown = assertThrows(FoxLoginException.class, () -> fox.request("client.nothing", null));
            assertEquals("unknown_operation", unknown.getCode());
            FoxLoginException missing = assertThrows(FoxLoginException.class, () -> fox.request("client.widgets.get", null));
            assertEquals("invalid_request", missing.getCode());
            FoxLoginException hosted = assertThrows(FoxLoginException.class, () -> fox.request("hosted.sign_in", null));
            assertEquals("operation_not_callable", hosted.getCode());
            assertEquals("operation_not_callable",
                    assertThrows(FoxLoginException.class, () -> fox.request("users.get", Map.of("app_id", "a", "user_id", "b")))
                            .getCode());
            assertEquals(stub.base() + "/hosted/sign-in?locale=tr", fox.operationUrl("hosted.sign_in", null, Map.of("locale", "tr")));
        }
    }

    @Test
    void withoutACopyTheBuiltInsAreUsed() throws Exception {
        try (Stub stub = new Stub(signInRoutes())) {
            stub.discovery.set(DiscoveryTest::unavailable);
            FoxLoginClient fox = client(stub, new AtomicLong(), null);
            fox.signIn("ana@example.com", "pw");
            assertNull(fox.discoveryDocument());
            assertEquals(1, stub.server.countCallsTo("/v1/client/sign_in"));
            // A failed fetch is not repeated for 30 seconds: no request per call.
            fox.signIn("ana@example.com", "pw");
            assertEquals(1, stub.discoveryCalls());
        }
    }

    @Test
    void aHeldCopyIsUsedWhileDiscoveryIsDownAndAStoredCopyByANewInstance() throws Exception {
        try (Stub stub = new Stub(signInRoutes())) {
            stub.discovery.set(c -> serve(doc(stub.base(), Map.of("EU", stub.base()), moved("/v2/sign-in")), "\"d1\"", 60));
            AtomicLong clock = new AtomicLong(1_000_000);
            MemorySessionStorage storage = new MemorySessionStorage();
            FoxLoginClient fox = client(stub, clock, storage);
            fox.signIn("ana@example.com", "pw");

            stub.discovery.set(DiscoveryTest::unavailable);
            clock.addAndGet(61_000);
            fox.signIn("ana@example.com", "pw");
            fox.discovery().awaitIdle();
            fox.signIn("ana@example.com", "pw");
            assertEquals(3, stub.server.countCallsTo("/v2/sign-in"));
            assertEquals(2, stub.discoveryCalls());

            // A new instance (an app restart) with discovery down reads the stored copy.
            FoxLoginClient restarted = client(stub, clock, storage);
            restarted.signIn("ana@example.com", "pw");
            assertEquals(4, stub.server.countCallsTo("/v2/sign-in"));
            assertEquals(0, stub.server.countCallsTo("/v1/client/sign_in"));
        }
    }

    @Test
    void aDocumentNamingAHostOutsideFoxloginAppIsRefused() throws Exception {
        try (Stub stub = new Stub(signInRoutes())) {
            AtomicLong clock = new AtomicLong(1_000_000);
            stub.discovery.set(c -> serve(doc("https://api.evil.example", Map.of("EU", stub.base()), moved("/v3/sign-in")),
                    "\"bad\"", 60));
            FoxLoginClient fox = client(stub, clock, null);
            fox.signIn("ana@example.com", "pw");
            assertNull(fox.discoveryDocument());
            assertEquals(1, stub.server.countCallsTo("/v1/client/sign_in"));

            // A good copy, then a tampered one: the good copy stays.
            clock.addAndGet(31_000);
            stub.discovery.set(c -> serve(doc(stub.base(), Map.of("EU", stub.base()), moved("/v2/sign-in")), "\"d1\"", 60));
            assertTrue(fox.refreshDiscovery());
            stub.discovery.set(c -> serve(doc(stub.base(), Map.of("EU", stub.base(), "XX", "https://xx.evil.example"),
                    moved("/v3/sign-in")), "\"bad\"", 60));
            fox.refreshDiscovery();
            fox.signIn("ana@example.com", "pw");
            assertEquals(1, stub.server.countCallsTo("/v2/sign-in"));
            assertEquals(0, stub.server.countCallsTo("/v3/sign-in"));
        }
    }

    @Test
    void httpIsAcceptedOnlyForLocalhostAndOnlyWhenAllowed() throws Exception {
        try (Stub stub = new Stub(signInRoutes())) {
            String localhost = stub.base().replace("127.0.0.1", "localhost");
            stub.discovery.set(c -> serve(doc(stub.base(), Map.of("EU", stub.base(), "US", localhost), Map.of()), "\"d\"", 60));
            // baseUrl trusts http://127.0.0.1, not http://localhost.
            FoxLoginClient fox = client(stub, new AtomicLong(), null);
            assertNull(fox.discoveryDocument());

            FoxLoginClient allowed = FoxLoginClient.builder(KEY).baseUrl(stub.base())
                    .allowedHosts(List.of("http://localhost")).build();
            assertNotNull(allowed.discoveryDocument());
            assertEquals(localhost, allowed.discoveryDocument().regions().get("US").host());

            HostPolicy policy = new HostPolicy(List.of("http://10.0.0.5", "auth.example.com"), List.of());
            assertTrue(!policy.allows("http://10.0.0.5"), "http only for localhost and 127.0.0.1");
            assertTrue(policy.allows("https://eu.auth.example.com"));
            assertTrue(!policy.allows("http://auth.example.com"));
            assertTrue(policy.allows("https://tr.auth.foxlogin.app"));
            assertTrue(!policy.allows("https://foxlogin.app.evil.example"));
            assertTrue(!policy.allows("http://eu.auth.foxlogin.app"));
            assertTrue(!policy.allows("https://user@eu.auth.foxlogin.app"));
        }
    }

    @Test
    void revalidationSendsTheEtagAndA304KeepsTheCopy() throws Exception {
        try (Stub stub = new Stub(signInRoutes())) {
            AtomicReference<String> ifNoneMatch = new AtomicReference<>();
            stub.discovery.set(c -> {
                List<String> h = c.headers().get("If-none-match");
                if (h != null) {
                    ifNoneMatch.set(h.get(0));
                    return new TestHttpServer.Response(304, null, Map.of("ETag", "\"d1\"", "Cache-Control", "max-age=60"));
                }
                return serve(doc(stub.base(), Map.of("EU", stub.base()), moved("/v2/sign-in")), "\"d1\"", 60);
            });
            AtomicLong clock = new AtomicLong(1_000_000);
            FoxLoginClient fox = client(stub, clock, null);
            fox.signIn("ana@example.com", "pw");
            assertNull(ifNoneMatch.get());

            clock.addAndGet(61_000);
            fox.signIn("ana@example.com", "pw");
            fox.discovery().awaitIdle();
            assertEquals("\"d1\"", ifNoneMatch.get());
            // 304: the copy is fresh again for 60 seconds.
            fox.signIn("ana@example.com", "pw");
            fox.discovery().awaitIdle();
            assertEquals(2, stub.discoveryCalls());
            assertEquals(3, stub.server.countCallsTo("/v2/sign-in"));
        }
    }

    @Test
    void theCopyIsKeptForMaxAgeAndRefreshedAfterIt() throws Exception {
        try (Stub stub = new Stub(signInRoutes())) {
            stub.discovery.set(c -> serve(doc(stub.base(), Map.of("EU", stub.base()), moved("/v2/sign-in")), "\"d1\"", 300));
            AtomicLong clock = new AtomicLong(1_000_000);
            FoxLoginClient fox = client(stub, clock, null);
            fox.signIn("ana@example.com", "pw");
            clock.addAndGet(299_000);
            stub.discovery.set(c -> serve(doc(stub.base(), Map.of("EU", stub.base()), moved("/v3/sign-in")), "\"d2\"", 300));
            fox.signIn("ana@example.com", "pw");
            assertEquals(1, stub.discoveryCalls());
            assertEquals(2, stub.server.countCallsTo("/v2/sign-in"));

            clock.addAndGet(2_000);
            fox.signIn("ana@example.com", "pw"); // served from the stale copy, refreshed in the background
            fox.discovery().awaitIdle();
            fox.signIn("ana@example.com", "pw");
            assertEquals(2, stub.discoveryCalls());
            assertEquals(3, stub.server.countCallsTo("/v2/sign-in"));
            assertEquals(1, stub.server.countCallsTo("/v3/sign-in"));
        }
    }

    @Test
    void aRegionThatIsNotActiveGetsNoNewSignUps() throws Exception {
        try (TestHttpServer us = new TestHttpServer(Map.of(
                "/v1/client/sign_up", c -> TestHttpServer.Response.json(202, "{\"status\":\"verification_sent\"}")));
             Stub stub = new Stub(Map.of(
                     "/v1/client/sign_up", c -> TestHttpServer.Response.json(202, "{\"status\":\"verification_sent\"}"),
                     "/v1/client/app", c -> TestHttpServer.Response.json(200,
                             "{\"regions\":{\"default\":\"EU\",\"countries\":{\"US\":\"US\"}}}")))) {
            Map<String, Object> d = doc(stub.base(), Map.of("EU", stub.base(), "US", us.baseUrl()), Map.of());
            @SuppressWarnings("unchecked")
            Map<String, Object> usRegion = (Map<String, Object>) ((Map<String, Object>) d.get("regions")).get("US");
            usRegion.put("status", "planned");
            stub.discovery.set(c -> serve(d, "\"d\"", 300));
            FoxLoginClient fox = client(stub, new AtomicLong(), null);
            fox.signUp("ana@example.com", "password123", "US", null);
            assertEquals(0, us.countCallsTo("/v1/client/sign_up"));
            assertEquals(1, stub.server.countCallsTo("/v1/client/sign_up"));

            usRegion.put("status", "active");
            assertTrue(fox.refreshDiscovery());
            fox.signUp("ana@example.com", "password123", "US", null);
            assertEquals(1, us.countCallsTo("/v1/client/sign_up"));
        }
    }

    @Test
    void managementRequestReachesANewOperationWithTheKey() throws Exception {
        AtomicReference<TestHttpServer.RecordedCall> seen = new AtomicReference<>();
        try (Stub stub = new Stub(Map.of("/v1/applications/app_1/webhooks", c -> {
            seen.set(c);
            return TestHttpServer.Response.json(200, "{\"data\":[]}");
        }))) {
            stub.discovery.set(c -> serve(doc(stub.base(), Map.of("EU", "https://eu.auth.foxlogin.app"), Map.of(
                    "webhooks.list", op("GET", "/v1/applications/{app_id}/webhooks", "management"),
                    "client.sign_in", op("POST", "/v1/client/sign_in", "region"))), "\"d\"", 300));
            FoxLoginAdmin admin = FoxLoginAdmin.builder("sk_live_eu_x").baseUrl(stub.base()).build();
            assertEquals(Map.of("data", List.of()), admin.request("webhooks.list", Map.of("app_id", "app_1"), Map.of("limit", 5), null));
            assertEquals(List.of("Bearer sk_live_eu_x"), seen.get().headers().get("Authorization"));
            assertEquals("limit=5", seen.get().query());
            assertEquals("operation_not_callable",
                    assertThrows(FoxLoginException.class, () -> admin.request("client.sign_in", null)).getCode());
            assertEquals("unknown_operation",
                    assertThrows(FoxLoginException.class, () -> admin.request("webhooks.nothing", null)).getCode());
        }
    }

    @Test
    void adminWithoutADocumentUsesTheBuiltInsAtItsBaseUrl() throws Exception {
        try (Stub stub = new Stub(Map.of("/v1/applications/app_1", c -> TestHttpServer.Response.json(200,
                "{\"id\":\"app_1\",\"name\":\"A\"}")))) {
            stub.discovery.set(DiscoveryTest::unavailable);
            FoxLoginAdmin admin = FoxLoginAdmin.builder("sk_live_eu_x").baseUrl(stub.base()).build();
            assertEquals("app_1", admin.applications().get("app_1").id());
            assertNull(admin.discoveryDocument());
        }
    }

    // ---- Token verification ------------------------------------------------------------------

    private static String b64(byte[] b) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    private static String jwks(String kid, KeyPair pair) {
        byte[] enc = pair.getPublic().getEncoded();
        byte[] raw = new byte[32];
        System.arraycopy(enc, enc.length - 32, raw, 0, 32);
        return json(Map.of("keys", List.of(Map.of("kty", "OKP", "crv", "Ed25519", "alg", "EdDSA", "use", "sig",
                "kid", kid, "x", b64(raw)))));
    }

    private static String token(PrivateKey key, String kid, String iss) throws Exception {
        long now = System.currentTimeMillis() / 1000;
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("iss", iss);
        claims.put("sub", "usr_us_1");
        claims.put("rgn", "US");
        claims.put("app", "app_1");
        claims.put("sid", "ses_1");
        claims.put("iat", now);
        claims.put("exp", now + 600);
        String input = b64(json(Map.of("alg", "EdDSA", "kid", kid, "typ", "JWT")).getBytes(StandardCharsets.UTF_8)) + "."
                + b64(json(claims).getBytes(StandardCharsets.UTF_8));
        Signature sig = Signature.getInstance("Ed25519");
        sig.initSign(key);
        sig.update(input.getBytes(StandardCharsets.US_ASCII));
        return input + "." + b64(sig.sign());
    }

    @Test
    void tokensAreVerifiedWithTheDocumentsKeySetsAndIssuer() throws Exception {
        KeyPair euKey = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        KeyPair usKey = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        AtomicInteger usFetches = new AtomicInteger();
        try (TestHttpServer us = new TestHttpServer(Map.of("/.well-known/jwks.json", c -> {
            usFetches.incrementAndGet();
            return TestHttpServer.Response.json(200, jwks("us-v1", usKey));
        }));
             Stub eu = new Stub(Map.of("/.well-known/jwks.json", c -> TestHttpServer.Response.json(200, jwks("eu-v1", euKey))))) {
            String issuer = "https://id.staging.foxlogin.app";
            Map<String, Object> euOnly = doc(eu.base(), Map.of("EU", eu.base()), Map.of());
            euOnly.put("issuer", issuer);
            eu.discovery.set(c -> serve(euOnly, "\"d1\"", 300));
            TokenVerifier verifier = new TokenVerifier();
            VerifyOptions opts = VerifyOptions.builder().discoveryUrl(eu.base()).multiApp(true).build();

            assertEquals("usr_us_1", verifier.verify(token(euKey.getPrivate(), "eu-v1", issuer), opts).sub());
            assertEquals("invalid_token", assertThrows(FoxLoginException.class,
                    () -> verifier.verify(token(euKey.getPrivate(), "eu-v1", "https://api.foxlogin.app"), opts)).getCode());
            // The issuer option still wins over the document.
            assertEquals("usr_us_1", verifier.verify(token(euKey.getPrivate(), "eu-v1", "https://other.example"),
                    VerifyOptions.builder().discoveryUrl(eu.base()).issuer("https://other.example").multiApp(true).build()).sub());

            // A region added later (US): its key is unknown, the document is refreshed, its key set found.
            Map<String, Object> withUs = doc(eu.base(), Map.of("EU", eu.base(), "US", us.baseUrl()), Map.of());
            withUs.put("issuer", issuer);
            eu.discovery.set(c -> serve(withUs, "\"d2\"", 300));
            for (String url : List.of(eu.base() + "/.well-known/jwks.json")) {
                verifier.ageCache(url, 31_000);
            }
            verifier.discovery(opts).setClock(() -> System.currentTimeMillis() + 31_000);
            assertEquals("usr_us_1", verifier.verify(token(usKey.getPrivate(), "us-v1", issuer), opts).sub());
            assertEquals(1, usFetches.get());
        }
    }

    @Test
    void oneKeySetFailingDoesNotFailVerification() throws Exception {
        KeyPair euKey = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        try (Stub eu = new Stub(Map.of("/.well-known/jwks.json", c -> TestHttpServer.Response.json(200, jwks("eu-v1", euKey))))) {
            Map<String, Object> d = doc(eu.base(), Map.of("EU", eu.base(), "TR", eu.base() + "/down"), Map.of());
            eu.discovery.set(c -> serve(d, "\"d\"", 300));
            VerifyOptions opts = VerifyOptions.builder().discoveryUrl(eu.base()).multiApp(true).build();
            assertEquals("usr_us_1", new TokenVerifier().verify(token(euKey.getPrivate(), "eu-v1", "https://api.foxlogin.app"), opts).sub());
        }
    }

    @Test
    void anExplicitJwksUrlDoesNotReadTheDocument() throws Exception {
        KeyPair euKey = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        try (Stub eu = new Stub(Map.of("/keys", c -> TestHttpServer.Response.json(200, jwks("eu-v1", euKey))))) {
            eu.discovery.set(DiscoveryTest::unavailable);
            VerifyOptions opts = VerifyOptions.builder().jwksUrl(eu.base() + "/keys").multiApp(true).build();
            assertEquals("usr_us_1", new TokenVerifier().verify(token(euKey.getPrivate(), "eu-v1", "https://api.foxlogin.app"), opts).sub());
            assertEquals(0, eu.discoveryCalls());
        }
    }
}
