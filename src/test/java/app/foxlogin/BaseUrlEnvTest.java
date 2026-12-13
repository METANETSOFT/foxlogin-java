package app.foxlogin;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;

import static app.foxlogin.DiscoveryFixtures.PATH;
import static app.foxlogin.DiscoveryFixtures.doc;
import static app.foxlogin.DiscoveryFixtures.serve;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * {@code FOXLOGIN_BASE_URL}: the deployment root where the discovery document is read. Explicit
 * {@code baseUrl} / {@code discoveryUrl} options win; then the variable; then the built-in hosts.
 * The environment is injected through {@link Discovery#environment}.
 */
class BaseUrlEnvTest {

    @AfterEach
    void restoreEnvironment() {
        Discovery.environment = System::getenv;
    }

    private static void env(String value) {
        Discovery.environment = name -> Discovery.BASE_URL_ENV.equals(name) ? value : null;
    }

    private static Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> routes() {
        return new LinkedHashMap<>();
    }

    /** The client reads the document at FOXLOGIN_BASE_URL and sends calls to the region host it names. */
    @Test
    void clientReadsTheDocumentFromTheVariable() throws Exception {
        try (TestHttpServer region = new TestHttpServer(Map.of(
                "/v1/client/app", c -> TestHttpServer.Response.json(200, "{\"id\":\"app_x\"}")))) {
            AtomicReference<String> rootBase = new AtomicReference<>();
            Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> r = routes();
            r.put(PATH, c -> serve(doc(rootBase.get(), Map.of("EU", region.baseUrl()), Map.of()), "\"d1\"", 300));
            try (TestHttpServer root = new TestHttpServer(r)) {
                rootBase.set(root.baseUrl());
                env("  " + root.baseUrl() + "//  ");
                FoxLoginClient fox = FoxLoginClient.builder("pk_live_eu_x").build();
                assertEquals(region.baseUrl() + "/v1/client/app", fox.operationUrl("client.app", null, null));
                fox.getAppConfig();
                assertEquals(1, root.countCallsTo(PATH));
                assertEquals(0, root.countCallsTo("/v1/client/app"));
                assertEquals(1, region.countCallsTo("/v1/client/app"));
            }
        }
    }

    /** An explicit discoveryUrl wins over FOXLOGIN_BASE_URL. */
    @Test
    void explicitDiscoveryUrlWins() throws Exception {
        try (TestHttpServer envRoot = new TestHttpServer(Map.of())) {
            AtomicReference<String> otherBase = new AtomicReference<>();
            Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> r = routes();
            r.put(PATH, c -> serve(doc(otherBase.get(), Map.of("EU", otherBase.get()), Map.of()), "\"d1\"", 300));
            try (TestHttpServer other = new TestHttpServer(r)) {
                otherBase.set(other.baseUrl());
                env(envRoot.baseUrl());
                FoxLoginClient fox = FoxLoginClient.builder("pk_live_eu_x").discoveryUrl(other.baseUrl()).build();
                // Builds the URL from the document without sending a call.
                fox.operationUrl("client.app", null, null);
                assertEquals(1, other.countCallsTo(PATH));
                assertEquals(0, envRoot.calls().size());
            }
        }
    }

    /** The admin client uses FOXLOGIN_BASE_URL as its base: document and Management API calls. */
    @Test
    void adminUsesTheVariableAsBase() throws Exception {
        AtomicReference<String> base = new AtomicReference<>();
        Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> r = routes();
        r.put(PATH, c -> serve(doc(base.get(), Map.of("EU", base.get()), Map.of()), "\"d1\"", 300));
        r.put("/v1/applications", c -> TestHttpServer.Response.json(200, "{\"data\":[]}"));
        try (TestHttpServer server = new TestHttpServer(r)) {
            base.set(server.baseUrl());
            env(server.baseUrl() + "/");
            FoxLoginAdmin admin = new FoxLoginAdmin("sk_live_eu_x");
            assertEquals(List.of(), admin.applications().list());
            assertEquals(1, server.countCallsTo(PATH));
            assertEquals(1, server.countCallsTo("/v1/applications"));
        }
    }

    /** An explicit admin baseUrl wins over FOXLOGIN_BASE_URL. */
    @Test
    void adminExplicitBaseUrlWins() throws Exception {
        try (TestHttpServer envRoot = new TestHttpServer(Map.of())) {
            AtomicReference<String> base = new AtomicReference<>();
            Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> r = routes();
            r.put(PATH, c -> serve(doc(base.get(), Map.of("EU", base.get()), Map.of()), "\"d1\"", 300));
            r.put("/v1/applications", c -> TestHttpServer.Response.json(200, "{\"data\":[]}"));
            try (TestHttpServer server = new TestHttpServer(r)) {
                base.set(server.baseUrl());
                env(envRoot.baseUrl());
                FoxLoginAdmin admin = new FoxLoginAdmin("sk_live_eu_x", server.baseUrl(), null);
                admin.applications().list();
                assertEquals(1, server.countCallsTo("/v1/applications"));
                assertEquals(0, envRoot.calls().size());
            }
        }
    }

    /** Token verification reads the document from FOXLOGIN_BASE_URL unless discoveryUrl is given. */
    @Test
    void verificationReadsTheDocumentFromTheVariable() {
        env("https://api-env.foxlogin.app/");
        TokenVerifier verifier = new TokenVerifier();
        assertEquals("https://api-env.foxlogin.app" + PATH,
                verifier.discovery(VerifyOptions.builder().build()).documentUrl());
        assertEquals("https://api-other.foxlogin.app" + PATH,
                verifier.discovery(VerifyOptions.builder().discoveryUrl("https://api-other.foxlogin.app").build()).documentUrl());
    }

    /** An empty or blank variable is ignored: the built-in hosts are used. */
    @Test
    void emptyVariableIsIgnored() {
        for (String blank : new String[] {"", "   ", null}) {
            env(blank);
            assertNull(Discovery.envBaseUrl());
            assertEquals(TokenVerifier.ISSUER + PATH,
                    new TokenVerifier().discovery(VerifyOptions.builder().build()).documentUrl());
        }
        env(" https://api-staging.foxlogin.app/// ");
        assertEquals("https://api-staging.foxlogin.app", Discovery.envBaseUrl());
    }
}
