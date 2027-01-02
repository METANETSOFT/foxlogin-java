package app.foxlogin;

import app.foxlogin.frontend.FoxLoginFrontend;
import app.foxlogin.frontend.magiclink.MagicLink;
import app.foxlogin.frontend.passkeys.Passkeys;
import app.foxlogin.frontend.sms.Sms;
import app.foxlogin.frontend.social.Social;
import app.foxlogin.server.FoxLoginServer;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The frontend / server split: core, feature classes, the all-in-one client and the server name. */
class FrontendServerSplitTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final List<String> FEATURE_METHODS = List.of("listPasskeys", "startPasskeySignIn", "oauthSignInUrl",
            "googleSignInUrl", "handleRedirect", "sendMagicLink", "signInWithMagicLink", "signInWithMagicLinkCode", "setupTotp", "stepUp", "sendSmsCode",
            "hostedSignInUrl", "acceptInvitation", "lookupInvitation");

    private static Set<String> publicInstanceMethods(Class<?> type) {
        return Arrays.stream(type.getMethods())
                .filter(m -> !Modifier.isStatic(m.getModifiers()))
                .map(Method::getName)
                .collect(Collectors.toSet());
    }

    private static String json(Object o) {
        try {
            return MAPPER.writeValueAsString(o);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    private static Map<String, Object> euSession() {
        Map<String, Object> user = new LinkedHashMap<>();
        user.put("id", "usr_eu_1");
        user.put("region", "EU");
        user.put("email", "a@b.com");
        user.put("email_verified", true);
        user.put("country", "DE");
        user.put("status", "active");
        user.put("labels", Map.of());
        user.put("created_at", "2026-12-10T00:00:00Z");
        Map<String, Object> s = new LinkedHashMap<>();
        s.put("user", user);
        s.put("session_id", "ses_eu_1");
        s.put("access_token", "at1");
        s.put("refresh_token", "rt1");
        s.put("token_type", "Bearer");
        s.put("expires_in", 900);
        return s;
    }

    private static FoxLoginFrontend frontend(TestHttpServer server) {
        return FoxLoginFrontend.builder("pk_live_eu_x").baseUrl(server.baseUrl()).build();
    }

    @Test
    void theFrontendCoreHasNoFeatureMethods() {
        Set<String> core = publicInstanceMethods(FoxLoginFrontend.class);
        for (String m : List.of("signUp", "startSignUp", "completeSignUp", "verifySignUp", "signIn", "signInWithIdentifier",
                "sendSignInCode", "signInWithCode", "startPasswordReset", "confirmPasswordReset", "confirmPasswordResetLink",
                "verifyMfa", "getToken", "refresh", "getProfile", "updateProfile", "signOut", "getAppConfig", "checkIp",
                "checkAvailability", "request", "operationUrl", "discoveryDocument")) {
            assertTrue(core.contains(m), m);
        }
        for (String m : FEATURE_METHODS) {
            assertTrue(!core.contains(m), m);
        }
    }

    @Test
    void theAllInOneClientHasEveryFeatureOnTheCore() {
        Set<String> all = publicInstanceMethods(FoxLoginClient.class);
        for (String m : FEATURE_METHODS) {
            assertTrue(all.contains(m), m);
        }
        for (String m : publicInstanceMethods(FoxLoginFrontend.class)) {
            if (!m.equals("engine") && !m.equals("getClass") && !m.equals("notify") && !m.equals("notifyAll")
                    && !m.equals("wait")) {
                assertTrue(all.contains(m), m);
            }
        }
        FoxLoginClient fox = FoxLoginClient.builder("pk_live_eu_x").build();
        assertNotNull(fox.frontend());
        assertSame(fox.frontend(), fox.frontend());
    }

    @Test
    void featureFunctionsTakeTheCoreClientFirst() throws Exception {
        try (TestHttpServer server = new TestHttpServer(Map.of(
                "/v1/client/sign_in/sms", c -> TestHttpServer.Response.json(200, "{\"status\":\"code_sent\"}")))) {
            FoxLoginFrontend fox = frontend(server);
            assertEquals("code_sent", Sms.sendSmsCode(fox, "+90 532 123 45 67").status());
            TestHttpServer.RecordedCall call = server.calls().stream()
                    .filter(c -> c.path().equals("/v1/client/sign_in/sms")).findFirst().orElseThrow();
            assertTrue(call.body().contains("+905321234567"), call.body());
            assertEquals("signed_out", assertThrows(FoxLoginException.class, () -> Passkeys.listPasskeys(fox)).getCode());
        }
    }

    @Test
    void featureFunctionsShareTheSessionOfTheAllInOneClient() throws Exception {
        try (TestHttpServer server = new TestHttpServer(Map.of(
                "/v1/client/sign_in", c -> TestHttpServer.Response.json(200, json(euSession())),
                "/v1/client/passkeys", c -> TestHttpServer.Response.json(200, "{\"data\":[]}")))) {
            FoxLoginClient fox = FoxLoginClient.builder("pk_live_eu_x").baseUrl(server.baseUrl()).build();
            fox.signIn("a@b.com", "pw");
            assertEquals(List.of(), Passkeys.listPasskeys(fox.frontend()));
            TestHttpServer.RecordedCall list = server.calls().stream()
                    .filter(c -> c.path().equals("/v1/client/passkeys")).findFirst().orElseThrow();
            assertEquals("Bearer at1", list.headers().get("Authorization").get(0));
        }
    }

    @Test
    void socialRedirectIgnoresMagicLinksMagicLinkHandlesThemTheAllInOneDoesBoth() throws Exception {
        Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> routes = new LinkedHashMap<>();
        routes.put("/v1/client/sign_in/magic_link/verify", c -> TestHttpServer.Response.json(200, json(euSession())));
        routes.put("/v1/client/oauth/token", c -> TestHttpServer.Response.json(200, json(euSession())));
        try (TestHttpServer server = new TestHttpServer(routes)) {
            FoxLoginFrontend core = frontend(server);
            assertNull(Social.handleRedirect(core, "https://a.example/cb?fox_magic=t&fox_region=EU"));
            assertNull(MagicLink.handleMagicLinkRedirect(core, "https://a.example/cb?fox_code=c"));
            assertEquals(0, server.calls().stream().filter(c -> c.path().startsWith("/v1/client/")).count());

            assertInstanceOf(SignInResult.SignedIn.class,
                    MagicLink.handleMagicLinkRedirect(core, "https://a.example/cb?fox_magic=t&fox_region=EU"));
            assertEquals(1, server.countCallsTo("/v1/client/sign_in/magic_link/verify"));

            FoxLoginClient full = FoxLoginClient.builder("pk_live_eu_x").baseUrl(server.baseUrl()).build();
            GoogleRedirectResult magic = full.handleRedirect("https://a.example/cb?fox_magic=t&fox_region=EU", "other");
            assertInstanceOf(SignInResult.SignedIn.class, assertInstanceOf(GoogleRedirectResult.Completed.class, magic).result());
            assertEquals(2, server.countCallsTo("/v1/client/sign_in/magic_link/verify"));
            GoogleRedirectResult social = full.handleRedirect("https://a.example/cb?fox_code=c&fox_region=EU&state=s1", "s1");
            assertInstanceOf(GoogleRedirectResult.Completed.class, social);
            assertEquals(1, server.countCallsTo("/v1/client/oauth/token"));
            assertNull(full.handleRedirect("https://a.example/cb?nothing=1"));
        }
    }

    @Test
    void foxLoginServerIsTheManagementClient() {
        FoxLoginServer server = FoxLoginServer.builder("sk_live_x").baseUrl("https://api.example.test").build();
        FoxLoginAdmin admin = server;
        assertNotNull(admin.users());
        assertNotNull(new FoxLoginServer("fk_live_x").applications());
        assertEquals("invalid_api_key", assertThrows(FoxLoginException.class, () -> new FoxLoginServer("pk_live_eu_x")).getCode());
        assertSame(FoxLoginServer.tokenVerifier(), FoxLoginServer.tokenVerifier());
    }
}
