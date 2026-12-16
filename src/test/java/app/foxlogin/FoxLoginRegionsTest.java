package app.foxlogin;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Calls after sign-in go to the region the account lives in. Two regions answer; the
 * publishable key is an EU key (the entry host is EU) and the account lives in TR. A TR access
 * token is not valid at the EU host (each region signs with its own key), so EU answers every
 * call made with it {@code 401 invalid_token}, as the server does.
 */
class FoxLoginRegionsTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String KEY = "pk_live_eu_x";

    private static String json(Object o) {
        try {
            return MAPPER.writeValueAsString(o);
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }

    private static String b64(String s) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }

    private static String token(int n) {
        return b64("{\"alg\":\"EdDSA\",\"kid\":\"tr-v1\"}") + "." + b64("{\"sub\":\"usr_tr_1\",\"rgn\":\"TR\",\"n\":" + n + "}") + ".sig";
    }

    private static Map<String, Object> user(String region, String id) {
        Map<String, Object> u = new LinkedHashMap<>();
        u.put("id", id);
        u.put("region", region);
        u.put("email", "elif@example.com");
        u.put("email_verified", true);
        u.put("country", "TR");
        u.put("status", "active");
        u.put("created_at", "2026-12-02T00:00:00Z");
        return u;
    }

    private static Map<String, Object> pair(int n) {
        Map<String, Object> p = new LinkedHashMap<>();
        p.put("session_id", "ses_tr_1");
        p.put("access_token", token(n));
        p.put("refresh_token", "rt" + n);
        p.put("token_type", "Bearer");
        p.put("expires_in", 600);
        return p;
    }

    private static TestHttpServer.Response ok(Object body) {
        return TestHttpServer.Response.json(200, json(body));
    }

    private static boolean signedIn(TestHttpServer.RecordedCall c) {
        return c.headers().keySet().stream().anyMatch(h -> h.equalsIgnoreCase("Authorization"))
                || c.path().equals("/v1/client/token") || c.path().equals("/v1/client/sign_out");
    }

    private static final List<String> PATHS = List.of("/v1/client/locate", "/v1/client/sign_in", "/v1/client/sign_in/mfa",
            "/v1/client/profile", "/v1/client/step_up", "/v1/client/mfa/totp/setup", "/v1/client/mfa/totp/enable",
            "/v1/client/mfa/sms/setup", "/v1/client/mfa/sms/send", "/v1/client/passkeys/register/start",
            "/v1/client/passkeys", "/v1/client/token", "/v1/client/sign_out");

    /** EU (the entry host) and TR. With {@code wrongRegion} EU answers {@code 409 wrong_region} instead of 401. */
    private static final class Regions implements AutoCloseable {
        final TestHttpServer eu;
        final TestHttpServer tr;
        /** "EU" or "TR" for every call made with the session, in order. */
        final List<String> signedInHosts = new CopyOnWriteArrayList<>();

        Regions(boolean wrongRegion) throws IOException {
            Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> trRoutes = new LinkedHashMap<>();
            for (String path : PATHS) {
                trRoutes.put(path, c -> {
                    if (signedIn(c)) {
                        signedInHosts.add("TR");
                    }
                    return trAnswer(c);
                });
            }
            this.tr = new TestHttpServer(trRoutes);
            Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> euRoutes = new LinkedHashMap<>();
            for (String path : PATHS) {
                euRoutes.put(path, c -> {
                    if (c.path().equals("/v1/client/locate")) {
                        return ok(Map.of("region", "TR", "host", tr.baseUrl()));
                    }
                    if (signedIn(c)) {
                        signedInHosts.add("EU");
                        return wrongRegion
                                ? TestHttpServer.Response.json(409, json(Map.of("error", Map.of("code", "wrong_region",
                                        "message", "other region", "details", Map.of("region", "TR", "host", tr.baseUrl())))))
                                : TestHttpServer.Response.json(401, "{\"error\":{\"code\":\"invalid_token\",\"message\":\"invalid\"}}");
                    }
                    return TestHttpServer.Response.json(500, "{\"error\":{\"code\":\"unexpected_host\",\"message\":\"" + c.path() + "\"}}");
                });
            }
            this.eu = new TestHttpServer(euRoutes);
        }

        private static TestHttpServer.Response trAnswer(TestHttpServer.RecordedCall c) {
            switch (c.method() + " " + c.path()) {
                case "POST /v1/client/sign_in":
                    return ok(Map.of("status", "mfa_required", "mfa_token", "mfa_1", "factors", List.of("totp")));
                case "POST /v1/client/sign_in/mfa": {
                    Map<String, Object> s = new LinkedHashMap<>(pair(1));
                    s.put("user", user("TR", "usr_tr_1"));
                    return ok(s);
                }
                case "GET /v1/client/profile":
                case "PATCH /v1/client/profile":
                    return ok(user("TR", "usr_tr_1"));
                case "POST /v1/client/step_up":
                    return ok(Map.of("session_id", "ses_tr_1", "access_token", token(2), "expires_in", 600,
                            "auth_time", 1, "amr", List.of("pwd"), "mfa", false));
                case "POST /v1/client/mfa/totp/setup":
                    return ok(Map.of("secret", "S", "otpauth_url", "otpauth://x"));
                case "POST /v1/client/mfa/totp/enable":
                    return ok(Map.of("recovery_codes", List.of("r1")));
                case "POST /v1/client/mfa/sms/setup":
                case "POST /v1/client/mfa/sms/send":
                    return TestHttpServer.Response.json(202, "{\"status\":\"code_sent\"}");
                case "POST /v1/client/passkeys/register/start":
                    return ok(Map.of("passkey_token", "pkt_1", "options", Map.of("publicKey", Map.of()), "expires_in", 300));
                case "GET /v1/client/passkeys":
                    return ok(Map.of("data", List.of()));
                case "POST /v1/client/token":
                    return ok(pair(3));
                case "POST /v1/client/sign_out":
                    return new TestHttpServer.Response(204, null, Map.of());
                default:
                    return TestHttpServer.Response.json(404, "{\"error\":{\"code\":\"not_found\",\"message\":\"nope\"}}");
            }
        }

        FoxLoginClient client(SessionStorage storage) {
            return FoxLoginClient.builder(KEY).baseUrl(eu.baseUrl())
                    .regionHosts(Map.of("EU", eu.baseUrl(), "TR", tr.baseUrl()))
                    .storage(storage != null ? storage : new MemorySessionStorage())
                    .build();
        }

        /** Storage holding a session as an earlier version stored it. */
        static SessionStorage stored(String host, Map<String, Object> user, String accessToken) {
            Map<String, Object> s = new LinkedHashMap<>();
            s.put("host", host);
            s.put("user", user);
            s.put("refreshToken", "rt0");
            s.put("accessToken", accessToken);
            s.put("expiresAtMillis", System.currentTimeMillis() + 600_000);
            s.put("sessionId", "ses_tr_1");
            MemorySessionStorage storage = new MemorySessionStorage();
            storage.set("foxlogin:" + KEY, json(s));
            return storage;
        }

        @Override
        public void close() {
            eu.close();
            tr.close();
        }
    }

    private static void useAccount(FoxLoginClient fox) {
        fox.getProfile();
        fox.updateProfile("Elif K.", null);
        fox.stepUp("pw", null);
        fox.setupTotp();
        fox.enableTotp("123456");
        fox.setupSmsMfa("+905321234567", null);
        fox.sendSmsMfaCode();
        fox.startPasskeyRegistration();
        fox.listPasskeys();
        assertNotNull(fox.refresh(), "refresh keeps the session");
        assertInstanceOf(AuthState.SignedIn.class, fox.getState());
        fox.signOut();
    }

    @Test
    void aTrAccountSignedInThroughTheEuKeyUsesTrForEveryCallAfterSignIn() throws IOException {
        try (Regions r = new Regions(false)) {
            FoxLoginClient fox = r.client(null);
            assertInstanceOf(SignInResult.MfaRequired.class, fox.signIn("elif@example.com", "pw"));
            fox.verifyMfa("mfa_1", "123456");
            assertEquals(r.tr.baseUrl(), fox.accountHost());
            useAccount(fox);
            assertTrue(r.signedInHosts.size() >= 11, r.signedInHosts.toString());
            assertEquals(Set.of("TR"), Set.copyOf(r.signedInHosts));
        }
    }

    @Test
    void aStoredTrSessionWhoseHostIsTheEuEntryHostIsUsedAtTr() throws IOException {
        try (Regions r = new Regions(false)) {
            FoxLoginClient fox = r.client(Regions.stored(r.eu.baseUrl(), user("TR", "usr_tr_1"), token(0)));
            useAccount(fox);
            assertEquals(Set.of("TR"), Set.copyOf(r.signedInHosts));
        }
    }

    @Test
    void withoutARegionOnTheUserTheTokenRgnThenTheUsrIdNamesTheRegion() throws IOException {
        for (String access : List.of(token(0), "opaque")) {
            try (Regions r = new Regions(false)) {
                FoxLoginClient fox = r.client(Regions.stored(null, user("", "usr_tr_1"), access));
                fox.stepUp("pw", null);
                fox.setupTotp();
                assertEquals(List.of("TR", "TR"), new ArrayList<>(r.signedInHosts), access);
            }
        }
    }

    @Test
    void aUserIdWithAServerNumberNamesTheRegion() throws IOException {
        for (String id : List.of("usr_tr1_1", "usr_tr12_1", "usr_tr_1")) {
            try (Regions r = new Regions(false)) {
                FoxLoginClient fox = r.client(Regions.stored(null, user("", id), "opaque"));
                fox.stepUp("pw", null);
                assertEquals(List.of("TR"), new ArrayList<>(r.signedInHosts), id);
            }
        }
    }

    @Test
    void aCallAfterSignInFollows409WrongRegionOnceAndRemembersTheHost() throws IOException {
        try (Regions r = new Regions(true)) {
            FoxLoginClient fox = r.client(Regions.stored(r.eu.baseUrl(), user("", "usr_1"), "opaque"));
            fox.stepUp("pw", null);
            assertEquals(List.of("EU", "TR"), new ArrayList<>(r.signedInHosts));
            fox.setupTotp();
            assertEquals(List.of("EU", "TR", "TR"), new ArrayList<>(r.signedInHosts));
            assertEquals(r.tr.baseUrl(), fox.accountHost());
        }
        // Another error is not retried.
        try (Regions r = new Regions(false)) {
            FoxLoginClient other = r.client(Regions.stored(r.eu.baseUrl(), user("", "usr_1"), "opaque"));
            FoxLoginException e = assertThrows(FoxLoginException.class, () -> other.stepUp("pw", null));
            assertEquals("invalid_token", e.getCode());
            assertEquals(List.of("EU"), new ArrayList<>(r.signedInHosts));
        }
    }

    @Test
    void anEuAccountWithABaseUrlOverrideStaysOnThatHost() throws IOException {
        try (TestHttpServer local = new TestHttpServer(Map.of("/v1/client/mfa/totp/setup",
                c -> ok(Map.of("secret", "S", "otpauth_url", "otpauth://x"))))) {
            FoxLoginClient fox = FoxLoginClient.builder(KEY).baseUrl(local.baseUrl() + "/")
                    .storage(Regions.stored(null, user("EU", "usr_eu_1"), token(0)))
                    .build();
            fox.setupTotp();
            assertEquals(1, local.countCallsTo("/v1/client/mfa/totp/setup"));
            assertEquals(local.baseUrl(), fox.accountHost());
        }
    }
}
