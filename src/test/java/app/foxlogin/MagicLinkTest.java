package app.foxlogin;

import app.foxlogin.frontend.FoxLoginFrontend;
import app.foxlogin.frontend.magiclink.MagicLink;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Magic links with PKCE: the verifier, where it is kept, the sign-in calls and the six-digit code. */
class MagicLinkTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String PK = "pk_live_eu_x";
    private static final String STORED = "foxlogin:pk_live_eu_x:magic";
    private static final String EMAIL = "a@b.com";
    private static final String CALLBACK = "https://a.example/cb";
    private static final String RETURN = CALLBACK + "?fox_magic=fxm_1&fox_region=EU";
    private static final String SEND = "/v1/client/sign_in/magic_link";
    private static final String VERIFY = "/v1/client/sign_in/magic_link/verify";
    private static final String CODE = "/v1/client/sign_in/magic_link/code";
    /** RFC 7636, Appendix B. */
    private static final String RFC_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private static final String RFC_CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    private final Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> routes = new ConcurrentHashMap<>();
    private final MemorySessionStorage storage = new MemorySessionStorage();
    private TestHttpServer server;

    @BeforeEach
    void start() throws IOException {
        routes.put(SEND, c -> TestHttpServer.Response.json(202, "{\"status\":\"link_sent\"}"));
        routes.put(VERIFY, c -> TestHttpServer.Response.json(200, session()));
        routes.put(CODE, c -> TestHttpServer.Response.json(200, session()));
        server = new TestHttpServer(routes);
    }

    @AfterEach
    void stop() {
        server.close();
    }

    private static String json(Object o) {
        try {
            return MAPPER.writeValueAsString(o);
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }

    private static JsonNode tree(String json) {
        try {
            return MAPPER.readTree(json);
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }

    private static String session() {
        Map<String, Object> user = new LinkedHashMap<>();
        user.put("id", "usr_eu_1");
        user.put("region", "EU");
        user.put("email", EMAIL);
        user.put("email_verified", true);
        user.put("country", "DE");
        user.put("status", "active");
        user.put("labels", Map.of());
        user.put("created_at", "2026-12-10T00:00:00Z");
        return json(Map.of("user", user, "session_id", "ses_eu_1", "access_token", "at1", "refresh_token", "rt1",
                "token_type", "Bearer", "expires_in", 900));
    }

    private static TestHttpServer.Response error(int status, String code) {
        return TestHttpServer.Response.json(status, json(Map.of("error", Map.of("code", code, "message", code))));
    }

    private FoxLoginFrontend frontend(SessionStorage storage) {
        return FoxLoginFrontend.builder(PK).baseUrl(server.baseUrl()).storage(storage).build();
    }

    private FoxLoginClient client(SessionStorage storage) {
        return FoxLoginClient.builder(PK).baseUrl(server.baseUrl()).storage(storage).build();
    }

    /** The JSON bodies sent to {@code path}, in order. */
    private List<JsonNode> sent(String path) {
        return server.calls().stream().filter(c -> c.path().equals(path)).map(c -> tree(c.body())).toList();
    }

    private String storedVerifier() {
        return tree(storage.get(STORED)).get("v").asText();
    }

    private void keep(String verifier, long ageMillis) {
        storage.set(STORED, json(Map.of("v", verifier, "at", System.currentTimeMillis() - ageMillis)));
    }

    @Test
    void theChallengeIsTheS256OfTheVerifier() {
        assertEquals(RFC_CHALLENGE, FrontendEngine.s256(RFC_VERIFIER));
        Pkce pkce = FoxLoginClient.createPkce();
        assertTrue(pkce.codeVerifier().matches("[A-Za-z0-9_-]{43}"));
        assertEquals(FrontendEngine.s256(pkce.codeVerifier()), pkce.codeChallenge());

        keep(RFC_VERIFIER, 60_000);
        MagicLink.sendMagicLink(frontend(storage), EMAIL, CALLBACK);
        assertEquals(RFC_CHALLENGE, sent(SEND).get(0).get("code_challenge").asText());
    }

    @Test
    void sendStoresAVerifierBeforeTheRequestAndSendsItsChallenge() {
        String[] storedAtRequest = new String[1];
        routes.put(SEND, c -> {
            storedAtRequest[0] = storage.get(STORED);
            return TestHttpServer.Response.json(202, "{\"status\":\"link_sent\"}");
        });
        long before = System.currentTimeMillis();
        assertEquals("link_sent", MagicLink.sendMagicLink(frontend(storage), EMAIL, CALLBACK).status());

        JsonNode kept = tree(storage.get(STORED));
        assertEquals(Set.of("v", "at"), MAPPER.convertValue(kept, Map.class).keySet());
        assertTrue(kept.get("v").asText().matches("[A-Za-z0-9_-]{43}"));
        assertTrue(kept.get("at").asLong() >= before && kept.get("at").asLong() <= System.currentTimeMillis());
        assertEquals(storage.get(STORED), storedAtRequest[0]);

        JsonNode body = sent(SEND).get(0);
        assertEquals(EMAIL, body.get("email").asText());
        assertEquals(CALLBACK, body.get("redirect_uri").asText());
        assertEquals(FrontendEngine.s256(kept.get("v").asText()), body.get("code_challenge").asText());
        assertFalse(body.has("code_verifier"));
    }

    @Test
    void askingAgainKeepsTheVerifierAndItsTimeStartsAgain() {
        keep(RFC_VERIFIER, 14 * 60_000);
        long before = System.currentTimeMillis();
        FoxLoginFrontend fox = frontend(storage);
        MagicLink.sendMagicLink(fox, EMAIL, CALLBACK);
        assertEquals(RFC_VERIFIER, storedVerifier());
        assertTrue(tree(storage.get(STORED)).get("at").asLong() >= before);

        MagicLink.sendMagicLink(fox, EMAIL, CALLBACK);
        assertEquals(RFC_VERIFIER, storedVerifier());
        assertEquals(List.of(RFC_CHALLENGE, RFC_CHALLENGE),
                sent(SEND).stream().map(b -> b.get("code_challenge").asText()).toList());
    }

    @Test
    void anExpiredOrMalformedVerifierIsReplaced() {
        FoxLoginFrontend fox = frontend(storage);
        long now = System.currentTimeMillis();
        for (String bad : List.of(json(Map.of("v", RFC_VERIFIER, "at", now - 15 * 60_000)), "not json", "null", "[]", "",
                json(Map.of("v", RFC_VERIFIER)), json(Map.of("v", 1, "at", now)), json(Map.of("v", "", "at", now)),
                json(Map.of("v", RFC_VERIFIER, "at", "soon")))) {
            storage.set(STORED, bad);
            assertEquals("magic_link_not_started", assertThrows(FoxLoginException.class,
                    () -> MagicLink.signInWithMagicLinkCode(fox, EMAIL, "123456")).getCode(), bad);
            MagicLink.sendMagicLink(fox, EMAIL, CALLBACK);
            assertNotEquals(RFC_VERIFIER, storedVerifier(), bad);
            List<JsonNode> sent = sent(SEND);
            assertEquals(FrontendEngine.s256(storedVerifier()), sent.get(sent.size() - 1).get("code_challenge").asText(), bad);
        }
    }

    @Test
    void theLinkSendsTheVerifierAndRemovesItOnSuccess() {
        FoxLoginFrontend fox = frontend(storage);
        MagicLink.sendMagicLink(fox, EMAIL, CALLBACK);
        String verifier = storedVerifier();
        assertInstanceOf(SignInResult.SignedIn.class, MagicLink.handleMagicLinkRedirect(fox, RETURN));
        assertEquals(tree(json(Map.of("token", "fxm_1", "code_verifier", verifier))), sent(VERIFY).get(0));
        assertNull(storage.get(STORED));
        assertEquals("at1", fox.getToken());
    }

    @Test
    void aSecondFactorAnswerIsASuccessToo() {
        String mfa = json(Map.of("status", "mfa_required", "mfa_token", "mfa_1", "factors", List.of("totp")));
        routes.put(VERIFY, c -> TestHttpServer.Response.json(200, mfa));
        routes.put(CODE, c -> TestHttpServer.Response.json(200, mfa));
        FoxLoginFrontend fox = frontend(storage);
        keep(RFC_VERIFIER, 0);
        assertInstanceOf(SignInResult.MfaRequired.class, MagicLink.signInWithMagicLink(fox, "fxm_1", "EU"));
        assertNull(storage.get(STORED));
        keep(RFC_VERIFIER, 0);
        assertInstanceOf(SignInResult.MfaRequired.class, MagicLink.signInWithMagicLinkCode(fox, EMAIL, "123456"));
        assertNull(storage.get(STORED));
    }

    @Test
    void anErrorKeepsTheVerifier() {
        routes.put(VERIFY, c -> error(400, "invalid_link"));
        routes.put(CODE, c -> error(400, "invalid_code"));
        FoxLoginFrontend fox = frontend(storage);
        keep(RFC_VERIFIER, 60_000);
        String kept = storage.get(STORED);
        assertEquals("invalid_link", assertThrows(FoxLoginException.class,
                () -> MagicLink.signInWithMagicLink(fox, "fxm_1", "EU")).getCode());
        assertEquals("invalid_code", assertThrows(FoxLoginException.class,
                () -> MagicLink.signInWithMagicLinkCode(fox, EMAIL, "000000")).getCode());
        assertEquals(kept, storage.get(STORED));
    }

    @Test
    void theCodeGoesToTheRegionOfTheEmailWithTheVerifier() throws IOException {
        Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> tr = Map.of(
                SEND, routes.get(SEND), CODE, routes.get(CODE));
        routes.put("/v1/client/locate", c -> TestHttpServer.Response.json(200,
                "{\"region\":\"TR\",\"host\":\"https://tr.auth.foxlogin.app\"}"));
        try (TestHttpServer trServer = new TestHttpServer(tr)) {
            FoxLoginFrontend fox = FoxLoginFrontend.builder(PK).baseUrl(server.baseUrl())
                    .regionHosts(Map.of("TR", trServer.baseUrl())).storage(storage).build();
            MagicLink.sendMagicLink(fox, EMAIL, CALLBACK);
            String verifier = storedVerifier();
            assertInstanceOf(SignInResult.SignedIn.class, MagicLink.signInWithMagicLinkCode(fox, EMAIL, "123456"));
            TestHttpServer.RecordedCall call = trServer.calls().stream().filter(c -> c.path().equals(CODE)).findFirst().orElseThrow();
            assertEquals("POST", call.method());
            assertEquals(tree(json(Map.of("email", EMAIL, "code", "123456", "code_verifier", verifier))), tree(call.body()));
            assertEquals(0, server.countCallsTo(CODE));
            assertNull(storage.get(STORED));
        }
    }

    @Test
    void aCodeWithoutAVerifierSendsNothing() {
        FoxLoginFrontend fox = frontend(storage);
        FoxLoginException e = assertThrows(FoxLoginException.class,
                () -> MagicLink.signInWithMagicLinkCode(fox, EMAIL, "123456"));
        assertEquals(0, e.getStatus());
        assertEquals(FoxLoginErrors.MAGIC_LINK_NOT_STARTED, e.getCode());
        assertEquals("This browser did not ask for a sign-in link, or asked more than 15 minutes ago. Send a new link.",
                e.getMessage());
        assertFalse(e.isRetryable());
        assertEquals(List.of(), server.calls());
        assertEquals(0, server.countCallsTo("/.well-known/foxlogin-configuration"));
    }

    @Test
    void aLinkWithoutAVerifierIsSentAsBeforeAndTheServerRefusesIt() {
        routes.put(VERIFY, c -> error(400, "link_other_browser"));
        FoxLoginFrontend fox = frontend(storage);
        FoxLoginException e = assertThrows(FoxLoginException.class, () -> MagicLink.handleMagicLinkRedirect(fox, RETURN));
        assertEquals(400, e.getStatus());
        assertEquals(FoxLoginErrors.LINK_OTHER_BROWSER, e.getCode());
        assertEquals(tree("{\"token\":\"fxm_1\"}"), sent(VERIFY).get(0));
        assertNull(fox.getUser());
    }

    @Test
    void aCallerThatKeepsTheVerifierStoresNothing() {
        FoxLoginFrontend fox = frontend(storage);
        Pkce mine = FoxLoginClient.createPkce();
        MagicLink.sendMagicLink(fox, EMAIL, CALLBACK, mine.codeChallenge());
        assertEquals(mine.codeChallenge(), sent(SEND).get(0).get("code_challenge").asText());
        assertNull(storage.get(STORED));

        // A verifier the client keeps for its own links is neither used nor removed.
        keep(RFC_VERIFIER, 0);
        String kept = storage.get(STORED);
        MagicLink.sendMagicLink(fox, EMAIL, CALLBACK, mine.codeChallenge());
        MagicLink.signInWithMagicLink(fox, "fxm_1", "EU", mine.codeVerifier());
        MagicLink.handleMagicLinkRedirect(fox, RETURN, mine.codeVerifier());
        MagicLink.signInWithMagicLinkCode(fox, EMAIL, "123456", mine.codeVerifier());
        assertEquals(kept, storage.get(STORED));
        assertEquals(List.of(mine.codeVerifier(), mine.codeVerifier()),
                sent(VERIFY).stream().map(b -> b.get("code_verifier").asText()).toList());
        assertEquals(mine.codeVerifier(), sent(CODE).get(0).get("code_verifier").asText());
    }

    @Test
    void aSecondClientOnTheSameStorageFindsTheVerifier() {
        FoxLoginFrontend opened = frontend(storage);
        MagicLink.sendMagicLink(frontend(storage), EMAIL, CALLBACK);
        String verifier = storedVerifier();
        assertInstanceOf(SignInResult.SignedIn.class, MagicLink.handleMagicLinkRedirect(opened, RETURN));
        assertEquals(verifier, sent(VERIFY).get(0).get("code_verifier").asText());
        assertNull(storage.get(STORED));
    }

    @Test
    void theAllInOneClientDoesTheSame() {
        FoxLoginClient fox = client(storage);
        fox.sendMagicLink(EMAIL, CALLBACK);
        String first = storedVerifier();
        GoogleRedirectResult back = fox.handleRedirect(RETURN, "state-of-a-social-sign-in");
        assertInstanceOf(SignInResult.SignedIn.class, assertInstanceOf(GoogleRedirectResult.Completed.class, back).result());
        assertEquals(first, sent(VERIFY).get(0).get("code_verifier").asText());
        assertNull(storage.get(STORED));

        fox.sendMagicLink(EMAIL, CALLBACK);
        String second = storedVerifier();
        assertNotEquals(first, second);
        assertInstanceOf(SignInResult.SignedIn.class, fox.signInWithMagicLinkCode(EMAIL, "123456"));
        assertEquals(second, sent(CODE).get(0).get("code_verifier").asText());
        assertNull(storage.get(STORED));

        Pkce mine = FoxLoginClient.createPkce();
        fox.sendMagicLink(EMAIL, CALLBACK, mine.codeChallenge());
        fox.signInWithMagicLink("fxm_1", "EU", mine.codeVerifier());
        fox.signInWithMagicLinkCode(EMAIL, "123456", mine.codeVerifier());
        assertEquals(mine.codeChallenge(), sent(SEND).get(2).get("code_challenge").asText());
        assertEquals(mine.codeVerifier(), sent(VERIFY).get(1).get("code_verifier").asText());
        assertEquals(mine.codeVerifier(), sent(CODE).get(1).get("code_verifier").asText());
        assertNull(storage.get(STORED));

        fox.sendMagicLink(EMAIL, CALLBACK);
        fox.signInWithMagicLink("fxm_1", null);
        assertNull(storage.get(STORED));

        routes.put(VERIFY, c -> error(400, "link_other_browser"));
        fox.sendMagicLink(EMAIL, CALLBACK);
        assertEquals("link_other_browser", assertThrows(FoxLoginException.class, () -> fox.handleRedirect(RETURN)).getCode());
        assertInstanceOf(SignInResult.SignedIn.class, fox.signInWithMagicLinkCode(EMAIL, "123456"), "the verifier was kept");
    }

    @Test
    void whenTheStorageFailsTheClientHoldsTheVerifier() {
        SessionStorage broken = new SessionStorage() {
            @Override
            public String get(String key) {
                return null;
            }

            @Override
            public void set(String key, String value) {
                throw new IllegalStateException("full");
            }

            @Override
            public void remove(String key) {
                throw new IllegalStateException("full");
            }
        };
        FoxLoginFrontend fox = frontend(broken);
        MagicLink.sendMagicLink(fox, EMAIL, CALLBACK);
        assertInstanceOf(SignInResult.SignedIn.class, MagicLink.handleMagicLinkRedirect(fox, RETURN));
        assertEquals(sent(SEND).get(0).get("code_challenge").asText(),
                FrontendEngine.s256(sent(VERIFY).get(0).get("code_verifier").asText()));
        assertEquals("magic_link_not_started", assertThrows(FoxLoginException.class,
                () -> MagicLink.signInWithMagicLinkCode(fox, EMAIL, "123456")).getCode(), "removed after the sign-in");
    }
}
