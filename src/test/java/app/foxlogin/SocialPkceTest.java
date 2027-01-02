package app.foxlogin;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.URI;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Social sign-in: mandatory state and PKCE. */
class SocialPkceTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String CB = "https://a.example/cb";
    private static final String TOKEN = "/v1/client/oauth/token";

    private TestHttpServer server;
    private FoxLoginClient fox;

    @BeforeEach
    void start() throws IOException {
        String session = MAPPER.writeValueAsString(Map.of("user",
                Map.of("id", "usr_eu_1", "region", "EU", "email", "a@b.com", "status", "active"),
                "session_id", "ses_1", "access_token", "at1", "refresh_token", "rt1", "token_type", "Bearer",
                "expires_in", 900));
        server = new TestHttpServer(Map.of(TOKEN, c -> TestHttpServer.Response.json(200, session)));
        fox = FoxLoginClient.builder("pk_live_eu_x").baseUrl(server.baseUrl()).build();
    }

    @AfterEach
    void stop() {
        server.close();
    }

    private static String param(String url, String name) {
        for (String part : URI.create(url).getRawQuery().split("&")) {
            if (part.startsWith(name + "=")) {
                return part.substring(name.length() + 1);
            }
        }
        return null;
    }

    private List<JsonNode> exchanges() {
        return server.calls().stream().filter(c -> c.path().equals(TOKEN)).map(c -> {
            try {
                return MAPPER.readTree(c.body());
            } catch (IOException e) {
                throw new AssertionError(e);
            }
        }).toList();
    }

    private String refused(String query) {
        return assertThrows(FoxLoginException.class, () -> fox.handleRedirect(CB + "?" + query)).getCode();
    }

    @Test
    void theKeptPairIsSentCheckedAndClearedAfterSuccess() {
        String url = fox.googleSignInUrl(CB);
        String state = param(url, "state");
        assertEquals(43, state.length());
        assertEquals("S256", param(url, "code_challenge_method"));
        String second = fox.oauthSignInUrl("github", CB, null, null);
        assertEquals(state, param(second, "state"));
        assertEquals(param(url, "code_challenge"), param(second, "code_challenge"));

        fox.handleRedirect(CB + "?fox_code=c1&state=" + state);
        assertEquals(param(url, "code_challenge"),
                FrontendEngine.s256(exchanges().get(0).get("code_verifier").asText()));

        assertEquals("invalid_state", refused("fox_code=c1&state=" + state));
        assertEquals(1, exchanges().size());
    }

    @Test
    void aReturnThatCannotBeCheckedIsRefusedWithoutARequest() {
        List<String> returns = List.of("fox_code=attacker", "fox_code=attacker&state=guess",
                "fox_code=attacker&fox_status=social_link_ready", "fox_status=country_required&fox_ticket=t");
        returns.forEach(query -> assertEquals("invalid_state", refused(query), query));
        fox.googleSignInUrl(CB);
        returns.forEach(query -> assertEquals("invalid_state", refused(query), query));
        assertTrue(exchanges().isEmpty());
    }

    @Test
    void aProviderErrorWithoutAnyStateIsReportedAsItIs() {
        assertEquals("access_denied", refused("fox_error=access_denied"));
    }

    @Test
    void aBackendKeepsItsOwnPairAndNothingIsStored() {
        Pkce pkce = FoxLoginClient.createPkce();
        String url = fox.oauthSignInUrl("github", CB, "s1", null, pkce.codeChallenge());
        assertEquals("s1", param(url, "state"));
        assertEquals(pkce.codeChallenge(), param(url, "code_challenge"));
        assertEquals("invalid_state", refused("fox_code=c1&state=s1"));

        fox.handleRedirect(CB + "?fox_code=c1&state=s1", "s1", pkce.codeVerifier());
        assertEquals(pkce.codeVerifier(), exchanges().get(0).get("code_verifier").asText());

        assertThrows(FoxLoginException.class,
                () -> fox.googleSignInUrl(CB, null, null, pkce.codeChallenge()));
    }
}
