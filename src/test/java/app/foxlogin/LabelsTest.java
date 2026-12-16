package app.foxlogin;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Label values are a string or a list of strings, wherever labels appear. */
class LabelsTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String LISTS = "{\"store\":\"kadikoy\",\"roles\":[\"owner\",\"staff\"],\"none\":[]}";
    private static final String PLAIN = "{\"store\":\"kadikoy\"}";

    private static String user(String labels) {
        return "{\"id\":\"usr_eu_1\",\"region\":\"EU\",\"email\":\"a@b.com\",\"email_verified\":true,\"name\":null,"
                + "\"country\":\"DE\",\"status\":\"active\",\"labels\":" + labels
                + ",\"created_at\":\"2026-12-02T00:00:00Z\",\"last_sign_in_at\":null}";
    }

    private static String invitationInfo(String labels) {
        return "{\"status\":\"pending\",\"application\":{\"id\":\"app_1\",\"name\":\"Anka\"},\"email\":\"n@b.com\","
                + "\"country\":\"TR\",\"name\":null,\"profile\":{},\"inviter_name\":null,\"labels\":" + labels
                + ",\"redirect_url\":null,\"expires_at\":\"2026-12-17T00:00:00Z\","
                + "\"password\":{\"allowed\":true,\"required\":true}}";
    }

    private static String invitation(String labels) {
        return "{\"id\":\"inv_1\",\"region\":\"TR\",\"email\":\"n@b.com\",\"country\":\"TR\",\"name\":null,\"labels\":"
                + labels + ",\"status\":\"pending\"}";
    }

    private static String claims(String labels) {
        return "{\"iss\":\"https://api.foxlogin.app\",\"sub\":\"usr_eu_1\",\"rgn\":\"EU\",\"app\":\"app_1\","
                + "\"sid\":\"ses_1\",\"labels\":" + labels + ",\"iat\":1,\"exp\":2}";
    }

    @Test
    void aListValuedLabelDecodesOnAUserAnInvitationAndSessionClaims() throws Exception {
        User user = MAPPER.readValue(user(LISTS), User.class);
        InvitationInfo info = MAPPER.readValue(invitationInfo(LISTS), InvitationInfo.class);
        UserInvitation invitation = MAPPER.readValue(invitation(LISTS), UserInvitation.class);
        SessionClaims claims = MAPPER.readValue(claims(LISTS), SessionClaims.class);
        for (Map<String, LabelValue> labels : List.of(user.labels(), info.labels(), invitation.labels(), claims.labels())) {
            assertEquals(new LabelValue.Multiple(List.of("owner", "staff")), labels.get("roles"));
            assertEquals(new LabelValue.Single("kadikoy"), labels.get("store"));
            assertEquals(List.of(), labels.get("none").values());
            assertTrue(labels.get("roles").isList() && labels.get("roles").contains("staff"));
            assertFalse(labels.get("roles").contains("x"));
            assertNull(labels.get("roles").asString());
            // Encoding gives back the same JSON.
            assertEquals(MAPPER.readTree(LISTS), MAPPER.valueToTree(labels));
        }
        assertEquals(MAPPER.readTree(LISTS), MAPPER.valueToTree(user).get("labels"));
    }

    @Test
    void labelsAreBuiltFromStringsAndListsAndNothingElseDecodes() throws Exception {
        Map<String, Object> mixed = new LinkedHashMap<>();
        mixed.put("store", "kadikoy");
        mixed.put("roles", List.of("owner", "staff"));
        mixed.put("none", LabelValue.of(List.of()));
        assertEquals(MAPPER.readTree(LISTS), MAPPER.valueToTree(LabelValue.mapOf(mixed)));
        assertEquals(Map.of("store", LabelValue.of("kadikoy")), LabelValue.mapOf(Map.of("store", "kadikoy")));
        assertNull(LabelValue.mapOf(null));
        assertThrows(IllegalArgumentException.class, () -> LabelValue.mapOf(Map.of("a", 1)));
        assertThrows(IllegalArgumentException.class, () -> LabelValue.mapOf(Map.of("a", List.of("b", 2))));
        for (String bad : List.of("{\"a\":1}", "{\"a\":{\"b\":\"c\"}}", "{\"a\":[\"b\",2]}", "{\"a\":[\"b\",null]}", "{\"a\":true}")) {
            assertThrows(JsonProcessingException.class, () -> MAPPER.readValue(user(bad), User.class), bad);
        }
    }

    @Test
    void theManagementApiSendsBothShapes() throws Exception {
        List<JsonNode> sent = new ArrayList<>();
        Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> routes = new HashMap<>();
        routes.put("/v1/applications/app_1/users", c -> {
            sent.add(read(c.body()).get("labels"));
            return new TestHttpServer.Response(201, user(LISTS), Map.of());
        });
        routes.put("/v1/applications/app_1/invitations", c -> {
            sent.add(read(c.body()).get("labels"));
            return new TestHttpServer.Response(201, invitation(LISTS), Map.of());
        });
        try (TestHttpServer server = new TestHttpServer(routes)) {
            FoxLoginAdmin admin = FoxLoginAdmin.builder("fk_live_x").baseUrl(server.baseUrl()).build();
            Map<String, Object> labels = new LinkedHashMap<>();
            labels.put("store", "kadikoy");
            labels.put("roles", List.of("owner", "staff"));
            labels.put("none", List.of());
            User user = admin.users().create("app_1", "a@b.com", "DE", null, labels, null, false);
            assertTrue(user.labels().get("roles").contains("owner"));
            UserInvitation invitation = admin.invitations().create("app_1", "n@b.com", "TR", null, null,
                    InvitationOptions.builder().labels(labels).build());
            assertEquals("kadikoy", invitation.labels().get("store").asString());
            // The string-only map of earlier releases still compiles and is sent as strings.
            admin.users().create("app_1", "a@b.com", "DE", null, Map.of("store", "kadikoy"), null, false);
        }
        assertEquals(List.of(MAPPER.readTree(LISTS), MAPPER.readTree(LISTS), MAPPER.readTree(PLAIN)), sent);
    }

    private static JsonNode read(String json) {
        try {
            return MAPPER.readTree(json);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException(e);
        }
    }

    @Test
    void aStringValuedLabelStillDecodes() throws Exception {
        Map<String, LabelValue> plain = Map.of("store", LabelValue.of("kadikoy"));
        assertEquals(plain, MAPPER.readValue(user(PLAIN), User.class).labels());
        assertEquals(plain, MAPPER.readValue(invitationInfo(PLAIN), InvitationInfo.class).labels());
        assertEquals(plain, MAPPER.readValue(invitation(PLAIN), UserInvitation.class).labels());
        SessionClaims claims = MAPPER.readValue(claims(PLAIN), SessionClaims.class);
        assertEquals("kadikoy", claims.labels().get("store").asString());
        assertEquals(List.of("kadikoy"), claims.labels().get("store").values());
    }
}
