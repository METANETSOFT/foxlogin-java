package app.foxlogin;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.Signature;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Flexible sign-in identifiers: nullable email, phone / username, requirements, identifier changes, owner calls. */
class FlexibleIdentifiersTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static TestHttpServer.Response ok(int status, Object body) {
        try {
            return TestHttpServer.Response.json(status, MAPPER.writeValueAsString(body));
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }

    private static TestHttpServer.Response ok(Object body) {
        return ok(200, body);
    }

    private static TestHttpServer.Response error(int status, String code, Map<String, Object> details) {
        Map<String, Object> err = new LinkedHashMap<>();
        err.put("code", code);
        err.put("message", "x");
        err.put("details", details);
        return ok(status, Map.of("error", err));
    }

    private static JsonNode body(TestHttpServer.RecordedCall call) {
        try {
            return MAPPER.readTree(call.body());
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }

    private static String header(TestHttpServer.RecordedCall call, String name) {
        for (Map.Entry<String, List<String>> e : call.headers().entrySet()) {
            if (e.getKey().equalsIgnoreCase(name)) {
                return e.getValue().get(0);
            }
        }
        return null;
    }

    private static List<TestHttpServer.RecordedCall> calls(TestHttpServer server, String path) {
        return server.calls().stream().filter(c -> c.path().equals(path)).toList();
    }

    /** A phone-only user: no email. */
    private static Map<String, Object> phoneUser() {
        Map<String, Object> idn = new LinkedHashMap<>();
        idn.put("id", "idn_1");
        idn.put("kind", "phone");
        idn.put("value", "+905321234567");
        idn.put("verified", true);
        idn.put("verified_at", "2026-12-13T00:00:00Z");
        idn.put("primary", true);
        idn.put("source", "user");
        idn.put("state", "active");
        idn.put("created_at", "2026-12-13T00:00:00Z");
        Map<String, Object> user = new LinkedHashMap<>();
        user.put("id", "usr_eu_1");
        user.put("region", "EU");
        user.put("email", null);
        user.put("email_verified", false);
        user.put("phone", "+905321234567");
        user.put("phone_verified", true);
        user.put("username", null);
        user.put("identifiers", List.of(idn));
        user.put("country", "DE");
        user.put("status", "active");
        user.put("labels", Map.of());
        user.put("created_at", "2026-12-13T00:00:00Z");
        return user;
    }

    private static Map<String, Object> session(String accessToken) {
        Map<String, Object> s = new LinkedHashMap<>();
        s.put("user", phoneUser());
        s.put("session_id", "ses_1");
        s.put("access_token", accessToken);
        s.put("refresh_token", "rt1");
        s.put("token_type", "Bearer");
        s.put("expires_in", 600);
        return s;
    }

    private static Map<String, Object> requirements() {
        Map<String, Object> s = session("rq_token");
        s.put("status", "requirements");
        s.put("requirements", List.of("data_required", "verification_required"));
        s.put("details", Map.of("fields", List.of("name"), "identifiers", List.of("email"),
                "verify", List.of(Map.of("id", "idn_1", "kind", "phone", "value", "+905321234567"))));
        s.put("requirements_token", "rq_token");
        return s;
    }

    private static Map<String, Object> appInfo() {
        Map<String, Object> ids = new LinkedHashMap<>();
        ids.put("email", "optional");
        ids.put("phone", "on");
        ids.put("username", "required");
        ids.put("guest", true);
        ids.put("default_calling_code", "90");
        Map<String, Object> config = new LinkedHashMap<>();
        config.put("id", "app_1");
        config.put("name", "Anka");
        config.put("region", "EU");
        config.put("sign_in", Map.of("password", true, "email_code", false, "magic_link", false, "username", true));
        config.put("identifiers", ids);
        Map<String, Object> custom = new LinkedHashMap<>();
        custom.put("key", "team");
        custom.put("label", "Team");
        custom.put("type", "text");
        custom.put("mode", "off");
        custom.put("editable", true);
        custom.put("off_since", "2026-11-01T00:00:00Z");
        config.put("user_fields", Map.of("fields", Map.of("email", Map.of("mode", "on", "editable", false)),
                "custom", List.of(custom)));
        return config;
    }

    private static FoxLoginClient client(TestHttpServer server) {
        return FoxLoginClient.builder("pk_live_eu_x").baseUrl(server.baseUrl())
                .regionHosts(Map.of("EU", server.baseUrl(), "TR", server.baseUrl()))
                .storage(new MemorySessionStorage()).build();
    }

    private static Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> baseRoutes() {
        Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> routes = new HashMap<>();
        routes.put("/v1/client/app", c -> ok(appInfo()));
        routes.put("/v1/client/locate", c -> ok(Map.of("region", "EU", "host", "https://eu.auth.foxlogin.app")));
        return routes;
    }

    // ---- models ----

    @Test
    void aUserWithoutEmailParsesWithPhoneAndIdentifiers() throws Exception {
        User u = MAPPER.convertValue(phoneUser(), User.class);
        assertNull(u.email());
        assertFalse(u.emailVerified());
        assertEquals("+905321234567", u.phone());
        assertTrue(u.phoneVerified());
        assertNull(u.username());
        assertEquals(1, u.identifiers().size());
        Identifier idn = u.identifiers().get(0);
        assertEquals("phone", idn.kind());
        assertTrue(idn.verified());
        assertTrue(idn.primary());
        assertEquals("user", idn.source());
        assertEquals("active", idn.state());
        assertFalse(u.isFrozen());

        Map<String, Object> managed = new LinkedHashMap<>(phoneUser());
        managed.put("frozen", true);
        managed.put("identifier_change", Map.of("kind", "email", "action", "change"));
        User m = MAPPER.convertValue(managed, User.class);
        assertTrue(m.isFrozen());
        assertEquals("email", m.identifierChange().get("kind"));

        // The old shape still parses (no identifiers).
        User old = MAPPER.readValue("{\"id\":\"usr_eu_2\",\"email\":\"a@b.com\",\"email_verified\":true}", User.class);
        assertEquals("a@b.com", old.email());
        assertNull(old.identifiers());
    }

    @Test
    void appInfoHasIdentifierSettingsAndModeAliases() throws IOException {
        try (TestHttpServer server = new TestHttpServer(baseRoutes())) {
            AppConfig cfg = client(server).getAppConfig();
            assertEquals("90", cfg.identifiers().defaultCallingCode());
            assertTrue(cfg.identifiers().guest());
            assertEquals("optional", cfg.identifiers().mode("phone"));
            assertEquals("required", cfg.identifiers().mode("username"));
            assertTrue(cfg.identifiers().enabled("email"));
            assertEquals("optional", cfg.userFields().fields().get("email").effectiveMode());
            AppConfig.CustomField team = cfg.userFields().custom().get(0);
            assertEquals("2026-11-01T00:00:00Z", team.offSince());
            assertEquals("off", team.effectiveMode());
        }
    }

    @Test
    void theSignInBoxRuleMatchesTheServer() {
        assertArrayEquals(new String[] {"email", "a@b.com"}, Validators.identifierKind(" a@b.com ", null));
        assertArrayEquals(new String[] {"phone", "+905321234567"}, Validators.identifierKind("+90 (532) 123-45-67", null));
        assertArrayEquals(new String[] {"phone", "+905321234567"}, Validators.identifierKind("0532 123 45 67", "90"));
        assertArrayEquals(new String[] {"phone", "+4915112345678"}, Validators.identifierKind("004915112345678", "90"));
        assertArrayEquals(new String[] {"username", "05321234567"}, Validators.identifierKind("05321234567", null));
        assertArrayEquals(new String[] {"username", "ada"}, Validators.identifierKind("ada", "90"));
        assertArrayEquals(new String[] {"username", "12345"}, Validators.identifierKind("12345", "90"));
    }

    // ---- sign-up ----

    @Test
    void aPhoneSignUpSendsACodeByPhoneAndNeverLabels() throws IOException {
        Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> routes = baseRoutes();
        routes.put("/v1/client/sign_up", c -> ok(202, Map.of("status", "verification_sent", "channel", "phone")));
        routes.put("/v1/client/sign_up/verify", c -> ok(session("at1")));
        try (TestHttpServer server = new TestHttpServer(routes)) {
            FoxLoginClient fox = client(server);
            SignUpOutcome out = fox.signUp(SignUpRequest.builder("DE").phone("+905321234567").password("pw").build());
            assertTrue(out.verificationSent());
            assertEquals("phone", out.channel());
            JsonNode sent = body(calls(server, "/v1/client/sign_up").get(0));
            assertEquals("+905321234567", sent.get("phone").asText());
            assertNull(sent.get("email"));
            assertNull(sent.get("labels"));

            SignInResult r = fox.verifySignUp(IdentifierInput.phone("+905321234567"), "123456");
            assertInstanceOf(SignInResult.SignedIn.class, r);
            assertEquals("+905321234567", body(calls(server, "/v1/client/sign_up/verify").get(0)).get("phone").asText());
            assertNull(fox.getUser().email());
        }
    }

    @Test
    void aUsernameOnlySignUpSignsInAtOnce() throws IOException {
        Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> routes = baseRoutes();
        routes.put("/v1/client/sign_up", c -> ok(session("at1")));
        try (TestHttpServer server = new TestHttpServer(routes)) {
            FoxLoginClient fox = client(server);
            SignUpOutcome out = fox.signUp(SignUpRequest.builder("DE").username("ada").password("pw").build());
            assertFalse(out.verificationSent());
            assertInstanceOf(SignInResult.SignedIn.class, out.signIn());
            assertEquals("usr_eu_1", fox.getUser().id());
        }
    }

    @Test
    void signUpValuesAreCheckedBeforeSending() throws IOException {
        try (TestHttpServer server = new TestHttpServer(baseRoutes())) {
            FoxLoginClient fox = client(server);
            assertEquals(FoxLoginErrors.MISSING_IDENTIFIER, assertThrows(FoxLoginException.class,
                    () -> fox.signUp(SignUpRequest.builder("DE").password("pw").build())).getCode());
            assertEquals(FoxLoginErrors.INVALID_PHONE, assertThrows(FoxLoginException.class,
                    () -> fox.signUp(SignUpRequest.builder("DE").phone("0532").build())).getCode());
            assertEquals(FoxLoginErrors.INVALID_USERNAME, assertThrows(FoxLoginException.class,
                    () -> fox.signUp(SignUpRequest.builder("DE").username("a@b").build())).getCode());
            assertTrue(calls(server, "/v1/client/sign_up").isEmpty());
        }
    }

    @Test
    void guestAndServerErrorCodesComeThrough() throws IOException {
        Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> routes = baseRoutes();
        routes.put("/v1/client/sign_up/guest", c -> error(403, "guest_disabled", Map.of()));
        try (TestHttpServer server = new TestHttpServer(routes)) {
            FoxLoginException e = assertThrows(FoxLoginException.class, () -> client(server).signUpAsGuest("DE"));
            assertEquals(FoxLoginErrors.GUEST_DISABLED, e.getCode());
            assertEquals(403, e.getStatus());
            assertEquals("DE", body(calls(server, "/v1/client/sign_up/guest").get(0)).get("country").asText());
        }
    }

    // ---- sign-in by phone, codes ----

    @Test
    void aNationalNumberIsLocatedAsAPhoneAndCodesUseTheIdentifierEndpoints() throws IOException {
        Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> routes = baseRoutes();
        routes.put("/v1/client/sign_in", c -> ok(session("at1")));
        routes.put("/v1/client/sign_in/code", c -> ok(202, Map.of("status", "code_sent")));
        routes.put("/v1/client/sign_in/code/verify", c -> ok(session("at2")));
        try (TestHttpServer server = new TestHttpServer(routes)) {
            FoxLoginClient fox = client(server);
            fox.signInWithIdentifier("0532 123 45 67", "pw");
            JsonNode locate = body(calls(server, "/v1/client/locate").get(0));
            assertEquals("+905321234567", locate.get("phone").asText());
            assertEquals("0532 123 45 67", body(calls(server, "/v1/client/sign_in").get(0)).get("identifier").asText());

            assertEquals("code_sent", fox.sendIdentifierSignInCode("+905321234567").status());
            assertInstanceOf(SignInResult.SignedIn.class, fox.signInWithIdentifierCode("+905321234567", "111111"));
            JsonNode v = body(calls(server, "/v1/client/sign_in/code/verify").get(0));
            assertEquals("+905321234567", v.get("identifier").asText());
            assertEquals("111111", v.get("code").asText());
        }
    }

    // ---- requirements ----

    @Test
    void aRequirementsAnswerIsNotASessionAndCompletesWithTheRestrictedToken() throws IOException {
        Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> routes = baseRoutes();
        routes.put("/v1/client/sign_in", c -> ok(requirements()));
        routes.put("/v1/client/profile", c -> ok(phoneUser()));
        routes.put("/v1/client/requirements/complete", c -> ok(session("full")));
        try (TestHttpServer server = new TestHttpServer(routes)) {
            FoxLoginClient fox = client(server);
            SignInResult r = fox.signInWithIdentifier("+905321234567", "pw");
            SignInResult.Requirements req = assertInstanceOf(SignInResult.Requirements.class, r);
            assertTrue(req.has(SignInResult.Requirements.DATA_REQUIRED));
            assertTrue(req.has(SignInResult.Requirements.VERIFICATION_REQUIRED));
            assertEquals(List.of("name"), req.fields());
            assertEquals(List.of("email"), req.identifiers());
            assertEquals(1, req.verify().size());
            assertEquals("rq_token", req.requirementsToken());
            assertEquals(600, req.expiresIn());
            // Never stored as a signed-in session.
            assertNull(fox.getUser());
            assertNull(fox.getToken());

            fox.updateRequirementsProfile(req.requirementsToken(), "Ada", null);
            TestHttpServer.RecordedCall patch = calls(server, "/v1/client/profile").get(0);
            assertEquals("PATCH", patch.method());
            assertEquals("Bearer rq_token", header(patch, "Authorization"));

            SignInResult done = fox.completeRequirements(req.requirementsToken());
            assertInstanceOf(SignInResult.SignedIn.class, done);
            assertEquals("Bearer rq_token", header(calls(server, "/v1/client/requirements/complete").get(0), "Authorization"));
            assertEquals("full", fox.getToken());
        }
    }

    @Test
    void completeRequirementsStillOwedIsRequirementsPending() throws IOException {
        Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> routes = baseRoutes();
        routes.put("/v1/client/requirements/complete", c -> error(403, "requirements_pending",
                Map.of("requirements", List.of("data_required"))));
        try (TestHttpServer server = new TestHttpServer(routes)) {
            FoxLoginException e = assertThrows(FoxLoginException.class, () -> client(server).completeRequirements("rq"));
            assertEquals(FoxLoginErrors.REQUIREMENTS_PENDING, e.getCode());
            assertEquals(List.of("data_required"), e.getDetails().get("requirements"));
        }
    }

    // ---- identifier management ----

    @Test
    void anIdentifierChangeRunsItsSteps() throws IOException {
        Map<String, Object> change = new LinkedHashMap<>();
        change.put("id", "idc_1");
        change.put("action", "change");
        change.put("kind", "email");
        change.put("steps", List.of(Map.of("step", "factor", "done", false), Map.of("step", "new_code", "done", false)));
        change.put("factors", List.of("totp"));
        change.put("expires_at", "2026-12-13T01:00:00Z");
        Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> routes = baseRoutes();
        routes.put("/v1/client/sign_in", c -> ok(session("at1")));
        routes.put("/v1/client/identifiers", c -> ok(Map.of("identifiers", phoneUser().get("identifiers"),
                "factors", Map.of("totp", true, "passkey", false, "recovery_codes", true), "frozen", false)));
        routes.put("/v1/client/identifiers/changes", c -> ok(201, Map.of("change", change)));
        routes.put("/v1/client/identifiers/changes/idc_1/factor", c -> ok(Map.of("change", change)));
        routes.put("/v1/client/identifiers/changes/idc_1/confirm", c -> ok(Map.of("user", phoneUser(),
                "identifiers", phoneUser().get("identifiers"))));
        routes.put("/v1/client/identifiers/changes/idc_1", c -> TestHttpServer.Response.json(204, ""));
        routes.put("/v1/client/identifiers/idn_1/primary", c -> error(423, "identifiers_frozen", Map.of()));
        try (TestHttpServer server = new TestHttpServer(routes)) {
            FoxLoginClient fox = client(server);
            fox.signInWithIdentifier("+905321234567", "pw");

            IdentifierList list = fox.listIdentifiers();
            assertEquals(1, list.identifiers().size());
            assertTrue(list.factors().totp());
            assertTrue(list.factors().any());
            assertFalse(list.frozen());

            IdentifierChange c = fox.startIdentifierChange("change", "email", "idn_9", "new@b.com");
            assertEquals("idc_1", c.id());
            assertEquals(IdentifierChange.STEP_FACTOR, c.nextStep());
            JsonNode start = body(calls(server, "/v1/client/identifiers/changes").get(0));
            assertEquals("change", start.get("action").asText());
            assertEquals("idn_9", start.get("identifier_id").asText());
            assertEquals("new@b.com", start.get("value").asText());
            assertEquals("Bearer at1", header(calls(server, "/v1/client/identifiers/changes").get(0), "Authorization"));

            fox.submitFactor("idc_1", StrongFactor.totp("222222"));
            assertEquals("222222", body(calls(server, "/v1/client/identifiers/changes/idc_1/factor").get(0)).get("totp").asText());
            IdentifierChangeResult done = fox.confirmIdentifierChange("idc_1", "333333");
            assertEquals("usr_eu_1", done.user().id());
            assertEquals(1, done.identifiers().size());

            fox.cancelIdentifierChange("idc_1");
            assertEquals("DELETE", calls(server, "/v1/client/identifiers/changes/idc_1").get(0).method());

            FoxLoginException frozen = assertThrows(FoxLoginException.class, () -> fox.makeIdentifierPrimary("idn_1"));
            assertEquals(FoxLoginErrors.IDENTIFIERS_FROZEN, frozen.getCode());
            assertEquals(423, frozen.getStatus());
        }
    }

    @Test
    void strongFactorRequiredCarriesTheFactors() throws IOException {
        Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> routes = baseRoutes();
        routes.put("/v1/client/sign_in", c -> ok(session("at1")));
        routes.put("/v1/client/identifiers/changes", c -> error(403, "strong_factor_required",
                Map.of("factors", List.of("totp", "passkey"))));
        try (TestHttpServer server = new TestHttpServer(routes)) {
            FoxLoginClient fox = client(server);
            fox.signInWithIdentifier("+905321234567", "pw");
            FoxLoginException e = assertThrows(FoxLoginException.class,
                    () -> fox.startIdentifierChange("add", "email", null, "a@b.com"));
            assertEquals(FoxLoginErrors.STRONG_FACTOR_REQUIRED, e.getCode());
            assertEquals(List.of("totp", "passkey"), e.getDetails().get("factors"));
        }
    }

    @Test
    @SuppressWarnings("deprecation")
    void aLegacyChangeStillTakesTheOldCode() throws IOException {
        Map<String, Object> change = new LinkedHashMap<>();
        change.put("id", "idc_1");
        change.put("action", "change");
        change.put("kind", "email");
        change.put("steps", List.of(Map.of("step", "old_code", "done", true), Map.of("step", "factor", "done", false),
                Map.of("step", "new_code", "done", false)));
        Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> routes = baseRoutes();
        routes.put("/v1/client/sign_in", c -> ok(session("at1")));
        routes.put("/v1/client/identifiers/changes/idc_1/old_code", c -> ok(Map.of("change", change)));
        try (TestHttpServer server = new TestHttpServer(routes)) {
            FoxLoginClient fox = client(server);
            fox.signInWithIdentifier("+905321234567", "pw");
            IdentifierChange c = fox.submitOldCode("idc_1", "111111");
            assertEquals("111111", body(calls(server, "/v1/client/identifiers/changes/idc_1/old_code").get(0)).get("code").asText());
            assertEquals(IdentifierChange.STEP_FACTOR, c.nextStep());
        }
    }

    @Test
    void profileUpdateOfAnIdentifierNeedsTheTwoFactorChange() throws IOException {
        Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> routes = baseRoutes();
        routes.put("/v1/client/sign_in", c -> ok(session("at1")));
        routes.put("/v1/client/profile", c -> error(409, "identifier_change_2fa_required",
                Map.of("field", "phone", "factors", List.of("totp"), "steps", List.of("factor", "new_code"))));
        try (TestHttpServer server = new TestHttpServer(routes)) {
            FoxLoginClient fox = client(server);
            fox.signInWithIdentifier("+905321234567", "pw");
            FoxLoginException e = assertThrows(FoxLoginException.class,
                    () -> fox.updateProfile(Map.of("phone", "+905329999999")));
            assertEquals(409, e.getStatus());
            assertEquals(FoxLoginErrors.IDENTIFIER_CHANGE_2FA_REQUIRED, e.getCode());
            assertEquals("phone", e.getDetails().get("field"));
            assertEquals(List.of("factor", "new_code"), e.getDetails().get("steps"));
        }
    }

    // ---- server side ----

    @Test
    void ownerCallsCreateUsersWithoutEmailSetLabelsAndManageIdentifiers() throws IOException {
        Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> routes = new HashMap<>();
        routes.put("/v1/applications/app_1/users", c -> ok(201, phoneUser()));
        routes.put("/v1/applications/app_1/users/usr_eu_1/labels", c -> TestHttpServer.Response.json(200, c.body()));
        routes.put("/v1/applications/app_1/users/usr_eu_1/identifiers", c -> "GET".equals(c.method())
                ? ok(Map.of("identifiers", phoneUser().get("identifiers")))
                : ok(202, Map.of("status", "approval_requested", "request", Map.of("id", "apr_1"))));
        routes.put("/v1/applications/app_1/users/usr_eu_1/identifiers/idn_1", c -> "DELETE".equals(c.method())
                ? error(409, "last_identifier", Map.of())
                : ok(((List<?>) phoneUser().get("identifiers")).get(0)));
        routes.put("/v1/applications/app_1/users/usr_eu_1/unfreeze", c -> TestHttpServer.Response.json(204, ""));
        routes.put("/v1/links/verify", c -> body(c).get("token").asText().equals("good")
                ? ok(Map.of("valid", true, "user_id", "usr_eu_1", "identifier", Map.of("kind", "email", "value", "a@b.com")))
                : error(410, "link_stale", Map.of()));
        try (TestHttpServer server = new TestHttpServer(routes)) {
            FoxLoginAdmin admin = FoxLoginAdmin.builder("sk_live_eu_x").baseUrl(server.baseUrl()).build();

            User u = admin.users().create("app_1", UserCreate.builder("DE").phone("+905321234567").phoneVerified(true)
                    .username("ada").build());
            assertNull(u.email());
            JsonNode created = body(calls(server, "/v1/applications/app_1/users").get(0));
            assertEquals("+905321234567", created.get("phone").asText());
            assertTrue(created.get("phone_verified").asBoolean());
            assertEquals("ada", created.get("username").asText());
            assertNull(created.get("email"));
            assertThrows(FoxLoginException.class, () -> UserCreate.builder("DE").name("x").build());

            Map<String, LabelValue> labels = admin.users().setLabels("app_1", "usr_eu_1", Map.of("plan", "pro"));
            assertEquals(List.of("pro"), labels.get("plan").values());
            TestHttpServer.RecordedCall put = calls(server, "/v1/applications/app_1/users/usr_eu_1/labels").get(0);
            assertEquals("PUT", put.method());
            assertEquals("pro", body(put).get("plan").asText());

            assertEquals(1, admin.users().listIdentifiers("app_1", "usr_eu_1").size());
            ManagedIdentifierResult added = admin.users().addIdentifier("app_1", "usr_eu_1", "email", "a@b.com", null);
            assertTrue(added.approvalRequested());
            assertEquals("apr_1", added.request().get("id"));
            ManagedIdentifierResult updated = admin.users().updateIdentifier("app_1", "usr_eu_1", "idn_1", Map.of("primary", true));
            assertFalse(updated.approvalRequested());
            assertEquals("idn_1", updated.identifier().id());
            FoxLoginException last = assertThrows(FoxLoginException.class,
                    () -> admin.users().deleteIdentifier("app_1", "usr_eu_1", "idn_1"));
            assertEquals(FoxLoginErrors.LAST_IDENTIFIER, last.getCode());
            assertFalse(admin.users().unfreeze("app_1", "usr_eu_1").approvalRequested());

            LinkVerification v = admin.links().verify("good", "a@b.com", "usr_eu_1");
            assertTrue(v.valid());
            assertEquals("usr_eu_1", v.userId());
            JsonNode lv = body(calls(server, "/v1/links/verify").get(0));
            assertEquals("a@b.com", lv.get("expect_email").asText());
            assertEquals("usr_eu_1", lv.get("expect_user_id").asText());
            FoxLoginException stale = assertThrows(FoxLoginException.class, () -> admin.links().verify("old"));
            assertEquals(FoxLoginErrors.LINK_STALE, stale.getCode());
            assertEquals(410, stale.getStatus());
        }
    }

    @Test
    void remoteTokenVerifyRefusesARequirementsToken() throws IOException {
        Map<String, Function<TestHttpServer.RecordedCall, TestHttpServer.Response>> routes = new HashMap<>();
        routes.put("/v1/applications/app_1/tokens/verify", c -> ok(Map.of("valid", true, "alg", "EdDSA",
                "claims", Map.of("sub", "usr_eu_1", "req", List.of("data_required")))));
        try (TestHttpServer server = new TestHttpServer(routes)) {
            FoxLoginAdmin admin = FoxLoginAdmin.builder("sk_live_eu_x").baseUrl(server.baseUrl()).build();
            FoxLoginException e = assertThrows(FoxLoginException.class, () -> admin.tokens().verify("app_1", "t"));
            assertEquals(FoxLoginErrors.REQUIREMENTS_PENDING, e.getCode());
            assertEquals(403, e.getStatus());
        }
    }

    @Test
    void localVerificationRefusesARequirementsTokenAndReadsIdentifierClaims() throws Exception {
        KeyPair keyPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        byte[] encoded = keyPair.getPublic().getEncoded();
        byte[] raw = new byte[32];
        System.arraycopy(encoded, encoded.length - 32, raw, 0, 32);
        PublicKey publicKey = TokenVerifier.buildEd25519PublicKey(Base64.getUrlEncoder().withoutPadding().encodeToString(raw));
        VerifyOptions opts = VerifyOptions.builder().keys(Map.of("k1", publicKey)).multiApp(true).build();
        long now = System.currentTimeMillis() / 1000;

        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("iss", TokenVerifier.ISSUER);
        claims.put("sub", "usr_eu_1");
        claims.put("rgn", "EU");
        claims.put("app", "app_1");
        claims.put("sid", "ses_1");
        claims.put("labels", Map.of());
        claims.put("iat", now);
        claims.put("exp", now + 600);
        claims.put("phone_number", "+905321234567");
        claims.put("phone_number_verified", true);
        claims.put("preferred_username", "ada");

        TokenVerifier verifier = new TokenVerifier();
        SessionClaims ok = verifier.verify(sign(keyPair, claims), opts);
        assertNull(ok.email());
        assertNull(ok.emailVerified());
        assertEquals("+905321234567", ok.phoneNumber());
        assertTrue(ok.phoneNumberVerified());
        assertEquals("ada", ok.preferredUsername());
        assertTrue(ok.req().isEmpty());

        claims.put("req", List.of("verification_required"));
        String restricted = sign(keyPair, claims);
        FoxLoginException e = assertThrows(FoxLoginException.class, () -> verifier.verify(restricted, opts));
        assertEquals(FoxLoginErrors.REQUIREMENTS_PENDING, e.getCode());
        assertEquals(403, e.getStatus());
        assertEquals(List.of("verification_required"), e.getDetails().get("requirements"));
    }

    private static String sign(KeyPair keyPair, Map<String, Object> payload) throws Exception {
        Base64.Encoder b64 = Base64.getUrlEncoder().withoutPadding();
        String input = b64.encodeToString(MAPPER.writeValueAsBytes(Map.of("alg", "EdDSA", "kid", "k1"))) + "."
                + b64.encodeToString(MAPPER.writeValueAsBytes(payload));
        Signature sig = Signature.getInstance("Ed25519");
        sig.initSign(keyPair.getPrivate());
        sig.update(input.getBytes(StandardCharsets.US_ASCII));
        return input + "." + b64.encodeToString(sig.sign());
    }
}
