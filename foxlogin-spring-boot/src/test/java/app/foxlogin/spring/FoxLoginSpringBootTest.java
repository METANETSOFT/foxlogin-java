package app.foxlogin.spring;

import app.foxlogin.SessionClaims;
import app.foxlogin.TokenVerifier;
import app.foxlogin.VerifyOptions;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Bean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.Signature;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = FoxLoginSpringBootTest.App.class,
        properties = {"foxlogin.application-id=app_1", "foxlogin.protected-paths=/api/**"})
@AutoConfigureMockMvc
class FoxLoginSpringBootTest {

    static final String KID = "eu-v1";
    static final KeyPair KEYS;

    static {
        try {
            KEYS = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    @SpringBootConfiguration
    @EnableAutoConfiguration
    static class App {
        @Bean
        VerifyOptions foxLoginVerifyOptions() throws Exception {
            PublicKey key = KEYS.getPublic();
            return VerifyOptions.builder().applicationId("app_1").keys(Map.of(KID, key)).build();
        }

        @Bean
        Routes routes() {
            return new Routes();
        }
    }

    @RestController
    static class Routes {
        @GetMapping("/api/me")
        Map<String, Object> me(@FoxUser SessionClaims user) {
            return Map.of("id", user.sub());
        }

        @GetMapping("/public/hello")
        Map<String, Object> hello(@FoxUser SessionClaims user) {
            return Map.of("signedIn", user != null);
        }

        @FoxLoginRequired
        @GetMapping("/annotated")
        Map<String, Object> annotated(@FoxUser SessionClaims user) {
            return Map.of("id", user.sub());
        }

        @FoxLoginRequired(label = "role", anyOf = {"admin"})
        @GetMapping("/admin")
        Map<String, Object> admin(@FoxUser SessionClaims user) {
            return Map.of("id", user.sub());
        }

        @FoxLoginRequired(mfa = true)
        @GetMapping("/sensitive")
        Map<String, Object> sensitive() {
            return Map.of("ok", true);
        }
    }

    @Autowired
    MockMvc mvc;

    static String token(String app, Map<String, Object> labels) throws Exception {
        return token(app, labels, Map.of());
    }

    static String token(String app, Map<String, Object> labels, Map<String, Object> extra) throws Exception {
        ObjectMapper json = new ObjectMapper();
        long now = System.currentTimeMillis() / 1000;
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("iss", TokenVerifier.ISSUER);
        payload.put("sub", "usr_1");
        payload.put("rgn", "EU");
        payload.put("app", app);
        payload.put("aud", app);
        payload.put("sid", "ses_1");
        payload.put("labels", labels);
        payload.put("iat", now);
        payload.put("exp", now + 600);
        payload.putAll(extra);
        Base64.Encoder b64 = Base64.getUrlEncoder().withoutPadding();
        String input = b64.encodeToString(json.writeValueAsBytes(Map.of("alg", "EdDSA", "kid", KID)))
                + "." + b64.encodeToString(json.writeValueAsBytes(payload));
        Signature sig = Signature.getInstance("Ed25519");
        sig.initSign(KEYS.getPrivate());
        sig.update(input.getBytes(StandardCharsets.US_ASCII));
        return input + "." + b64.encodeToString(sig.sign());
    }

    @Test
    void validBearerTokenAttachesTheUser() throws Exception {
        mvc.perform(get("/api/me").header("Authorization", "Bearer " + token("app_1", Map.of())))
                .andExpect(status().isOk()).andExpect(jsonPath("$.id").value("usr_1"));
    }

    @Test
    void cookieIsReadWithoutHeader() throws Exception {
        mvc.perform(get("/api/me").cookie(new Cookie("foxlogin_token", token("app_1", Map.of()))))
                .andExpect(status().isOk()).andExpect(jsonPath("$.id").value("usr_1"));
    }

    @Test
    void missingTokenOnProtectedPathIs401() throws Exception {
        mvc.perform(get("/api/me")).andExpect(status().isUnauthorized())
                .andExpect(content().contentTypeCompatibleWith("application/json"))
                .andExpect(jsonPath("$.error.code").value("signed_out"))
                .andExpect(jsonPath("$.error.message").value("Sign in first."));
    }

    @Test
    void badTokenIs401() throws Exception {
        mvc.perform(get("/api/me").header("Authorization", "Bearer not.a.token"))
                .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.error.code").value("invalid_token"));
    }

    @Test
    void otherApplicationsTokenIs401() throws Exception {
        mvc.perform(get("/api/me").header("Authorization", "Bearer " + token("app_attacker", Map.of("role", "admin"))))
                .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.error.code").value("wrong_application"));
    }

    @Test
    void unprotectedPathGoesOnWithoutToken() throws Exception {
        mvc.perform(get("/public/hello")).andExpect(status().isOk()).andExpect(jsonPath("$.signedIn").value(false));
        mvc.perform(get("/public/hello").header("Authorization", "Bearer " + token("app_1", Map.of())))
                .andExpect(status().isOk()).andExpect(jsonPath("$.signedIn").value(true));
    }

    @Test
    void annotationRequiresSignIn() throws Exception {
        mvc.perform(get("/annotated")).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error.code").value("signed_out"));
        mvc.perform(get("/annotated").header("Authorization", "Bearer " + token("app_1", Map.of())))
                .andExpect(status().isOk());
    }

    @Test
    void labelCheckIs403WithoutTheRole() throws Exception {
        mvc.perform(get("/admin").header("Authorization", "Bearer " + token("app_1", Map.of("role", "staff"))))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.error.code").value("forbidden"));
        mvc.perform(get("/admin").header("Authorization", "Bearer " + token("app_1", Map.of())))
                .andExpect(status().isForbidden());
        mvc.perform(get("/admin").header("Authorization", "Bearer " + token("app_1", Map.of("role", java.util.List.of("staff", "admin")))))
                .andExpect(status().isOk());
    }

    @Test
    void freshAuthCheckIs403StepUp() throws Exception {
        mvc.perform(get("/sensitive").header("Authorization", "Bearer " + token("app_1", Map.of())))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.error.code").value("step_up_required"));
        long now = System.currentTimeMillis() / 1000;
        mvc.perform(get("/sensitive").header("Authorization",
                "Bearer " + token("app_1", Map.of(), Map.of("mfa", true, "mfa_time", now, "auth_time", now))))
                .andExpect(status().isOk());
    }

    @Test
    void requirementsTokenIs403() throws Exception {
        mvc.perform(get("/api/me").header("Authorization",
                "Bearer " + token("app_1", Map.of(), Map.of("req", java.util.List.of("data_required")))))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.error.code").value("requirements_pending"));
    }
}
