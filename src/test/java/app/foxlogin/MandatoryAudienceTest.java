package app.foxlogin;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * fox-operations#3960 regression test: every application in a region signs session tokens with
 * the same region key, so a valid signature alone never says which application issued a token.
 * An attacker who signs up for their own free application, sets labels like {@code role: admin}
 * or a victim's email, and sends their own validly-signed token to a customer backend that
 * forgot to check the application must be rejected by default, not silently accepted because the
 * signature checks out.
 */
class MandatoryAudienceTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String KID = "eu-v1";

    private static String b64url(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static String b64url(String s) {
        return b64url(s.getBytes(StandardCharsets.UTF_8));
    }

    private static String rawPublicKeyBase64Url(PublicKey publicKey) {
        byte[] encoded = publicKey.getEncoded();
        byte[] raw = new byte[32];
        System.arraycopy(encoded, encoded.length - 32, raw, 0, 32);
        return b64url(raw);
    }

    private static String sign(PrivateKey privateKey, String aud, String legacyApp, Map<String, Object> labels)
            throws Exception {
        long now = System.currentTimeMillis() / 1000;
        Map<String, Object> header = Map.of("alg", "EdDSA", "kid", KID);
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("iss", TokenVerifier.ISSUER);
        payload.put("sub", "usr_attacker");
        payload.put("rgn", "EU");
        payload.put("app", legacyApp);
        if (aud != null) {
            payload.put("aud", aud);
        }
        payload.put("sid", "ses_attacker");
        payload.put("labels", labels);
        payload.put("iat", now);
        payload.put("exp", now + 600);

        String signingInput = b64url(MAPPER.writeValueAsString(header)) + "." + b64url(MAPPER.writeValueAsString(payload));
        Signature sig = Signature.getInstance("Ed25519");
        sig.initSign(privateKey);
        sig.update(signingInput.getBytes(StandardCharsets.US_ASCII));
        return signingInput + "." + b64url(sig.sign());
    }

    @Test
    void verifyRequiresApplicationIdByDefaultAndRejectsCrossTenantTokens() throws Exception {
        KeyPair keyPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        PublicKey publicKey = TokenVerifier.buildEd25519PublicKey(rawPublicKeyBase64Url(keyPair.getPublic()));
        TokenVerifier verifier = new TokenVerifier();
        Map<String, PublicKey> keys = Map.of(KID, publicKey);

        // Attacker signs their own app's token for their own free app ("app_attacker"), with
        // spoofed admin labels. It is validly signed by the shared region key.
        String attackerToken = sign(keyPair.getPrivate(), "app_attacker", "app_attacker", Map.of("role", "admin"));

        // 1. A customer backend that forgot to pass applicationId (the pre-fix default behavior
        // that caused #3960) must now be rejected outright, not silently accepted.
        FoxLoginException missing = assertThrows(FoxLoginException.class,
                () -> verifier.verify(attackerToken, VerifyOptions.builder().keys(keys).build()));
        assertEquals("missing_application_id", missing.getCode());
        assertEquals(401, missing.getStatus());

        // 2. A victim backend that does pass its own applicationId ("app_victim") must reject the
        // attacker's token for a different application: the actual cross-tenant takeover.
        FoxLoginException wrong = assertThrows(FoxLoginException.class, () -> verifier.verify(attackerToken,
                VerifyOptions.builder().keys(keys).applicationId("app_victim").build()));
        assertEquals("wrong_application", wrong.getCode());

        // 3. The same attacker, verifying against their own application id, succeeds: the check
        // is about cross-tenant separation, not about rejecting every token.
        SessionClaims ok = verifier.verify(attackerToken, VerifyOptions.builder().keys(keys).applicationId("app_attacker").build());
        assertEquals("usr_attacker", ok.sub());

        // 4. A backend that deliberately serves more than one of its own applications may opt out
        // explicitly with multiApp(true) and check the audience itself.
        SessionClaims multi = verifier.verify(attackerToken, VerifyOptions.builder().keys(keys).multiApp(true).build());
        assertEquals("usr_attacker", multi.sub());

        // 5. Backward compatibility: a token signed before the aud claim existed (legacy "app"
        // only, no "aud") still falls back to applicationId/app for the comparison.
        String legacyToken = sign(keyPair.getPrivate(), null, "app_legacy", Map.of());
        SessionClaims legacyOk = verifier.verify(legacyToken,
                VerifyOptions.builder().keys(keys).applicationId("app_legacy").build());
        assertEquals("usr_attacker", legacyOk.sub());
        FoxLoginException legacyWrong = assertThrows(FoxLoginException.class, () -> verifier.verify(legacyToken,
                VerifyOptions.builder().keys(keys).applicationId("app_victim").build()));
        assertEquals("wrong_application", legacyWrong.getCode());
    }
}
