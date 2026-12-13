package app.foxlogin;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.signers.MLDSASigner;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.time.Duration;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Contract 0.10 verification: kid-based keys, EdDSA and ML-DSA-44, auth facts, step-up checks. */
class TokenVerifierV010Test {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String ED_KID = "eu-ed-1";
    private static final String ML_KID = "eu-ml-1";

    private final KeyPair ed;
    private final MLDSAPrivateKeyParameters ml;
    private final TokenVerifier verifier = new TokenVerifier();

    TokenVerifierV010Test() throws Exception {
        ed = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        byte[] seed = new byte[32];
        for (int i = 0; i < seed.length; i++) {
            seed[i] = (byte) (i + 7);
        }
        ml = new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_44, seed);
    }

    private static String b64(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private byte[] rawEd() {
        byte[] der = ed.getPublic().getEncoded();
        return Arrays.copyOfRange(der, der.length - 32, der.length);
    }

    private String jwksJson() throws Exception {
        Map<String, Object> okp = new LinkedHashMap<>();
        okp.put("kty", "OKP");
        okp.put("crv", "Ed25519");
        okp.put("kid", ED_KID);
        okp.put("alg", "EdDSA");
        okp.put("use", "sig");
        okp.put("x", b64(rawEd()));
        Map<String, Object> akp = new LinkedHashMap<>();
        akp.put("kty", "AKP");
        akp.put("kid", ML_KID);
        akp.put("alg", "ML-DSA-44");
        akp.put("use", "sig");
        akp.put("pub", b64(ml.getPublicKey()));
        Map<String, Object> rsa = Map.of("kty", "RSA", "kid", "rsa-1", "alg", "RS256", "n", "AQAB", "e", "AQAB");
        Map<String, Object> enc = Map.of("kty", "OKP", "crv", "Ed25519", "kid", "enc-1", "use", "enc", "x", b64(rawEd()));
        return MAPPER.writeValueAsString(Map.of("keys", List.of(okp, akp, rsa, enc)));
    }

    private VerifyOptions options(String algorithm, String applicationId) throws Exception {
        return VerifyOptions.builder()
                .verificationKeys(TokenVerifier.parseJwksKeys(jwksJson()))
                .algorithm(algorithm)
                .applicationId(applicationId)
                .multiApp(applicationId == null)
                .build();
    }

    private VerifyOptions options() throws Exception {
        return options(null, null);
    }

    private static Map<String, Object> claims(Map<String, Object> extra) {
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
        claims.putAll(extra);
        return claims;
    }

    private static Map<String, Object> claims() {
        return claims(Map.of());
    }

    private byte[] signMl(byte[] input) throws Exception {
        MLDSASigner signer = new MLDSASigner();
        signer.init(true, ml);
        signer.update(input, 0, input.length);
        return signer.generateSignature();
    }

    private byte[] signEd(byte[] input) throws Exception {
        Signature s = Signature.getInstance("Ed25519");
        s.initSign(ed.getPrivate());
        s.update(input);
        return s.sign();
    }

    /** A token with {@code alg} in its header, signed with ML-DSA when {@code signWithMl}, else Ed25519. */
    private String token(String alg, String kid, Map<String, Object> claims, Map<String, Object> headerExtra, boolean signWithMl)
            throws Exception {
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("alg", alg);
        header.put("typ", "JWT");
        if (kid != null) {
            header.put("kid", kid);
        }
        header.putAll(headerExtra);
        String h = b64(MAPPER.writeValueAsBytes(header));
        String p = b64(MAPPER.writeValueAsBytes(claims));
        byte[] input = (h + "." + p).getBytes(StandardCharsets.US_ASCII);
        return h + "." + p + "." + b64(signWithMl ? signMl(input) : signEd(input));
    }

    private String token(String alg, String kid, Map<String, Object> claims) throws Exception {
        return token(alg, kid, claims, Map.of(), "ML-DSA-44".equals(alg));
    }

    private FoxLoginException refused(String token, VerifyOptions options) {
        return assertThrows(FoxLoginException.class, () -> verifier.verify(token, options));
    }

    private static void assertContains(String needle, String haystack) {
        assertTrue(haystack.contains(needle), () -> "\"" + haystack + "\" does not contain \"" + needle + "\"");
    }

    @Test
    void picksTheKeyByKidAndAcceptsBothAlgorithms() throws Exception {
        SessionClaims edClaims = verifier.verify(token("EdDSA", ED_KID, claims()), options());
        assertEquals("usr_eu_1", edClaims.sub());

        long authTime = System.currentTimeMillis() / 1000 - 30;
        Map<String, Object> facts = new LinkedHashMap<>();
        facts.put("amr", List.of("pwd", "totp", "mfa"));
        facts.put("auth_time", authTime);
        facts.put("mfa", true);
        facts.put("mfa_time", authTime);
        facts.put("email", "a@b.com");
        facts.put("email_verified", true);
        SessionClaims mlClaims = verifier.verify(token("ML-DSA-44", ML_KID, claims(facts)), options(null, "app_1"));
        assertEquals("usr_eu_1", mlClaims.sub());
        assertEquals(List.of("pwd", "totp", "mfa"), mlClaims.amr());
        assertEquals(authTime, mlClaims.authTime());
        assertTrue(mlClaims.mfa());
        assertEquals(authTime, mlClaims.mfaTime());
        assertEquals("a@b.com", mlClaims.email());
        assertEquals(Boolean.TRUE, mlClaims.emailVerified());

        // Older tokens without the auth facts still verify.
        assertEquals(List.of(), edClaims.amr());
        assertNull(edClaims.authTime());
        assertFalse(edClaims.mfa());
        assertNull(edClaims.email());

        // The RSA key and the encryption key are left out; the other two are read.
        Map<String, VerificationKey> keys = TokenVerifier.parseJwksKeys(jwksJson());
        assertEquals(new TreeSet<>(List.of(ED_KID, ML_KID)), new TreeSet<>(keys.keySet()));
        assertEquals(VerificationKey.ML_DSA_44, keys.get(ML_KID).algorithm());

        // Ed25519 keys injected the 0.9 way still work.
        VerifyOptions jdkKeys = VerifyOptions.builder().keys(Map.of(ED_KID, ed.getPublic())).multiApp(true).build();
        assertEquals("usr_eu_1", verifier.verify(token("EdDSA", ED_KID, claims()), jdkKeys).sub());

        FoxLoginException notJson = assertThrows(FoxLoginException.class, () -> TokenVerifier.parseJwksKeys("nope"));
        assertEquals("jwks_fetch_failed", notJson.getCode());
    }

    @Test
    void aTokenCannotChooseItsAlgorithm() throws Exception {
        // ML-DSA-44 header naming the Ed25519 key (and the other way round).
        assertContains("algorithm of its key", refused(token("ML-DSA-44", ED_KID, claims()), options()).getMessage());
        assertContains("algorithm of its key", refused(token("EdDSA", ML_KID, claims()), options()).getMessage());

        for (String alg : List.of("none", "HS256", "RS256", "Ed448")) {
            FoxLoginException e = refused(token(alg, ED_KID, claims(), Map.of(), false), options());
            assertEquals("invalid_token", e.getCode());
            assertEquals(401, e.getStatus());
        }

        assertContains("key id", refused(token("EdDSA", null, claims()), options()).getMessage());
        assertContains("extension",
                refused(token("EdDSA", ED_KID, claims(), Map.of("crit", List.of("exp")), false), options()).getMessage());
        assertContains("extension",
                refused(token("EdDSA", ED_KID, claims(), Map.of("b64", false), false), options()).getMessage());
        assertContains("Unknown key id", refused(token("EdDSA", "nope", claims()), options()).getMessage());
        assertContains("Malformed", refused("a.b", options()).getMessage());
        assertContains("Malformed", refused(token("EdDSA", ED_KID, claims()) + "*", options()).getMessage());
    }

    @Test
    void theApplicationsAlgorithmCanBePinned() throws Exception {
        String mlToken = token("ML-DSA-44", ML_KID, claims());
        String edToken = token("EdDSA", ED_KID, claims());

        verifier.verify(mlToken, options(VerificationKey.ML_DSA_44, null));
        verifier.verify(edToken, options(VerificationKey.EDDSA, null));

        FoxLoginException downgrade = refused(edToken, options(VerificationKey.ML_DSA_44, null));
        assertEquals("invalid_token", downgrade.getCode());
        assertContains("signed with ML-DSA-44", downgrade.getMessage());
        refused(mlToken, options(VerificationKey.EDDSA, null));

        FoxLoginException bad = refused(mlToken, options("RS256", null));
        assertEquals("invalid_option", bad.getCode());
        assertEquals(0, bad.getStatus());
    }

    @Test
    void mlDsaSignaturesAndClaimsAreChecked() throws Exception {
        String token = token("ML-DSA-44", ML_KID, claims());
        String[] parts = token.split("\\.");
        byte[] sig = Base64.getUrlDecoder().decode(parts[2]);
        assertEquals(2420, sig.length);
        sig[100] ^= 1;
        assertContains("Signature", refused(parts[0] + "." + parts[1] + "." + b64(sig), options()).getMessage());
        assertContains("length", refused(parts[0] + "." + parts[1] + "." + b64(Arrays.copyOf(sig, 2419)), options()).getMessage());

        // Another payload under the same signature.
        String other = b64(MAPPER.writeValueAsBytes(claims(Map.of("sub", "usr_eu_2"))));
        refused(parts[0] + "." + other + "." + parts[2], options());

        long now = System.currentTimeMillis() / 1000;
        assertContains("expired", refused(token("ML-DSA-44", ML_KID, claims(Map.of("exp", now - 61))), options()).getMessage());
        verifier.verify(token("ML-DSA-44", ML_KID, claims(Map.of("exp", now - 30))), options()); // leeway
        assertContains("not valid yet", refused(token("ML-DSA-44", ML_KID, claims(Map.of("nbf", now + 120))), options()).getMessage());
        verifier.verify(token("ML-DSA-44", ML_KID, claims(Map.of("nbf", now + 30))), options()); // leeway
        assertContains("issuer",
                refused(token("ML-DSA-44", ML_KID, claims(Map.of("iss", "https://evil.example"))), options()).getMessage());
        assertContains("subject", refused(token("ML-DSA-44", ML_KID, claims(Map.of("sub", ""))), options()).getMessage());
        assertContains("subject", refused(token("EdDSA", ED_KID, claims(Map.of("sub", ""))), options()).getMessage());
        assertEquals("wrong_application", refused(token("ML-DSA-44", ML_KID, claims()), options(null, "app_2")).getCode());
    }

    @Test
    void theRfc9964ExampleVerifies() throws Exception {
        JsonNode root;
        try (InputStream in = getClass().getResourceAsStream("/fixtures/rfc9964-ml-dsa-44.json")) {
            root = MAPPER.readTree(in);
        }
        Map<String, VerificationKey> keys = TokenVerifier.parseJwksKeys(
                MAPPER.writeValueAsString(Map.of("keys", List.of(root.get("jwk")))));
        assertEquals(1, keys.size());
        VerificationKey key = keys.values().iterator().next();
        assertEquals(VerificationKey.ML_DSA_44, key.algorithm());
        HexFormat hex = HexFormat.of();
        assertArrayEquals(hex.parseHex(root.get("raw_public_key").asText()), key.publicKey());

        String[] jws = root.get("jws").asText().split("\\.");
        byte[] input = (jws[0] + "." + jws[1]).getBytes(StandardCharsets.US_ASCII);
        assertArrayEquals(hex.parseHex(root.get("raw_to_be_signed").asText()), input);
        byte[] signature = Base64.getUrlDecoder().decode(jws[2]);
        assertArrayEquals(hex.parseHex(root.get("raw_signature").asText()), signature);

        assertTrue(TokenVerifier.verifyMlDsa44(key.publicKey(), input, signature));
        input[input.length - 1] ^= 1;
        assertFalse(TokenVerifier.verifyMlDsa44(key.publicKey(), input, signature));

        // The example key is the one of the all-zero seed: the test signer derives keys the same way.
        MLDSAPrivateKeyParameters fromSeed = new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_44,
                hex.parseHex(root.get("priv").asText()));
        assertArrayEquals(key.publicKey(), fromSeed.getPublicKey());
    }

    @Test
    void theJwksIsFetchedWithBothKeyTypesAndAnUnknownKidRefetchesAtMostEvery30Seconds() throws Exception {
        String jwks = jwksJson();
        try (TestHttpServer server = new TestHttpServer(Map.of(
                "/.well-known/jwks.json", call -> TestHttpServer.Response.json(200, jwks)))) {
            String url = server.baseUrl() + "/.well-known/jwks.json";
            VerifyOptions opts = VerifyOptions.builder().jwksUrl(url).multiApp(true).build();

            verifier.verify(token("ML-DSA-44", ML_KID, claims()), opts);
            verifier.verify(token("EdDSA", ED_KID, claims()), opts);
            assertEquals(1, server.countCallsTo("/.well-known/jwks.json"));

            // A made-up kid right after a fetch does not fetch again.
            String rotated = token("EdDSA", "rotated", claims());
            Executable verifyRotated = () -> verifier.verify(rotated, opts);
            assertThrows(FoxLoginException.class, verifyRotated);
            assertEquals(1, server.countCallsTo("/.well-known/jwks.json"));

            // 31 s later it does, once.
            verifier.ageCache(url, 31_000);
            assertThrows(FoxLoginException.class, verifyRotated);
            assertEquals(2, server.countCallsTo("/.well-known/jwks.json"));
            assertThrows(FoxLoginException.class, verifyRotated);
            assertEquals(2, server.countCallsTo("/.well-known/jwks.json"));

            // After an hour the whole set is fetched again.
            verifier.ageCache(url, 3_600_000);
            verifier.verify(token("EdDSA", ED_KID, claims()), opts);
            assertEquals(3, server.countCallsTo("/.well-known/jwks.json"));

            // A failing endpoint is reported, not a crash.
            FoxLoginException down = assertThrows(FoxLoginException.class, () -> verifier.verify(token("EdDSA", ED_KID, claims()),
                    VerifyOptions.builder().jwksUrl(server.baseUrl() + "/missing.json").build()));
            assertEquals("jwks_fetch_failed", down.getCode());
            assertEquals(404, down.getStatus());
        }
    }

    @Test
    void requireFreshAuthChecksAuthTimeAndTheSecondFactor() {
        long now = System.currentTimeMillis() / 1000;
        SessionClaims fresh = withFacts(now - 60, true, now - 60);
        FreshAuthOptions all = FreshAuthOptions.builder().maxAge(Duration.ofMinutes(5)).mfa(true)
                .mfaMaxAge(Duration.ofMinutes(5)).build();
        TokenVerifier.requireFreshAuth(fresh, all);

        FreshAuthOptions maxAge = FreshAuthOptions.builder().maxAge(Duration.ofMinutes(5)).build();
        FoxLoginException stale = assertThrows(FoxLoginException.class,
                () -> TokenVerifier.requireFreshAuth(withFacts(now - 600, true, now - 60), maxAge));
        assertEquals(403, stale.getStatus());
        assertEquals("step_up_required", stale.getCode());
        assertEquals("password", stale.getDetails().get("factor"));
        assertEquals("password", assertThrows(FoxLoginException.class,
                () -> TokenVerifier.requireFreshAuth(withFacts(null, true, now - 60), maxAge)).getDetails().get("factor"));
        assertEquals("mfa", assertThrows(FoxLoginException.class, () -> TokenVerifier.requireFreshAuth(
                withFacts(now - 60, false, null), FreshAuthOptions.builder().mfa(true).build())).getDetails().get("factor"));
        assertEquals("mfa", assertThrows(FoxLoginException.class, () -> TokenVerifier.requireFreshAuth(
                withFacts(now - 60, true, now - 900), FreshAuthOptions.builder().mfaMaxAge(Duration.ofMinutes(5)).build()))
                .getDetails().get("factor"));
        TokenVerifier.requireFreshAuth(withFacts(null, false, null), FreshAuthOptions.builder().build());
    }

    private static SessionClaims withFacts(Long authTime, boolean mfa, Long mfaTime) {
        return new SessionClaims(TokenVerifier.ISSUER, "u", "EU", "app_1", "ses_1", Map.of(), 0, 0,
                List.of("pwd"), authTime, mfa, mfaTime, null, null);
    }
}
