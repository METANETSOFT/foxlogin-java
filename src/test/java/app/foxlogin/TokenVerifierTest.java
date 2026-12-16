package app.foxlogin;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class TokenVerifierTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static String b64url(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static String b64url(String s) {
        return b64url(s.getBytes(StandardCharsets.UTF_8));
    }

    private static KeyPair generateEd25519() throws NoSuchAlgorithmException {
        return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
    }

    /** Builds a compact JWS: base64url(header).base64url(payload).base64url(signature). */
    private static String sign(PrivateKey privateKey, Map<String, Object> header, Map<String, Object> payload)
            throws Exception {
        String headerJson = MAPPER.writeValueAsString(header);
        String payloadJson = MAPPER.writeValueAsString(payload);
        String signingInput = b64url(headerJson) + "." + b64url(payloadJson);
        Signature sig = Signature.getInstance("Ed25519");
        sig.initSign(privateKey);
        sig.update(signingInput.getBytes(StandardCharsets.US_ASCII));
        byte[] signature = sig.sign();
        return signingInput + "." + b64url(signature);
    }

    private static String rawPublicKeyBase64Url(PublicKey publicKey) {
        // java.security.interfaces.EdECPublicKey exposes the raw point; the simplest portable
        // way to get the raw 32 bytes back out is to strip the fixed 12-byte X.509 SPKI prefix
        // that TokenVerifier itself adds when rebuilding the key, since getEncoded() returns
        // exactly that DER form for a JDK Ed25519 PublicKey.
        byte[] encoded = publicKey.getEncoded();
        byte[] raw = new byte[32];
        System.arraycopy(encoded, encoded.length - 32, raw, 0, 32);
        return b64url(raw);
    }

    private static Map<String, Object> claims(String app, String iss, long now) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("iss", iss);
        payload.put("sub", "usr_eu_1");
        payload.put("rgn", "EU");
        payload.put("app", app);
        payload.put("sid", "ses_1");
        payload.put("labels", Map.of());
        payload.put("iat", now);
        payload.put("exp", now + 600);
        return payload;
    }

    @Test
    void verifyTokenAcceptsEdDsaAndRejectsOthers() throws Exception {
        KeyPair keyPair = generateEd25519();
        String kid = "eu-v1";
        PublicKey publicKey = TokenVerifier.buildEd25519PublicKey(rawPublicKeyBase64Url(keyPair.getPublic()));

        long now = System.currentTimeMillis() / 1000;
        Map<String, Object> header = Map.of("alg", "EdDSA", "kid", kid);
        String token = sign(keyPair.getPrivate(), header, claims("app_1", "https://api.foxlogin.app", now));

        TokenVerifier verifier = new TokenVerifier();
        VerifyOptions opts = VerifyOptions.builder().keys(Map.of(kid, publicKey)).multiApp(true).build();

        SessionClaims claims = verifier.verify(token, opts);
        assertEquals("usr_eu_1", claims.sub());
        assertEquals("app_1", claims.app());

        // wrong application id
        VerifyOptions wrongApp = VerifyOptions.builder().keys(Map.of(kid, publicKey)).applicationId("app_other").build();
        FoxLoginException e1 = assertThrows(FoxLoginException.class, () -> verifier.verify(token, wrongApp));
        assertEquals("wrong_application", e1.getCode());

        // wrong issuer
        String wrongIssuerToken = sign(keyPair.getPrivate(), header, claims("app_1", "https://evil.example", now));
        FoxLoginException e2 = assertThrows(FoxLoginException.class, () -> verifier.verify(wrongIssuerToken, opts));
        assertEquals("invalid_token", e2.getCode());

        // alg: none, empty signature segment -> rejected before any signature check
        String headerNone = b64url(MAPPER.writeValueAsString(Map.of("alg", "none", "kid", kid)));
        String payloadNone = b64url(MAPPER.writeValueAsString(
                Map.of("sub", "x", "iss", "https://api.foxlogin.app", "exp", now + 600)));
        String noneToken = headerNone + "." + payloadNone + ".";
        FoxLoginException e3 = assertThrows(FoxLoginException.class, () -> verifier.verify(noneToken, opts));
        assertEquals("invalid_token", e3.getCode());
    }

    @Test
    void verifyTokenFetchesJwksOverHttpCachesAndRefetchesOnUnknownKid() throws Exception {
        KeyPair keyPairV1 = generateEd25519();
        KeyPair keyPairV2 = generateEd25519();
        String kidV1 = "kid-v1";
        String kidV2 = "kid-v2";

        AtomicInteger requestCount = new AtomicInteger();
        // The server starts out only knowing about kid-v1; after the first request it "rotates"
        // to also serve kid-v2, simulating a key rotation that requires a kid-miss refetch.
        HttpServer httpServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        httpServer.createContext("/.well-known/jwks.json", exchange -> {
            int count = requestCount.incrementAndGet();
            Map<String, Object> jwkV1 = jwk(kidV1, rawPublicKeyBase64Url(keyPairV1.getPublic()));
            Map<String, Object> body;
            if (count == 1) {
                body = Map.of("keys", java.util.List.of(jwkV1));
            } else {
                Map<String, Object> jwkV2 = jwk(kidV2, rawPublicKeyBase64Url(keyPairV2.getPublic()));
                body = Map.of("keys", java.util.List.of(jwkV1, jwkV2));
            }
            byte[] out = MAPPER.writeValueAsBytes(body);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, out.length);
            exchange.getResponseBody().write(out);
            exchange.getResponseBody().close();
        });
        httpServer.start();
        try {
            String jwksUrl = "http://127.0.0.1:" + httpServer.getAddress().getPort() + "/.well-known/jwks.json";
            TokenVerifier verifier = new TokenVerifier();
            VerifyOptions opts = VerifyOptions.builder().jwksUrl(jwksUrl).multiApp(true).build();

            long now = System.currentTimeMillis() / 1000;
            String tokenV1 = sign(keyPairV1.getPrivate(), Map.of("alg", "EdDSA", "kid", kidV1),
                    claims("app_1", "https://api.foxlogin.app", now));
            SessionClaims c1 = verifier.verify(tokenV1, opts);
            assertEquals("usr_eu_1", c1.sub());
            assertEquals(1, requestCount.get());

            // kid-v2 isn't in the cached set yet -> triggers exactly one refetch, which now
            // includes it. Since 0.10.0 an unknown kid refetches at most every 30 seconds, so the
            // cached set is made 31 seconds old first.
            verifier.ageCache(jwksUrl, 31_000);
            String tokenV2 = sign(keyPairV2.getPrivate(), Map.of("alg", "EdDSA", "kid", kidV2),
                    claims("app_1", "https://api.foxlogin.app", now));
            SessionClaims c2 = verifier.verify(tokenV2, opts);
            assertEquals("usr_eu_1", c2.sub());
            assertEquals(2, requestCount.get());

            // v1 token still verifies from the (now refreshed) cache without another fetch.
            SessionClaims c1Again = verifier.verify(tokenV1, opts);
            assertEquals("usr_eu_1", c1Again.sub());
            assertEquals(2, requestCount.get());
        } finally {
            httpServer.stop(0);
        }
    }

    private static Map<String, Object> jwk(String kid, String x) {
        Map<String, Object> jwk = new LinkedHashMap<>();
        jwk.put("kid", kid);
        jwk.put("kty", "OKP");
        jwk.put("crv", "Ed25519");
        jwk.put("x", x);
        jwk.put("alg", "EdDSA");
        jwk.put("use", "sig");
        return jwk;
    }
}
