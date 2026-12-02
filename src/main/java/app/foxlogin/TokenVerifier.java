package app.foxlogin;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Server-side verification of Fox Login session tokens. Mirrors the TypeScript reference SDK's
 * {@code verifyToken} ({@code server.ts}).
 *
 * <p>Hand-rolled JWS compact serialization parsing and EdDSA (Ed25519) signature verification
 * using only the JDK ({@code KeyFactory}/{@code Signature} "Ed25519", available since Java 15) —
 * no JWT library. Only {@code alg: "EdDSA"} is accepted; every other algorithm, including
 * {@code "none"}, is rejected before any signature is ever examined.
 */
public final class TokenVerifier {

    /** The only issuer Fox Login tokens are accepted from. */
    public static final String ISSUER = "https://api.foxlogin.app";

    private static final String DEFAULT_JWKS_URL = ISSUER + "/.well-known/jwks.json";
    private static final long CACHE_TTL_MILLIS = 60 * 60 * 1000L;
    private static final long EXP_LEEWAY_SECONDS = 60L;

    // Fixed DER prefix for an X.509 SubjectPublicKeyInfo wrapping a raw 32-byte Ed25519 public
    // key (OID 1.3.101.112). The 32 raw key bytes are appended directly after this prefix.
    private static final byte[] ED25519_SPKI_PREFIX = HexFormat.of().parseHex("302a300506032b6570032100");

    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient httpClient;
    private final Map<String, CachedKeys> cache = new ConcurrentHashMap<>();

    public TokenVerifier() {
        this(HttpClient.newHttpClient());
    }

    public TokenVerifier(HttpClient httpClient) {
        this.httpClient = httpClient;
    }

    public SessionClaims verify(String token) {
        return verify(token, VerifyOptions.none());
    }

    public SessionClaims verify(String token, VerifyOptions options) {
        VerifyOptions opts = options != null ? options : VerifyOptions.none();
        try {
            if (token == null) {
                throw invalidToken("Token is null");
            }
            String[] parts = token.split("\\.", -1);
            if (parts.length != 3) {
                throw invalidToken("Malformed token: expected header.payload.signature");
            }

            Map<String, Object> header = readJsonMap(base64UrlDecode(parts[0]));
            Map<String, Object> payload = readJsonMap(base64UrlDecode(parts[1]));

            Object alg = header.get("alg");
            if (!"EdDSA".equals(alg)) {
                // Reject before ever attempting to verify a signature, including alg: none.
                throw invalidToken("Unsupported algorithm: " + alg);
            }
            String kid = header.get("kid") instanceof String s ? s : null;

            byte[] signature = parts[2].isEmpty() ? new byte[0] : base64UrlDecode(parts[2]);
            if (signature.length == 0) {
                throw invalidToken("Missing signature");
            }

            Map<String, PublicKey> keys = resolveKeys(opts, kid);
            PublicKey publicKey = kid != null ? keys.get(kid) : null;
            if (publicKey == null && kid == null && keys.size() == 1) {
                publicKey = keys.values().iterator().next();
            }
            if (publicKey == null) {
                throw invalidToken("Unknown key id: " + kid);
            }

            byte[] signingInput = (parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII);
            if (!verifyEd25519(publicKey, signingInput, signature)) {
                throw invalidToken("Invalid signature");
            }

            String iss = payload.get("iss") instanceof String s ? s : null;
            if (!ISSUER.equals(iss)) {
                throw invalidToken("Wrong issuer: " + iss);
            }

            long exp = toLong(payload.get("exp"));
            long now = System.currentTimeMillis() / 1000;
            if (now > exp + EXP_LEEWAY_SECONDS) {
                throw invalidToken("Token expired");
            }

            SessionClaims claims = mapper.convertValue(payload, SessionClaims.class);

            if (opts.applicationId() != null && !opts.applicationId().equals(claims.app())) {
                throw new FoxLoginException(401, "wrong_application",
                        "The token belongs to another application.", false, null, null, null);
            }

            return claims;
        } catch (FoxLoginException e) {
            throw e;
        } catch (Exception e) {
            throw invalidToken(e.getMessage() != null ? e.getMessage() : "Invalid token");
        }
    }

    private Map<String, Object> readJsonMap(byte[] json) throws IOException {
        return mapper.readValue(json, new com.fasterxml.jackson.core.type.TypeReference<Map<String, Object>>() {
        });
    }

    private static long toLong(Object n) {
        if (n instanceof Number num) {
            return num.longValue();
        }
        throw invalidToken("Missing or invalid numeric claim");
    }

    private Map<String, PublicKey> resolveKeys(VerifyOptions opts, String kid) {
        if (opts.keys() != null && !opts.keys().isEmpty()) {
            return opts.keys();
        }
        String url = opts.jwksUrl() != null ? opts.jwksUrl() : DEFAULT_JWKS_URL;
        long now = System.currentTimeMillis();
        CachedKeys cached = cache.get(url);
        if (cached != null && now - cached.fetchedAtMillis() < CACHE_TTL_MILLIS) {
            if (kid == null || cached.keys().containsKey(kid)) {
                return cached.keys();
            }
            // kid miss: refetch once before failing
        }
        Map<String, PublicKey> fetched = fetchJwks(url);
        cache.put(url, new CachedKeys(fetched, now));
        return fetched;
    }

    private Map<String, PublicKey> fetchJwks(String url) {
        try {
            HttpRequest request = HttpRequest.newBuilder(URI.create(url)).GET().build();
            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() != 200) {
                throw invalidToken("Failed to fetch JWKS: HTTP " + response.statusCode());
            }
            JwkSet set = mapper.readValue(response.body(), JwkSet.class);
            Map<String, PublicKey> map = new LinkedHashMap<>();
            if (set.keys() != null) {
                for (Jwk jwk : set.keys()) {
                    if (jwk.kid() != null && jwk.x() != null) {
                        map.put(jwk.kid(), buildEd25519PublicKey(jwk.x()));
                    }
                }
            }
            return map;
        } catch (FoxLoginException e) {
            throw e;
        } catch (IOException | InterruptedException e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            throw invalidToken("Could not fetch JWKS from " + url + ": " + e.getMessage());
        }
    }

    /**
     * Builds an Ed25519 {@link PublicKey} from a JWK {@code x} (base64url-encoded raw 32-byte
     * public key) by wrapping it in an X.509 SubjectPublicKeyInfo DER structure and handing it to
     * {@code KeyFactory.getInstance("Ed25519")}.
     */
    static PublicKey buildEd25519PublicKey(String xBase64Url) {
        byte[] raw = base64UrlDecode(xBase64Url);
        byte[] der = new byte[ED25519_SPKI_PREFIX.length + raw.length];
        System.arraycopy(ED25519_SPKI_PREFIX, 0, der, 0, ED25519_SPKI_PREFIX.length);
        System.arraycopy(raw, 0, der, ED25519_SPKI_PREFIX.length, raw.length);
        try {
            KeyFactory keyFactory = KeyFactory.getInstance("Ed25519");
            return keyFactory.generatePublic(new X509EncodedKeySpec(der));
        } catch (NoSuchAlgorithmException | InvalidKeySpecException e) {
            throw new RuntimeException("Failed to build Ed25519 public key", e);
        }
    }

    static boolean verifyEd25519(PublicKey key, byte[] signingInput, byte[] signature) {
        try {
            Signature sig = Signature.getInstance("Ed25519");
            sig.initVerify(key);
            sig.update(signingInput);
            return sig.verify(signature);
        } catch (Exception e) {
            return false;
        }
    }

    private static byte[] base64UrlDecode(String s) {
        return Base64.getUrlDecoder().decode(s);
    }

    private static FoxLoginException invalidToken(String message) {
        return new FoxLoginException(401, "invalid_token", message, false, null, null, null);
    }

    private record CachedKeys(Map<String, PublicKey> keys, long fetchedAtMillis) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    record JwkSet(List<Jwk> keys) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    record Jwk(String kid, String kty, String crv, String x, String alg, String use) {
    }
}
