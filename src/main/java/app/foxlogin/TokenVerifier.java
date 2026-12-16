package app.foxlogin;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.signers.MLDSASigner;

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
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Server-side verification of Fox Login session tokens. Mirrors the TypeScript reference SDK's
 * {@code verifyToken} ({@code server.ts}).
 *
 * <p>The key is chosen by the token's {@code kid} from the key sets the deployment's discovery
 * document lists ({@code jwks_uris}; each cached for an hour; an unknown {@code kid} refreshes the
 * document and fetches the sets again, at most every 30 seconds), and the token is refused
 * unless its {@code alg} is the algorithm that key was published with: EdDSA (Ed25519, checked
 * with the JDK) or ML-DSA-44 (FIPS 204, RFC 9964, checked with BouncyCastle) for applications
 * whose {@code token_alg} says so. A token cannot choose its own algorithm; {@code none},
 * {@code HS256}, {@code RS256} and everything else is refused before any signature is examined.
 * Then issuer, expiry and not-before (60 s leeway), subject and optionally the application are
 * checked.
 */
public final class TokenVerifier {

    /**
     * The built-in issuer: tokens must carry the discovery document's {@code issuer} (this value
     * in production), or {@link VerifyOptions#issuer()} when set.
     */
    public static final String ISSUER = Discovery.DEFAULT_ISSUER;

    private static final long CACHE_TTL_MILLIS = 60 * 60 * 1000L;
    private static final long UNKNOWN_KID_COOLDOWN_MILLIS = 30 * 1000L;
    private static final long LEEWAY_SECONDS = 60L;
    private static final int ML_DSA_44_SIGNATURE_LENGTH = 2420;

    // Fixed DER prefix for an X.509 SubjectPublicKeyInfo wrapping a raw 32-byte Ed25519 public
    // key (OID 1.3.101.112). The 32 raw key bytes are appended directly after this prefix.
    private static final byte[] ED25519_SPKI_PREFIX = HexFormat.of().parseHex("302a300506032b6570032100");

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final HttpClient httpClient;
    private final Map<String, CachedKeys> cache = new ConcurrentHashMap<>();
    /** Discovery documents by document URL and host policy. */
    private final Map<String, Discovery> discoveries = new ConcurrentHashMap<>();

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
        String pinned = opts.algorithm();
        if (pinned != null && !VerificationKey.EDDSA.equals(pinned) && !VerificationKey.ML_DSA_44.equals(pinned)) {
            throw new FoxLoginException(0, "invalid_option", "VerifyOptions.algorithm must be EdDSA or ML-DSA-44.",
                    false, null, null, Map.of("field", "algorithm"));
        }

        String[] parts = (token == null ? "" : token).split("\\.", -1);
        if (parts.length != 3) {
            throw invalidToken("Malformed token.");
        }

        JsonNode header = parseObject(parts[0], "header");
        JsonNode algNode = header.get("alg");
        String alg = algNode != null && algNode.isTextual() ? algNode.asText() : null;
        if (!VerificationKey.EDDSA.equals(alg) && !VerificationKey.ML_DSA_44.equals(alg)) {
            // Refused before any signature is examined, including alg: none.
            throw invalidToken("The token's algorithm is not accepted (EdDSA or ML-DSA-44 only).");
        }
        if (header.has("crit") || header.has("b64")) {
            throw invalidToken("The token uses an extension that is not supported.");
        }
        JsonNode kidNode = header.get("kid");
        String kid = kidNode != null && kidNode.isTextual() ? kidNode.asText() : null;
        if (kid == null || kid.isEmpty()) {
            throw invalidToken("The token has no key id.");
        }
        if (pinned != null && !pinned.equals(alg)) {
            throw invalidToken("The application's tokens are signed with " + pinned + "; this token uses " + alg + ".");
        }

        Discovery discovery = usesDiscovery(opts) ? discovery(opts) : null;
        VerificationKey key = findKey(kid, opts, discovery);
        if (!key.algorithm().equals(alg)) {
            throw invalidToken("The token's algorithm is not the algorithm of its key.");
        }

        byte[] signature = decodePart(parts[2], "signature");
        byte[] signingInput = (parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII);
        boolean verified = VerificationKey.EDDSA.equals(key.algorithm())
                ? verifyEd25519(buildEd25519PublicKey(key.rawPublicKey()), signingInput, signature)
                : verifyMlDsa44(key.rawPublicKey(), signingInput, signature);
        if (!verified) {
            throw invalidToken("Signature verification failed.");
        }

        JsonNode payload = parseObject(parts[1], "payload");
        String issuer = opts.issuer();
        if (issuer == null && discovery != null) {
            issuer = discovery.issuer();
        }
        checkRegisteredClaims(payload, issuer != null ? issuer : ISSUER);

        SessionClaims claims;
        try {
            claims = MAPPER.convertValue(payload, SessionClaims.class);
        } catch (IllegalArgumentException e) {
            throw invalidToken("Malformed claims.");
        }

        if (opts.applicationId() != null) {
            String got = claims.audienceOrApp();
            if (got == null || !opts.applicationId().equals(got)) {
                throw new FoxLoginException(401, "wrong_application",
                        "The token belongs to another application.", false, null, null, null);
            }
        } else if (!opts.multiApp()) {
            throw new FoxLoginException(401, FoxLoginErrors.MISSING_APPLICATION_ID,
                    "Pass VerifyOptions.applicationId (or multiApp(true) if this backend deliberately "
                            + "serves more than one of your applications).", false, null, null, null);
        }
        if (!claims.req().isEmpty()) {
            throw requirementsPending(claims.req());
        }
        return claims;
    }

    /**
     * {@code 403 requirements_pending}: the token is a restricted (requirements) token, issued while
     * the user still owes something (missing fields, an unverified identifier, 2FA setup). It is
     * never a signed-in session; {@code details.requirements} lists what is owed.
     */
    public static FoxLoginException requirementsPending(List<String> requirements) {
        return new FoxLoginException(403, FoxLoginErrors.REQUIREMENTS_PENDING,
                "This sign-in still has requirements to meet; the token only works for meeting them.", false, null, null,
                Map.of("requirements", List.copyOf(requirements)));
    }

    /**
     * Before a sensitive action: throws {@link FoxLoginException} with code
     * {@code step_up_required} (status 403) and {@code details.factor} {@code password} or
     * {@code mfa} unless the verified claims show a recent and strong enough authentication. Send
     * it to the client, which calls {@link FoxLoginClient#stepUp(String, String)} and sends the
     * request again with the fresh token. A token without {@code auth_time} is not fresh.
     */
    public static void requireFreshAuth(SessionClaims claims, FreshAuthOptions options) {
        if (claims == null || options == null) {
            throw new IllegalArgumentException("claims and options are required");
        }
        long now = System.currentTimeMillis() / 1000;
        if (options.maxAge() != null && !recent(claims.authTime(), options.maxAge().getSeconds(), now)) {
            throw stepUp("password", "Confirm it is you to continue.");
        }
        if (options.mfa() || options.mfaMaxAge() != null) {
            if (!claims.mfa()) {
                throw stepUp("mfa", "This action needs two-factor authentication.");
            }
            if (options.mfaMaxAge() != null && !recent(claims.mfaTime(), options.mfaMaxAge().getSeconds(), now)) {
                throw stepUp("mfa", "Confirm your two-factor code to continue.");
            }
        }
    }

    private static boolean recent(Long at, long limitSeconds, long now) {
        return at != null && at > 0 && now - at <= limitSeconds;
    }

    private static FoxLoginException stepUp(String factor, String message) {
        return new FoxLoginException(403, "step_up_required", message, false, null, null, Map.of("factor", factor));
    }

    /**
     * Parses a JSON Web Key Set into verification keys of both types, keyed by {@code kid}:
     * Ed25519 ({@code kty} {@code OKP}, {@code crv} {@code Ed25519}, {@code x}) and ML-DSA-44
     * ({@code kty} {@code AKP}, {@code alg} {@code ML-DSA-44}, {@code pub}). Keys of other types,
     * keys not for signing and malformed keys are left out.
     *
     * @throws FoxLoginException {@code jwks_fetch_failed} when the text is not a JSON object
     */
    public static Map<String, VerificationKey> parseJwksKeys(String jwksJson) {
        JsonNode root;
        try {
            root = MAPPER.readTree(jwksJson == null ? "" : jwksJson);
        } catch (IOException e) {
            throw new FoxLoginException(0, "jwks_fetch_failed", "The JSON Web Key Set is not valid JSON.");
        }
        if (root == null || !root.isObject()) {
            throw new FoxLoginException(0, "jwks_fetch_failed", "The JSON Web Key Set is not valid JSON.");
        }
        Map<String, VerificationKey> result = new LinkedHashMap<>();
        JsonNode keys = root.get("keys");
        if (keys == null || !keys.isArray()) {
            return result;
        }
        for (JsonNode jwk : keys) {
            String kid = text(jwk, "kid");
            String use = text(jwk, "use");
            if (kid == null || kid.isEmpty() || (jwk.has("use") && !"sig".equals(use))) {
                continue;
            }
            String kty = text(jwk, "kty");
            String alg = text(jwk, "alg");
            try {
                if ("OKP".equals(kty) && "Ed25519".equals(text(jwk, "crv"))
                        && (!jwk.has("alg") || VerificationKey.EDDSA.equals(alg) || "Ed25519".equals(alg))) {
                    String x = text(jwk, "x");
                    if (x != null && isBase64Url(x)) {
                        result.put(kid, VerificationKey.ed25519(Base64.getUrlDecoder().decode(x)));
                    }
                } else if ("AKP".equals(kty) && VerificationKey.ML_DSA_44.equals(alg)) {
                    String pub = text(jwk, "pub");
                    if (pub != null && isBase64Url(pub)) {
                        result.put(kid, VerificationKey.mlDsa44(Base64.getUrlDecoder().decode(pub)));
                    }
                }
            } catch (IllegalArgumentException e) {
                // A malformed key is left out; a token naming it is refused as an unknown key.
            }
        }
        return result;
    }

    private static String text(JsonNode node, String field) {
        JsonNode v = node.get(field);
        return v != null && v.isTextual() ? v.asText() : null;
    }

    /** Forgets the cached key sets. */
    public void clearCache() {
        cache.clear();
    }

    /** Makes the cached key set of {@code jwksUrl} older. For tests of the refetch cooldown. */
    void ageCache(String jwksUrl, long millis) {
        cache.computeIfPresent(jwksUrl, (url, c) -> new CachedKeys(c.keys(), c.fetchedAtMillis() - millis));
    }

    private static boolean usesDiscovery(VerifyOptions opts) {
        return opts.verificationKeys() == null && opts.keys() == null && opts.jwksUrl() == null;
    }

    /** The discovery engine for these options (one per document URL and allowed hosts). */
    Discovery discovery(VerifyOptions opts) {
        // Explicit discoveryUrl wins; then FOXLOGIN_BASE_URL; then the built-in host.
        String base = opts.discoveryUrl() != null ? opts.discoveryUrl() : Discovery.envBaseUrl();
        String url = Discovery.documentUrl(base != null ? base : ISSUER);
        List<String> allowed = opts.allowedHosts() != null ? opts.allowedHosts() : List.of();
        return discoveries.computeIfAbsent(url + " " + allowed, k -> new Discovery(url, httpClient, MAPPER,
                new HostPolicy(allowed, base != null ? List.of(base) : List.of()), null,
                BuiltinOperations.MANAGEMENT, ISSUER));
    }

    /**
     * The key {@code kid} from the discovery document's key sets ({@code jwks_uris}; built-in: the
     * Management API's). A set that is cached and fresh is not fetched again; an unknown kid
     * refreshes the document (a region added later is found) and fetches the sets again, at most
     * every 30 seconds each. One set failing does not fail verification while another answered.
     */
    private VerificationKey keyFromDocument(String kid, Discovery discovery) {
        List<String> urls = discovery.jwksUris();
        if (urls == null) {
            String doc = discovery.documentUrl();
            String base = doc.endsWith(Discovery.PATH) ? doc.substring(0, doc.length() - Discovery.PATH.length()) : ISSUER;
            urls = List.of(base + "/.well-known/jwks.json");
        }
        long now = System.currentTimeMillis();
        boolean fetchable = false;
        boolean seen = false;
        for (String url : urls) {
            CachedKeys cached = cache.get(url);
            if (cached != null && now - cached.fetchedAtMillis() < CACHE_TTL_MILLIS) {
                seen = true;
                VerificationKey known = cached.keys().get(kid);
                if (known != null) {
                    return known;
                }
            }
            if (cached == null || now - cached.fetchedAtMillis() >= UNKNOWN_KID_COOLDOWN_MILLIS) {
                fetchable = true;
            }
        }
        if (!fetchable) {
            throw invalidToken("Unknown key id.");
        }
        if (seen) {
            // The kid is in none of the sets we know: the deployment may have a new region.
            discovery.refreshSoon();
            List<String> refreshed = discovery.jwksUris();
            if (refreshed != null) {
                urls = refreshed;
            }
        }
        FoxLoginException failure = null;
        boolean answered = false;
        VerificationKey found = null;
        for (String url : urls) {
            CachedKeys cached = cache.get(url);
            Map<String, VerificationKey> keys;
            if (cached != null && System.currentTimeMillis() - cached.fetchedAtMillis() < UNKNOWN_KID_COOLDOWN_MILLIS) {
                keys = cached.keys();
            } else {
                try {
                    keys = fetchJwks(url);
                } catch (FoxLoginException e) {
                    failure = e;
                    continue;
                }
                cache.put(url, new CachedKeys(keys, System.currentTimeMillis()));
            }
            answered = true;
            if (found == null) {
                found = keys.get(kid);
            }
        }
        if (found != null) {
            return found;
        }
        if (!answered && failure != null) {
            throw failure;
        }
        throw invalidToken("Unknown key id.");
    }

    private VerificationKey findKey(String kid, VerifyOptions opts, Discovery discovery) {
        if (discovery != null) {
            return keyFromDocument(kid, discovery);
        }
        if (opts.verificationKeys() != null || opts.keys() != null) {
            if (opts.verificationKeys() != null && opts.verificationKeys().get(kid) != null) {
                return opts.verificationKeys().get(kid);
            }
            if (opts.keys() != null && opts.keys().get(kid) != null) {
                return VerificationKey.ed25519(rawEd25519(opts.keys().get(kid)));
            }
            throw invalidToken("Unknown key id.");
        }

        String url = opts.jwksUrl();
        long now = System.currentTimeMillis();
        CachedKeys cached = cache.get(url);
        if (cached != null && now - cached.fetchedAtMillis() < CACHE_TTL_MILLIS) {
            VerificationKey known = cached.keys().get(kid);
            if (known != null) {
                return known;
            }
            // An unknown kid fetches the key set again, but not more often than every 30 seconds:
            // tokens with made-up key ids must not make us hammer the JWKS endpoint.
            if (now - cached.fetchedAtMillis() < UNKNOWN_KID_COOLDOWN_MILLIS) {
                throw invalidToken("Unknown key id.");
            }
        }
        Map<String, VerificationKey> fetched = fetchJwks(url);
        cache.put(url, new CachedKeys(fetched, System.currentTimeMillis()));
        VerificationKey key = fetched.get(kid);
        if (key == null) {
            throw invalidToken("Unknown key id.");
        }
        return key;
    }

    private Map<String, VerificationKey> fetchJwks(String url) {
        HttpResponse<String> response;
        try {
            HttpRequest request = HttpRequest.newBuilder(URI.create(url)).GET().build();
            response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
        } catch (IOException | InterruptedException e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            throw new FoxLoginException(0, "jwks_fetch_failed", "Could not fetch the JSON Web Key Set: " + e.getMessage(),
                    true, null, null, null);
        }
        int status = response.statusCode();
        if (status != 200) {
            throw new FoxLoginException(status, "jwks_fetch_failed", "The JWKS endpoint returned HTTP " + status + ".",
                    status >= 500, null, null, null);
        }
        return Collections.unmodifiableMap(parseJwksKeys(response.body()));
    }

    private static void checkRegisteredClaims(JsonNode payload, String issuer) {
        long now = System.currentTimeMillis() / 1000;
        if (!issuer.equals(text(payload, "iss"))) {
            throw invalidToken("Unexpected issuer.");
        }
        JsonNode exp = payload.get("exp");
        if (exp == null || !exp.isIntegralNumber()) {
            throw invalidToken("The token has no expiry.");
        }
        if (now - LEEWAY_SECONDS >= exp.asLong()) {
            throw invalidToken("Token has expired.");
        }
        if (payload.has("nbf")) {
            JsonNode nbf = payload.get("nbf");
            if (!nbf.isIntegralNumber() || nbf.asLong() - LEEWAY_SECONDS > now) {
                throw invalidToken("The token is not valid yet.");
            }
        }
        String sub = text(payload, "sub");
        if (sub == null || sub.isEmpty()) {
            throw invalidToken("The token has no subject.");
        }
    }

    private static JsonNode parseObject(String part, String what) {
        byte[] bytes = decodePart(part, what);
        JsonNode node;
        try {
            node = MAPPER.readTree(bytes);
        } catch (IOException e) {
            throw invalidToken("Malformed token " + what + ".");
        }
        if (node == null || !node.isObject()) {
            throw invalidToken("Malformed token " + what + ".");
        }
        return node;
    }

    private static boolean isBase64Url(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            boolean ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
            if (!ok) {
                return false;
            }
        }
        return true;
    }

    private static byte[] decodePart(String part, String what) {
        if (part.isEmpty() || !isBase64Url(part)) {
            throw invalidToken("Malformed token " + what + ".");
        }
        try {
            return Base64.getUrlDecoder().decode(part);
        } catch (IllegalArgumentException e) {
            throw invalidToken("Malformed token " + what + ".");
        }
    }

    /** The raw 32 bytes of a JDK Ed25519 key (the end of its X.509 encoding). */
    private static byte[] rawEd25519(PublicKey key) {
        byte[] der = key.getEncoded();
        if (der == null || der.length != ED25519_SPKI_PREFIX.length + 32
                || !Arrays.equals(Arrays.copyOf(der, ED25519_SPKI_PREFIX.length), ED25519_SPKI_PREFIX)) {
            throw invalidToken("The injected key is not an Ed25519 key.");
        }
        return Arrays.copyOfRange(der, ED25519_SPKI_PREFIX.length, der.length);
    }

    /**
     * Builds an Ed25519 {@link PublicKey} from a JWK {@code x} (base64url-encoded raw 32-byte
     * public key) by wrapping it in an X.509 SubjectPublicKeyInfo DER structure and handing it to
     * {@code KeyFactory.getInstance("Ed25519")}.
     */
    static PublicKey buildEd25519PublicKey(String xBase64Url) {
        return buildEd25519PublicKey(Base64.getUrlDecoder().decode(xBase64Url));
    }

    private static PublicKey buildEd25519PublicKey(byte[] raw) {
        byte[] der = new byte[ED25519_SPKI_PREFIX.length + raw.length];
        System.arraycopy(ED25519_SPKI_PREFIX, 0, der, 0, ED25519_SPKI_PREFIX.length);
        System.arraycopy(raw, 0, der, ED25519_SPKI_PREFIX.length, raw.length);
        try {
            KeyFactory keyFactory = KeyFactory.getInstance("Ed25519");
            return keyFactory.generatePublic(new X509EncodedKeySpec(der));
        } catch (NoSuchAlgorithmException | InvalidKeySpecException e) {
            throw invalidToken("The Ed25519 key is malformed.");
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

    /** RFC 9964: pure ML-DSA-44 with an empty context over {@code base64url(header).base64url(payload)}. */
    static boolean verifyMlDsa44(byte[] encodedPublicKey, byte[] signingInput, byte[] signature) {
        if (encodedPublicKey.length != VerificationKey.ML_DSA_44_PUBLIC_KEY_LENGTH) {
            throw invalidToken("The ML-DSA-44 key has the wrong length.");
        }
        if (signature.length != ML_DSA_44_SIGNATURE_LENGTH) {
            throw invalidToken("The signature has the wrong length.");
        }
        MLDSAPublicKeyParameters publicKey;
        try {
            publicKey = new MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_44, encodedPublicKey);
        } catch (RuntimeException e) {
            throw invalidToken("The ML-DSA-44 key is malformed.");
        }
        MLDSASigner verifier = new MLDSASigner();
        verifier.init(false, publicKey);
        verifier.update(signingInput, 0, signingInput.length);
        return verifier.verifySignature(signature);
    }

    private static FoxLoginException invalidToken(String message) {
        return new FoxLoginException(401, "invalid_token", message, false, null, null, null);
    }

    private record CachedKeys(Map<String, VerificationKey> keys, long fetchedAtMillis) {
    }
}
