package app.foxlogin;

import java.util.Arrays;

/**
 * A public key that verifies Fox Login session tokens, with the algorithm it was published for:
 * {@link #EDDSA} (Ed25519, 32-byte key) or {@link #ML_DSA_44} (FIPS 204, 1312-byte key). A token
 * is only checked with a key of its own {@code alg}. Read them from a key set with
 * {@link TokenVerifier#parseJwksKeys(String)}, or pass them to
 * {@link VerifyOptions.Builder#verificationKeys(java.util.Map)}.
 */
public final class VerificationKey {

    /** The {@code alg} of Ed25519 tokens. */
    public static final String EDDSA = "EdDSA";

    /** The {@code alg} of ML-DSA-44 tokens (RFC 9964). */
    public static final String ML_DSA_44 = "ML-DSA-44";

    static final int ED25519_PUBLIC_KEY_LENGTH = 32;
    static final int ML_DSA_44_PUBLIC_KEY_LENGTH = 1312;

    private final String algorithm;
    private final byte[] publicKey;

    private VerificationKey(String algorithm, byte[] publicKey) {
        this.algorithm = algorithm;
        this.publicKey = publicKey.clone();
    }

    /** An Ed25519 key from its 32 raw bytes (the JWK {@code x}). */
    public static VerificationKey ed25519(byte[] rawPublicKey) {
        if (rawPublicKey == null || rawPublicKey.length != ED25519_PUBLIC_KEY_LENGTH) {
            throw new IllegalArgumentException("An Ed25519 public key has 32 bytes.");
        }
        return new VerificationKey(EDDSA, rawPublicKey);
    }

    /** An ML-DSA-44 key from its 1312-byte encoding (the JWK {@code pub}). */
    public static VerificationKey mlDsa44(byte[] encodedPublicKey) {
        if (encodedPublicKey == null || encodedPublicKey.length != ML_DSA_44_PUBLIC_KEY_LENGTH) {
            throw new IllegalArgumentException("An ML-DSA-44 public key has 1312 bytes.");
        }
        return new VerificationKey(ML_DSA_44, encodedPublicKey);
    }

    /** {@link #EDDSA} or {@link #ML_DSA_44}. */
    public String algorithm() {
        return algorithm;
    }

    /** The raw public key bytes (a copy). */
    public byte[] publicKey() {
        return publicKey.clone();
    }

    byte[] rawPublicKey() {
        return publicKey;
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof VerificationKey k && algorithm.equals(k.algorithm) && Arrays.equals(publicKey, k.publicKey);
    }

    @Override
    public int hashCode() {
        return 31 * algorithm.hashCode() + Arrays.hashCode(publicKey);
    }

    @Override
    public String toString() {
        return "VerificationKey{" + algorithm + ", " + publicKey.length + " bytes}";
    }
}
