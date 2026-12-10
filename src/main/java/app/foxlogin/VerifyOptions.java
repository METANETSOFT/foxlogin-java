package app.foxlogin;

import java.security.PublicKey;
import java.util.Map;

/** Options for {@link TokenVerifier#verify}. */
public final class VerifyOptions {

    private final String jwksUrl;
    private final String applicationId;
    private final Map<String, PublicKey> keys;
    private final Map<String, VerificationKey> verificationKeys;
    private final String algorithm;

    private VerifyOptions(Builder b) {
        this.jwksUrl = b.jwksUrl;
        this.applicationId = b.applicationId;
        this.keys = b.keys;
        this.verificationKeys = b.verificationKeys;
        this.algorithm = b.algorithm;
    }

    /** Default {@code https://api.foxlogin.app/.well-known/jwks.json}. */
    public String jwksUrl() {
        return jwksUrl;
    }

    /** When set, the token's {@code app} claim must equal this, or verification fails. */
    public String applicationId() {
        return applicationId;
    }

    /** Inject Ed25519 keys directly (tests, offline), keyed by {@code kid}. Skips any JWKS fetch. */
    public Map<String, PublicKey> keys() {
        return keys;
    }

    /**
     * Inject keys of both algorithms directly (tests, offline), keyed by {@code kid}, e.g. from
     * {@link TokenVerifier#parseJwksKeys(String)}. Skips any JWKS fetch.
     */
    public Map<String, VerificationKey> verificationKeys() {
        return verificationKeys;
    }

    /**
     * The application's token algorithm ({@link VerificationKey#EDDSA} or
     * {@link VerificationKey#ML_DSA_44}, from {@link Application#tokenAlg()}). When set, a token
     * signed with the other algorithm is refused, even if its key is in the key set.
     */
    public String algorithm() {
        return algorithm;
    }

    public static Builder builder() {
        return new Builder();
    }

    public static VerifyOptions none() {
        return builder().build();
    }

    /** Builder for {@link VerifyOptions}. */
    public static final class Builder {
        private String jwksUrl;
        private String applicationId;
        private Map<String, PublicKey> keys;
        private Map<String, VerificationKey> verificationKeys;
        private String algorithm;

        public Builder jwksUrl(String jwksUrl) {
            this.jwksUrl = jwksUrl;
            return this;
        }

        public Builder applicationId(String applicationId) {
            this.applicationId = applicationId;
            return this;
        }

        public Builder keys(Map<String, PublicKey> keys) {
            this.keys = keys;
            return this;
        }

        public Builder verificationKeys(Map<String, VerificationKey> verificationKeys) {
            this.verificationKeys = verificationKeys;
            return this;
        }

        public Builder algorithm(String algorithm) {
            this.algorithm = algorithm;
            return this;
        }

        public VerifyOptions build() {
            return new VerifyOptions(this);
        }
    }
}
