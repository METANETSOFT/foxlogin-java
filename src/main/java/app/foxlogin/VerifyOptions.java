package app.foxlogin;

import java.security.PublicKey;
import java.util.Map;

/** Options for {@link TokenVerifier#verify}. */
public final class VerifyOptions {

    private final String jwksUrl;
    private final String applicationId;
    private final boolean multiApp;
    private final Map<String, PublicKey> keys;
    private final Map<String, VerificationKey> verificationKeys;
    private final String algorithm;
    private final String issuer;
    private final String discoveryUrl;
    private final java.util.List<String> allowedHosts;

    private VerifyOptions(Builder b) {
        this.issuer = b.issuer;
        this.discoveryUrl = b.discoveryUrl;
        this.allowedHosts = b.allowedHosts;
        this.jwksUrl = b.jwksUrl;
        this.applicationId = b.applicationId;
        this.multiApp = b.multiApp;
        this.keys = b.keys;
        this.verificationKeys = b.verificationKeys;
        this.algorithm = b.algorithm;
    }

    /** Default {@code https://api.foxlogin.app/.well-known/jwks.json}. */
    public String jwksUrl() {
        return jwksUrl;
    }

    /**
     * Required by default (fox-operations#3960): every application in a region signs with the
     * same region key, so a valid signature alone never says which application issued a token.
     * The token's audience ({@code aud}, falling back to the legacy {@code app} claim) must equal
     * this, or verification fails with {@code wrong_application}. Leave this {@code null} and set
     * {@link #multiApp()} instead for a backend that deliberately serves more than one of your own
     * applications and compares the audience itself. Without either, {@link TokenVerifier#verify}
     * throws {@code missing_application_id}.
     */
    public String applicationId() {
        return applicationId;
    }

    /**
     * Explicitly opts out of the {@link #applicationId()} requirement, for a backend that serves
     * more than one of its own applications and checks the audience itself. Verification still
     * runs and returns claims; comparing the audience is the caller's responsibility.
     */
    public boolean multiApp() {
        return multiApp;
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

    /**
     * The issuer tokens must carry. {@code null}: the discovery document's {@code issuer}, or
     * {@code https://api.foxlogin.app} when the keys are not taken from the document.
     */
    public String issuer() {
        return issuer;
    }

    /**
     * Where the discovery document is read from (its {@code jwks_uris} are the key sets, its
     * {@code issuer} the expected issuer). Default: the {@code FOXLOGIN_BASE_URL} environment
     * variable when set, else {@code https://api.foxlogin.app}. Not used
     * with {@link #jwksUrl()} or injected keys.
     */
    public String discoveryUrl() {
        return discoveryUrl;
    }

    /** Hosts the discovery document may name besides {@code foxlogin.app} (self-hosting, tests). */
    public java.util.List<String> allowedHosts() {
        return allowedHosts;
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
        private boolean multiApp;
        private Map<String, PublicKey> keys;
        private Map<String, VerificationKey> verificationKeys;
        private String algorithm;
        private String issuer;
        private String discoveryUrl;
        private java.util.List<String> allowedHosts;

        /** Overrides the expected issuer (default: the discovery document's). */
        public Builder issuer(String issuer) {
            this.issuer = issuer;
            return this;
        }

        /** Where to read the discovery document from (a host, or the document's full URL). */
        public Builder discoveryUrl(String discoveryUrl) {
            this.discoveryUrl = discoveryUrl;
            return this;
        }

        /** Hosts the discovery document may name besides {@code foxlogin.app}, e.g. {@code "http://localhost"}. */
        public Builder allowedHosts(java.util.List<String> allowedHosts) {
            this.allowedHosts = allowedHosts;
            return this;
        }

        /** One key set instead of the discovery document's {@code jwks_uris} (no discovery then). */
        public Builder jwksUrl(String jwksUrl) {
            this.jwksUrl = jwksUrl;
            return this;
        }

        public Builder applicationId(String applicationId) {
            this.applicationId = applicationId;
            return this;
        }

        /** Explicitly opts out of the required {@code applicationId} check; see {@link VerifyOptions#multiApp()}. */
        public Builder multiApp(boolean multiApp) {
            this.multiApp = multiApp;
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
