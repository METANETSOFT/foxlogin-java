package app.foxlogin;

import java.security.PublicKey;
import java.util.Map;

/** Options for {@link TokenVerifier#verify}. */
public final class VerifyOptions {

    private final String jwksUrl;
    private final String applicationId;
    private final Map<String, PublicKey> keys;

    private VerifyOptions(Builder b) {
        this.jwksUrl = b.jwksUrl;
        this.applicationId = b.applicationId;
        this.keys = b.keys;
    }

    /** Default {@code https://api.foxlogin.app/.well-known/jwks.json}. */
    public String jwksUrl() {
        return jwksUrl;
    }

    /** When set, the token's {@code app} claim must equal this, or verification fails. */
    public String applicationId() {
        return applicationId;
    }

    /** Inject a key set directly (tests, offline), keyed by {@code kid}. Skips any JWKS fetch. */
    public Map<String, PublicKey> keys() {
        return keys;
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

        public VerifyOptions build() {
            return new VerifyOptions(this);
        }
    }
}
