package app.foxlogin;

import java.time.Duration;

/**
 * What {@link TokenVerifier#requireFreshAuth(SessionClaims, FreshAuthOptions)} demands of a
 * verified token before a sensitive action.
 *
 * <pre>{@code
 * TokenVerifier.requireFreshAuth(claims, FreshAuthOptions.builder()
 *         .maxAge(Duration.ofMinutes(5))
 *         .mfa(true)
 *         .build());
 * }</pre>
 */
public final class FreshAuthOptions {

    private final Duration maxAge;
    private final boolean mfa;
    private final Duration mfaMaxAge;

    private FreshAuthOptions(Builder b) {
        this.maxAge = b.maxAge;
        this.mfa = b.mfa;
        this.mfaMaxAge = b.mfaMaxAge;
    }

    /** The user must have authenticated (password, code, passkey…) at most this long ago; {@code null} skips the check. */
    public Duration maxAge() {
        return maxAge;
    }

    /** The session must have used a second factor. */
    public boolean mfa() {
        return mfa;
    }

    /** The second factor must have been used at most this long ago (implies {@link #mfa()}); {@code null} skips the check. */
    public Duration mfaMaxAge() {
        return mfaMaxAge;
    }

    public static Builder builder() {
        return new Builder();
    }

    /** Builder for {@link FreshAuthOptions}. */
    public static final class Builder {
        private Duration maxAge;
        private boolean mfa;
        private Duration mfaMaxAge;

        public Builder maxAge(Duration maxAge) {
            this.maxAge = maxAge;
            return this;
        }

        public Builder mfa(boolean mfa) {
            this.mfa = mfa;
            return this;
        }

        public Builder mfaMaxAge(Duration mfaMaxAge) {
            this.mfaMaxAge = mfaMaxAge;
            return this;
        }

        public FreshAuthOptions build() {
            return new FreshAuthOptions(this);
        }
    }
}
