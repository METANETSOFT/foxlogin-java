package app.foxlogin;

import java.util.Map;

/**
 * Optional settings of an invitation, for {@link FoxLoginAdmin.Invitations#create} and
 * {@link FoxLoginAdmin.Invitations#bulk}. Unset values are left out (the server's defaults apply).
 */
public final class InvitationOptions {

    private final Map<String, LabelValue> labels;
    private final String redirectUrl;
    private final Integer expiresInDays;
    private final String inviterName;

    private InvitationOptions(Builder b) {
        this.labels = b.labels;
        this.redirectUrl = b.redirectUrl;
        this.expiresInDays = b.expiresInDays;
        this.inviterName = b.inviterName;
    }

    public static Builder builder() {
        return new Builder();
    }

    public static InvitationOptions none() {
        return builder().build();
    }

    /** Labels the account gets when the invitation is accepted. */
    public Map<String, LabelValue> labels() {
        return labels;
    }

    /** One of the application's redirect URLs; the email links to it with the {@code fit_…} token. */
    public String redirectUrl() {
        return redirectUrl;
    }

    /** 1-30 days, default 7. */
    public Integer expiresInDays() {
        return expiresInDays;
    }

    /** The name shown as the inviter. */
    public String inviterName() {
        return inviterName;
    }

    void putInto(Map<String, Object> body) {
        if (labels != null) {
            body.put("labels", labels);
        }
        if (redirectUrl != null) {
            body.put("redirect_url", redirectUrl);
        }
        if (expiresInDays != null) {
            body.put("expires_in_days", expiresInDays);
        }
        if (inviterName != null) {
            body.put("inviter_name", inviterName);
        }
    }

    /** Builder for {@link InvitationOptions}. */
    public static final class Builder {
        private Map<String, LabelValue> labels;
        private String redirectUrl;
        private Integer expiresInDays;
        private String inviterName;

        /**
         * Labels the account gets. Each value is a string, a list of strings or a
         * {@link LabelValue}: {@code Map.of("store", "kadikoy")} and
         * {@code Map.of("roles", List.of("owner", "staff"))} both work.
         *
         * @throws IllegalArgumentException when a value is none of these
         */
        public Builder labels(Map<String, ?> labels) {
            this.labels = LabelValue.mapOf(labels);
            return this;
        }

        public Builder redirectUrl(String redirectUrl) {
            this.redirectUrl = redirectUrl;
            return this;
        }

        public Builder expiresInDays(Integer expiresInDays) {
            this.expiresInDays = expiresInDays;
            return this;
        }

        public Builder inviterName(String inviterName) {
            this.inviterName = inviterName;
            return this;
        }

        public InvitationOptions build() {
            return new InvitationOptions(this);
        }
    }
}
