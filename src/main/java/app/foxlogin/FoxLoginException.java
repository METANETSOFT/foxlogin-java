package app.foxlogin;

import java.util.Collections;
import java.util.Map;

/**
 * Every failed call throws this. {@code code} is stable and meant for programs; {@code message}
 * is for people. Mirrors the TypeScript reference SDK's {@code FoxLoginError}.
 */
public class FoxLoginException extends RuntimeException {

    private final int status;
    private final String code;
    private final boolean retryable;
    private final Long retryAfter;
    private final String region;
    private final Map<String, Object> details;

    public FoxLoginException(
            int status,
            String code,
            String message,
            boolean retryable,
            Long retryAfter,
            String region,
            Map<String, Object> details) {
        super(message);
        this.status = status;
        this.code = code;
        this.retryable = retryable;
        this.retryAfter = retryAfter;
        this.region = region;
        this.details = details == null ? Collections.emptyMap() : Collections.unmodifiableMap(details);
    }

    public FoxLoginException(int status, String code, String message) {
        this(status, code, message, false, null, null, null);
    }

    /** HTTP status code, or 0 for a network/local failure. */
    public int getStatus() {
        return status;
    }

    /** Stable machine-readable error code, e.g. {@code invalid_refresh_token}. */
    public String getCode() {
        return code;
    }

    /** Whether the caller may safely retry the request. */
    public boolean isRetryable() {
        return retryable;
    }

    /** Seconds to wait before retrying, from the {@code Retry-After} header, or null. */
    public Long getRetryAfter() {
        return retryAfter;
    }

    /** The region the error originated from, or null. */
    public String getRegion() {
        return region;
    }

    /** Extra machine-readable error details, e.g. {@code user_id} on {@code email_exists}. */
    public Map<String, Object> getDetails() {
        return details;
    }

    @Override
    public String toString() {
        return "FoxLoginException{status=" + status + ", code='" + code + "', message=" + getMessage()
                + ", retryable=" + retryable + ", retryAfter=" + retryAfter + ", region=" + region
                + ", details=" + details + '}';
    }
}
