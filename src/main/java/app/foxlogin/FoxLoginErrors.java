package app.foxlogin;

/**
 * Stable {@link FoxLoginException#getCode()} values a program may branch on. Not a complete list:
 * the server may answer other codes, and new ones are added over time.
 */
public final class FoxLoginErrors {

    private FoxLoginErrors() {
    }

    /** 403: an identifier change needs an authenticator app, a passkey or recovery codes first ({@code details.factors}). */
    public static final String STRONG_FACTOR_REQUIRED = "strong_factor_required";
    /** 410: the link points at a value or user that changed since it was sent. */
    public static final String LINK_STALE = "link_stale";
    /**
     * 400: a magic link was opened by a client that did not ask for it (its PKCE verifier is
     * missing or another one). Nobody is signed in and the link stays usable: open it where it was
     * asked for, or enter the six-digit code from the same email there.
     */
    public static final String LINK_OTHER_BROWSER = "link_other_browser";
    /** 0 (checked before sending): a magic-link code was entered, but no link was asked for here in the last 15 minutes. */
    public static final String MAGIC_LINK_NOT_STARTED = "magic_link_not_started";
    /** 403: the token is a restricted requirements token, not a signed-in session. */
    public static final String REQUIREMENTS_PENDING = "requirements_pending";
    /** 401: {@code VerifyOptions.applicationId} is required by default (fox-operations#3960) and
     * was not set; pass it, or {@code multiApp(true)} to opt out explicitly. */
    public static final String MISSING_APPLICATION_ID = "missing_application_id";
    /** 409: another account holds the value. */
    public static final String IDENTIFIER_TAKEN = "identifier_taken";
    /**
     * 409 (Management API): a user update ({@code PATCH /v1/applications/{app}/users/{user}})
     * cannot change identifiers; the owner uses the user identifier calls (no codes, no 2FA).
     */
    public static final String IDENTIFIER_CHANGE_REQUIRED = "identifier_change_required";
    /**
     * 409 (end user): {@code updateProfile} cannot change email / phone / username; start an
     * identifier change instead. {@code details}: {@code field} ({@code email}, {@code phone} or
     * {@code username}), {@code factors} (the strong factors the account has, e.g. {@code totp},
     * {@code passkey}, {@code recovery_code}; empty means set one up first) and {@code steps}
     * ({@code ["factor", "new_code"]}).
     */
    public static final String IDENTIFIER_CHANGE_2FA_REQUIRED = "identifier_change_2fa_required";
    /** 409: the user's last identifier cannot be removed. */
    public static final String LAST_IDENTIFIER = "last_identifier";
    /** 409: the last value of a kind the application requires cannot be removed. */
    public static final String REQUIRED_IDENTIFIER = "required_identifier";
    /** 423: identifier changes are frozen (a dispute is open). */
    public static final String IDENTIFIERS_FROZEN = "identifiers_frozen";
    /** 400: end users cannot pick labels at sign-up; set them from your backend. */
    public static final String LABELS_NOT_ALLOWED = "labels_not_allowed";
    /** 400 (or 0, checked before sending): no email, phone or username given. */
    public static final String MISSING_IDENTIFIER = "missing_identifier";
    /** 402: the plan does not include this (several values of a kind). */
    public static final String PLAN_LIMIT = "plan_limit";
    /** 422: a custom field is deleted only after it has been off for 30 days. */
    public static final String CUSTOM_FIELD_NOT_DELETABLE = "custom_field_not_deletable";
    /** 400 (or 0, checked before sending): not an international phone number. */
    public static final String INVALID_PHONE = "invalid_phone";
    /** 400 (or 0, checked before sending): not a valid username. */
    public static final String INVALID_USERNAME = "invalid_username";
    /** 400 (or 0, checked before sending): not a valid email address. */
    public static final String INVALID_EMAIL = "invalid_email";
}
