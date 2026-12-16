package app.foxlogin.frontend.identifiers;

import app.foxlogin.FrontendEngine;
import app.foxlogin.IdentifierChange;
import app.foxlogin.IdentifierChangeResult;
import app.foxlogin.IdentifierList;
import app.foxlogin.PasskeyChallenge;
import app.foxlogin.StrongFactor;
import app.foxlogin.frontend.FoxLoginFrontend;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The signed-in user's sign-in identifiers (emails, phone numbers, usernames): list them, add,
 * change or delete one, make one primary, and the dispute link of a change notice. Static
 * functions that take the {@link FoxLoginFrontend} first
 * ({@code import static app.foxlogin.frontend.identifiers.Identifiers.*;}).
 *
 * <p>A change runs in steps ({@link IdentifierChange#steps()}): a strong factor (authenticator
 * app, passkey or recovery code; without one the start answers {@code 403 strong_factor_required}),
 * then, for an email or phone add/change, a code to the new value, given to
 * {@link #confirmIdentifierChange}. Deleting, or adding/changing a username, needs the factor
 * only. No code goes to the old value. Adding the first email or phone of an account that has no
 * verified channel needs only the new code. Calls that take a {@code requirementsToken} also work for a restricted
 * sign-in ({@code SignInResult.Requirements}) that has to add or verify an identifier;
 * {@code null} uses the stored session.
 */
public final class Identifiers {

    private Identifiers() {
    }

    /** {@code GET /v1/client/identifiers}. */
    public static IdentifierList listIdentifiers(FoxLoginFrontend fox) {
        FrontendEngine e = fox.engine();
        return FrontendEngine.orThrowEmpty(e.authed(e.op("client.identifiers.list"), null, IdentifierList.class));
    }

    /** {@link #startIdentifierChange(FoxLoginFrontend, String, String, String, String, String)} with the session. */
    public static IdentifierChange startIdentifierChange(FoxLoginFrontend fox, String action, String kind, String identifierId,
            String value) {
        return startIdentifierChange(fox, action, kind, identifierId, value, null);
    }

    /**
     * Starts a change. {@code action}: {@code add} (with {@code value}), {@code change} (with
     * {@code identifierId} and the new {@code value}) or {@code delete} (with
     * {@code identifierId}); {@code kind}: {@code email}, {@code phone} or {@code username}. Nothing is
     * sent to the old value.
     *
     * @throws app.foxlogin.FoxLoginException {@code strong_factor_required} (403),
     *     {@code identifiers_frozen} (423), {@code last_identifier} / {@code required_identifier}
     *     (409), {@code plan_limit} (402), {@code identifier_taken} (409, usernames)
     */
    public static IdentifierChange startIdentifierChange(FoxLoginFrontend fox, String action, String kind, String identifierId,
            String value, String requirementsToken) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("action", action);
        body.put("kind", kind);
        if (identifierId != null) {
            body.put("identifier_id", identifierId);
        }
        if (value != null) {
            body.put("value", value);
        }
        return change(call(fox, "client.identifiers.changes.create", null, body, requirementsToken));
    }

    /**
     * The code sent to the old value (legacy step {@code old_code}).
     *
     * @deprecated The server no longer creates the {@code old_code} step: only changes started
     *     before 2026-12-15 carry one. New changes run {@code factor} then {@code new_code}.
     */
    @Deprecated
    public static IdentifierChange submitOldCode(FoxLoginFrontend fox, String changeId, String code) {
        return submitOldCode(fox, changeId, code, null);
    }

    /**
     * {@link #submitOldCode(FoxLoginFrontend, String, String)} with a requirements token.
     *
     * @deprecated Only changes started before 2026-12-15 carry an {@code old_code} step.
     */
    @Deprecated
    public static IdentifierChange submitOldCode(FoxLoginFrontend fox, String changeId, String code, String requirementsToken) {
        return change(call(fox, "client.identifiers.changes.old_code", changeId, Map.of("code", code), requirementsToken));
    }

    /** Passkey options for the {@code factor} step; answer with {@link StrongFactor#passkey}. */
    public static PasskeyChallenge passkeyOptionsForChange(FoxLoginFrontend fox, String changeId) {
        FrontendEngine e = fox.engine();
        return FrontendEngine.orThrowEmpty(e.authed(e.op("client.identifiers.changes.passkey_options", ids(changeId)), null,
                PasskeyChallenge.class));
    }

    /**
     * The strong factor (step {@code factor}). When the factor is done and the change has a
     * {@code new_code} step, the server sends the code to the new value.
     */
    public static IdentifierChange submitFactor(FoxLoginFrontend fox, String changeId, StrongFactor factor) {
        return change(call(fox, "client.identifiers.changes.factor", changeId, factor.toBody(), null));
    }

    /** {@link #confirmIdentifierChange(FoxLoginFrontend, String, String, String)} with the session. */
    public static IdentifierChangeResult confirmIdentifierChange(FoxLoginFrontend fox, String changeId, String code) {
        return confirmIdentifierChange(fox, changeId, code, null);
    }

    /**
     * Applies the change with the code sent to the new value ({@code null} for a username or a
     * delete). The stored user is updated when signed in with a session.
     */
    public static IdentifierChangeResult confirmIdentifierChange(FoxLoginFrontend fox, String changeId, String code,
            String requirementsToken) {
        Map<String, Object> body = new LinkedHashMap<>();
        if (code != null) {
            body.put("code", code);
        }
        IdentifierChangeResult r = FrontendEngine.orThrowEmpty(call(fox, "client.identifiers.changes.confirm", changeId, body,
                requirementsToken, IdentifierChangeResult.class));
        if (requirementsToken == null && r.user() != null) {
            fox.engine().updateStoredUser(r.user());
        }
        return r;
    }

    /** Sends the pending code of the change again. */
    public static IdentifierChange resendIdentifierChangeCode(FoxLoginFrontend fox, String changeId) {
        return resendIdentifierChangeCode(fox, changeId, null);
    }

    public static IdentifierChange resendIdentifierChangeCode(FoxLoginFrontend fox, String changeId, String requirementsToken) {
        return change(call(fox, "client.identifiers.changes.resend", changeId, Map.of(), requirementsToken));
    }

    /** Cancels a change in progress. */
    public static void cancelIdentifierChange(FoxLoginFrontend fox, String changeId) {
        call(fox, "client.identifiers.changes.cancel", changeId, null, null, Void.class);
    }

    /** Makes a verified extra value the primary one of its kind. */
    public static IdentifierList makeIdentifierPrimary(FoxLoginFrontend fox, String identifierId) {
        FrontendEngine e = fox.engine();
        IdentifierList list = e.authed(e.op("client.identifiers.primary", Map.of("identifier_id", identifierId)), Map.of(),
                IdentifierList.class);
        return list != null ? list : listIdentifiers(fox);
    }

    /**
     * The "this wasn't me" link of a change notice ({@code token} from the link; no sign-in
     * needed): freezes the account's identifiers. Returns the server's answer as JSON values.
     */
    public static Map<String, Object> disputeIdentifierChange(FoxLoginFrontend fox, String token) {
        FrontendEngine e = fox.engine();
        @SuppressWarnings("unchecked")
        Map<String, Object> r = e.post(e.op("client.identifiers.dispute"), Map.of("token", token), Map.class, e.accountHost());
        return r != null ? r : Map.of();
    }

    /**
     * Restores the old value of a disputed change with a strong factor enrolled before the change;
     * the account is unfrozen.
     */
    public static IdentifierChangeResult restoreIdentifierDispute(FoxLoginFrontend fox, String disputeId, StrongFactor factor) {
        FrontendEngine e = fox.engine();
        IdentifierChangeResult r = e.authed(e.op("client.identifiers.disputes.restore", Map.of("dispute_id", disputeId)),
                factor.toBody(), IdentifierChangeResult.class);
        if (r != null && r.user() != null) {
            e.updateStoredUser(r.user());
        }
        return r;
    }

    private static Map<String, String> ids(String changeId) {
        return Map.of("change_id", changeId);
    }

    private static ChangeEnvelope call(FoxLoginFrontend fox, String op, String changeId, Object body, String requirementsToken) {
        return call(fox, op, changeId, body, requirementsToken, ChangeEnvelope.class);
    }

    private static <T> T call(FoxLoginFrontend fox, String op, String changeId, Object body, String requirementsToken,
            Class<T> type) {
        FrontendEngine e = fox.engine();
        FrontendEngine.Operation operation = e.op(op, changeId != null ? ids(changeId) : null);
        if (requirementsToken != null) {
            return e.send(e.requirementsHost(requirementsToken), operation, body, requirementsToken, type);
        }
        return e.authed(operation, body, type);
    }

    private static IdentifierChange change(ChangeEnvelope env) {
        return env != null ? env.change() : null;
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    record ChangeEnvelope(IdentifierChange change) {
    }
}
