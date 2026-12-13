package app.foxlogin.frontend.mfa;

import app.foxlogin.FoxLoginException;
import app.foxlogin.FrontendEngine;
import app.foxlogin.SmsMfaEnabled;
import app.foxlogin.StatusResult;
import app.foxlogin.StepUpResult;
import app.foxlogin.TokenPair;
import app.foxlogin.TotpEnabled;
import app.foxlogin.TotpSetup;
import app.foxlogin.User;
import app.foxlogin.Validators;
import app.foxlogin.frontend.FoxLoginFrontend;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Two-factor authentication: the authenticator app (TOTP), the SMS second factor, and step-up.
 * Static functions that take the {@link FoxLoginFrontend} first
 * ({@code import static app.foxlogin.frontend.mfa.Mfa.*;}). The second sign-in step with a code
 * ({@code verifyMfa}) is on the core client.
 */
public final class Mfa {

    private Mfa() {
    }

    /** Starts TOTP setup for the signed-in user: the secret and an {@code otpauth://} URL. */
    public static TotpSetup setupTotp(FoxLoginFrontend fox) {
        return setupTotp(fox, null);
    }

    /** {@link #setupTotp(FoxLoginFrontend)} during a sign-in that returned MfaSetupRequired ({@code null} = session). */
    public static TotpSetup setupTotp(FoxLoginFrontend fox, String mfaToken) {
        return mfaCall(fox.engine(), "client.mfa.totp.setup", new LinkedHashMap<>(), mfaToken, TotpSetup.class);
    }

    /** Turns TOTP on with the first code from the authenticator app; returns the recovery codes. */
    public static TotpEnabled enableTotp(FoxLoginFrontend fox, String code) {
        return enableTotp(fox, code, null);
    }

    /** {@link #enableTotp(FoxLoginFrontend, String)} with the {@code mfaToken} of MfaSetupRequired: the sign-in finishes too. */
    public static TotpEnabled enableTotp(FoxLoginFrontend fox, String code, String mfaToken) {
        FrontendEngine e = fox.engine();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("code", code);
        TotpEnableResponse r = mfaCall(e, "client.mfa.totp.enable", body, mfaToken, TotpEnableResponse.class);
        if (r == null) {
            return new TotpEnabled(List.of(), null);
        }
        User user = null;
        if (mfaToken != null && r.user() != null && r.accessToken() != null) {
            String host = e.mfaHost(mfaToken);
            e.forgetMfaToken(mfaToken);
            e.saveSession(r.user(), new TokenPair(r.sessionId(), r.accessToken(), r.refreshToken(), r.tokenType(),
                    r.expiresIn()), host);
            user = r.user();
        }
        return new TotpEnabled(r.recoveryCodes(), user);
    }

    /** Turns TOTP off for the signed-in user; needs a current code (or a recovery code). */
    public static void disableTotp(FoxLoginFrontend fox, String code) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("code", code);
        mfaCall(fox.engine(), "client.mfa.totp.disable", body, null, Void.class);
    }

    /** Texts the code during a sign-in that returned MfaRequired with {@code sms}; then {@code verifyMfa(…, "sms")}. */
    public static StatusResult sendMfaSmsCode(FoxLoginFrontend fox, String mfaToken) {
        FrontendEngine e = fox.engine();
        StatusResult r = e.post(e.op("client.sign_in.mfa.sms"), Map.of("mfa_token", mfaToken), StatusResult.class,
                e.mfaHost(mfaToken));
        return r != null ? r : new StatusResult("code_sent");
    }

    /** Starts SMS two-factor setup: texts a code to {@code phone} ({@code mfaToken} {@code null} = session). */
    public static StatusResult setupSmsMfa(FoxLoginFrontend fox, String phone, String mfaToken) {
        String normalized = phone != null ? Validators.normalizePhone(phone) : null;
        if (normalized == null) {
            throw FrontendEngine.invalidPhone();
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("phone", normalized);
        StatusResult r = mfaCall(fox.engine(), "client.mfa.sms.setup", body, mfaToken, StatusResult.class);
        return r != null ? r : new StatusResult("code_sent");
    }

    /** Turns SMS two-factor on with the texted code; with {@code mfaToken} the waiting sign-in finishes too. */
    public static SmsMfaEnabled enableSmsMfa(FoxLoginFrontend fox, String code, String mfaToken) {
        FrontendEngine e = fox.engine();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("code", code);
        SmsEnableResponse r = FrontendEngine.orThrowEmpty(mfaCall(e, "client.mfa.sms.enable", body, mfaToken,
                SmsEnableResponse.class));
        User user = null;
        if (mfaToken != null && r.user() != null && r.accessToken() != null) {
            String host = e.mfaHost(mfaToken);
            e.forgetMfaToken(mfaToken);
            e.saveSession(r.user(), new TokenPair(r.sessionId(), r.accessToken(), r.refreshToken(), r.tokenType(),
                    r.expiresIn()), host);
            user = r.user();
        }
        return new SmsMfaEnabled(r.phone() != null ? r.phone() : "", user);
    }

    /** Texts a code to the signed-in user's two-factor phone (to remove the factor, or for {@link #stepUp}). */
    public static StatusResult sendSmsMfaCode(FoxLoginFrontend fox) {
        StatusResult r = mfaCall(fox.engine(), "client.mfa.sms.send", new LinkedHashMap<>(), null, StatusResult.class);
        return r != null ? r : new StatusResult("code_sent");
    }

    /** Turns SMS two-factor off for the signed-in user; needs a current code. */
    public static void removeSmsMfa(FoxLoginFrontend fox, String code) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("code", code);
        mfaCall(fox.engine(), "client.mfa.sms.remove", body, null, Void.class);
    }

    /**
     * The signed-in user confirms it is them with their {@code password} or a second-factor
     * {@code code} (exactly one, the other {@code null}). The stored access token is replaced with
     * a fresh one; the refresh token stays. Both or neither throws {@code invalid_field}.
     */
    public static StepUpResult stepUp(FoxLoginFrontend fox, String password, String code) {
        boolean hasPassword = password != null && !password.isEmpty();
        boolean hasCode = code != null && !code.isEmpty();
        if (hasPassword == hasCode) {
            throw new FoxLoginException(0, "invalid_field", "Give the password or a code, not both.", false, null, null,
                    Map.of("field", hasPassword ? "code" : "password"));
        }
        FrontendEngine e = fox.engine();
        Map<String, Object> body = hasPassword ? Map.of("password", password) : Map.of("code", code);
        StepUpResponse r = FrontendEngine.orThrowEmpty(e.authed(e.op("client.step_up"), body, StepUpResponse.class));
        if (r.accessToken() != null && !r.accessToken().isEmpty()) {
            e.replaceAccessToken(r.accessToken(), r.expiresIn(), r.sessionId());
        }
        return new StepUpResult(r.authTime(), r.amr(), r.mfa());
    }

    /** A 2FA call with the access token, or (during a sign-in) with the setup {@code mfaToken}. */
    private static <T> T mfaCall(FrontendEngine e, String operation, Map<String, Object> body, String mfaToken,
            Class<T> type) {
        FrontendEngine.Operation op = e.op(operation);
        if (mfaToken != null) {
            body.put("mfa_token", mfaToken);
            return e.post(op, body, type, e.mfaHost(mfaToken));
        }
        return e.authed(op, body, type);
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    record TotpEnableResponse(
            @JsonProperty("recovery_codes") List<String> recoveryCodes,
            User user,
            @JsonProperty("session_id") String sessionId,
            @JsonProperty("access_token") String accessToken,
            @JsonProperty("refresh_token") String refreshToken,
            @JsonProperty("token_type") String tokenType,
            @JsonProperty("expires_in") long expiresIn) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    record SmsEnableResponse(
            String phone,
            User user,
            @JsonProperty("session_id") String sessionId,
            @JsonProperty("access_token") String accessToken,
            @JsonProperty("refresh_token") String refreshToken,
            @JsonProperty("token_type") String tokenType,
            @JsonProperty("expires_in") long expiresIn) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    record StepUpResponse(
            @JsonProperty("access_token") String accessToken,
            @JsonProperty("expires_in") long expiresIn,
            @JsonProperty("session_id") String sessionId,
            @JsonProperty("auth_time") long authTime,
            List<String> amr,
            boolean mfa) {
    }
}
