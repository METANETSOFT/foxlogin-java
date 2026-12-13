package app.foxlogin.frontend.sms;

import app.foxlogin.CodeSentResult;
import app.foxlogin.FrontendEngine;
import app.foxlogin.SignInResult;
import app.foxlogin.Validators;
import app.foxlogin.frontend.FoxLoginFrontend;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Sign-in with an SMS code. Static functions that take the {@link FoxLoginFrontend} first
 * ({@code import static app.foxlogin.frontend.sms.Sms.*;}). The SMS second factor is in
 * {@code app.foxlogin.frontend.mfa.Mfa}.
 */
public final class Sms {

    private Sms() {
    }

    /**
     * Step 1: sends a 6-digit code to the user with this phone number (international format), at
     * that user's region. Always {@code code_sent}. A number that is not international throws
     * {@code invalid_field} (status 0) before anything is sent.
     */
    public static CodeSentResult sendSmsCode(FoxLoginFrontend fox, String phone) {
        String normalized = phone != null ? Validators.normalizePhone(phone) : null;
        if (normalized == null) {
            throw FrontendEngine.invalidPhone();
        }
        FrontendEngine e = fox.engine();
        CodeSentResult r = e.post(e.op("client.sign_in.sms"), Map.of("phone", normalized), CodeSentResult.class,
                e.hostForPhone(normalized));
        return r != null ? r : new CodeSentResult("code_sent");
    }

    /** Step 2: the code from the SMS signs the user in (or asks for 2FA). */
    public static SignInResult signInWithSms(FoxLoginFrontend fox, String phone, String code) {
        String normalized = Validators.normalizePhone(phone);
        String p = normalized != null ? normalized : phone;
        FrontendEngine e = fox.engine();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("phone", p);
        body.put("code", code);
        return e.completeSignIn(e.op("client.sign_in.sms.verify"), body, e.hostForPhone(p));
    }
}
