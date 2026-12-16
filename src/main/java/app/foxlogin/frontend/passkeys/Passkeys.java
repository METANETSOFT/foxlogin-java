package app.foxlogin.frontend.passkeys;

import app.foxlogin.FrontendEngine;
import app.foxlogin.Passkey;
import app.foxlogin.PasskeyChallenge;
import app.foxlogin.Session;
import app.foxlogin.SignInResult;
import app.foxlogin.User;
import app.foxlogin.frontend.FoxLoginFrontend;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Passkeys (WebAuthn). Static functions that take the {@link FoxLoginFrontend} first
 * ({@code import static app.foxlogin.frontend.passkeys.Passkeys.*;}).
 *
 * <p>Java has no WebAuthn prompt of its own: hand {@link PasskeyChallenge#options()} to the
 * platform's authenticator API and send the credential's JSON back as {@code credential} (any value
 * Jackson can serialise, such as a JsonNode or a Map).
 */
public final class Passkeys {

    private Passkeys() {
    }

    /** Step 1 of the signed-in user adding a passkey: the creation options. */
    public static PasskeyChallenge startPasskeyRegistration(FoxLoginFrontend fox) {
        FrontendEngine e = fox.engine();
        return FrontendEngine.orThrowEmpty(e.authed(e.op("client.passkeys.register.start"), null, PasskeyChallenge.class));
    }

    /** Step 2: the authenticator's answer. {@code name} {@code null} lets the server name it. */
    public static Passkey finishPasskeyRegistration(FoxLoginFrontend fox, String passkeyToken, Object credential,
            String name) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("passkey_token", passkeyToken);
        body.put("credential", credential);
        if (name != null && !name.isEmpty()) {
            body.put("name", name);
        }
        FrontendEngine e = fox.engine();
        return FrontendEngine.orThrowEmpty(e.authed(e.op("client.passkeys.register.finish"), body, Passkey.class));
    }

    /** The signed-in user's passkeys. Throws {@code signed_out} (401) when signed out. */
    public static List<Passkey> listPasskeys(FoxLoginFrontend fox) {
        FrontendEngine e = fox.engine();
        PasskeyList list = e.authed(e.op("client.passkeys.list"), null, PasskeyList.class);
        return list != null && list.data() != null ? list.data() : List.of();
    }

    /** Renames one of the signed-in user's passkeys. */
    public static Passkey renamePasskey(FoxLoginFrontend fox, String id, String name) {
        FrontendEngine e = fox.engine();
        FrontendEngine.Operation op = e.op("client.passkeys.update", Collections.singletonMap("passkey_id", id));
        return FrontendEngine.orThrowEmpty(e.authed(op, Map.of("name", name), Passkey.class));
    }

    /** Removes one of the signed-in user's passkeys. */
    public static void deletePasskey(FoxLoginFrontend fox, String id) {
        FrontendEngine e = fox.engine();
        e.authed(e.op("client.passkeys.delete", Collections.singletonMap("passkey_id", id)), null, Void.class);
    }

    /** Starts a sign-in with a passkey, with no email typed: the request options. */
    public static PasskeyChallenge startPasskeySignIn(FoxLoginFrontend fox) {
        FrontendEngine e = fox.engine();
        return FrontendEngine.orThrowEmpty(e.send(e.entryHost(), e.op("client.sign_in.passkey"), null, null,
                PasskeyChallenge.class));
    }

    /** Sends the authenticator's answer and signs the user in. */
    public static SignInResult finishPasskeySignIn(FoxLoginFrontend fox, String passkeyToken, Object credential) {
        FrontendEngine e = fox.engine();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("passkey_token", passkeyToken);
        body.put("credential", credential);
        return e.completeSignIn(e.op("client.sign_in.passkey.verify"), body, e.entryHost());
    }

    /** The request options for the passkey as second factor ({@code passkey} in the factors of MfaRequired). */
    public static PasskeyChallenge startPasskeyMfa(FoxLoginFrontend fox, String mfaToken) {
        FrontendEngine e = fox.engine();
        return FrontendEngine.orThrowEmpty(e.post(e.op("client.sign_in.mfa.passkey"), Map.of("mfa_token", mfaToken),
                PasskeyChallenge.class, e.mfaHost(mfaToken)));
    }

    /** Uses the passkey as the second factor: finishes the sign-in, stores the session and returns the user. */
    public static User finishPasskeyMfa(FoxLoginFrontend fox, String mfaToken, String passkeyToken, Object credential) {
        FrontendEngine e = fox.engine();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("mfa_token", mfaToken);
        body.put("passkey_token", passkeyToken);
        body.put("credential", credential);
        String host = e.mfaHost(mfaToken);
        Session s = FrontendEngine.orThrowEmpty(e.post(e.op("client.sign_in.mfa.passkey.verify"), body, Session.class, host));
        return e.finishMfa(mfaToken, s, host);
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    record PasskeyList(List<Passkey> data) {
    }
}
