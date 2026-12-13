package app.foxlogin.frontend.invitations;

import app.foxlogin.FoxLoginException;
import app.foxlogin.FrontendEngine;
import app.foxlogin.InvitationInfo;
import app.foxlogin.SignInResult;
import app.foxlogin.frontend.FoxLoginFrontend;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Invitation links ({@code fit_…} tokens). Static functions that take the {@link FoxLoginFrontend}
 * first ({@code import static app.foxlogin.frontend.invitations.Invitations.*;}).
 */
public final class Invitations {

    private Invitations() {
    }

    /**
     * What an invitation link invites to: the application, the email, the country, the fields to
     * fill in and whether a password is needed. Sent to the region the token names (following one
     * {@code wrong_region} answer).
     */
    public static InvitationInfo lookupInvitation(FoxLoginFrontend fox, String token) {
        FrontendEngine e = fox.engine();
        Map<String, Object> body = Map.of("token", token);
        String host = e.hostOfToken(token, "fit");
        try {
            return FrontendEngine.orThrowEmpty(e.post(e.op("client.invitations.lookup"), body, InvitationInfo.class, host));
        } catch (FoxLoginException ex) {
            String next = e.wrongRegionHost(ex);
            if (next == null) {
                throw ex;
            }
            return FrontendEngine.orThrowEmpty(e.post(e.op("client.invitations.lookup"), body, InvitationInfo.class, next));
        }
    }

    /**
     * Accepts an invitation: creates the account (the email is already verified) and signs in.
     * {@code null} leaves {@code password}, {@code name} or {@code profile} out.
     */
    public static SignInResult acceptInvitation(FoxLoginFrontend fox, String token, String password, String name,
            Map<String, Object> profile) {
        FrontendEngine.checkProfilePhone(profile);
        FrontendEngine e = fox.engine();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("token", token);
        if (password != null) {
            body.put("password", password);
        }
        if (name != null) {
            body.put("name", name);
        }
        if (profile != null) {
            body.put("profile", profile);
        }
        String host = e.hostOfToken(token, "fit");
        try {
            return e.completeSignIn(e.op("client.invitations.accept"), body, host);
        } catch (FoxLoginException ex) {
            String next = e.wrongRegionHost(ex);
            if (next == null) {
                throw ex;
            }
            return e.completeSignIn(e.op("client.invitations.accept"), body, next);
        }
    }
}
