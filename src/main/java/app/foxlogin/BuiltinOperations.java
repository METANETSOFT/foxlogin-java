package app.foxlogin;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The operations this SDK wraps, as the discovery document lists them today (SDK contract
 * 0.11). Used when no document could be fetched, and for an operation a fetched document does
 * not list. Generated from {@code api/openapi.yaml}.
 */
final class BuiltinOperations {

    private BuiltinOperations() {
    }

    private static Map.Entry<String, DiscoveryDocument.Operation> op(String id, String method, String path, String server,
            String... also) {
        return Map.entry(id, new DiscoveryDocument.Operation(method, path, server, List.of(also)));
    }

    @SafeVarargs
    private static Map<String, DiscoveryDocument.Operation> table(Map.Entry<String, DiscoveryDocument.Operation>... entries) {
        Map<String, DiscoveryDocument.Operation> m = new LinkedHashMap<>();
        Arrays.stream(entries).forEach(e -> m.put(e.getKey(), e.getValue()));
        return Map.copyOf(m);
    }

    /** End-user API operations ({@link FoxLoginClient}). */
    static final Map<String, DiscoveryDocument.Operation> CLIENT = table(
            op("client.app", "GET", "/v1/client/app", "region"),
            op("client.check", "POST", "/v1/client/check", "region"),
            op("client.hosted.authorize", "POST", "/v1/client/hosted/authorize", "region"),
            op("client.hosted.token", "POST", "/v1/client/hosted/token", "region"),
            op("client.identifiers.changes.cancel", "DELETE", "/v1/client/identifiers/changes/{change_id}", "region"),
            op("client.identifiers.changes.confirm", "POST", "/v1/client/identifiers/changes/{change_id}/confirm", "region"),
            op("client.identifiers.changes.create", "POST", "/v1/client/identifiers/changes", "region"),
            op("client.identifiers.changes.factor", "POST", "/v1/client/identifiers/changes/{change_id}/factor", "region"),
            op("client.identifiers.changes.old_code", "POST", "/v1/client/identifiers/changes/{change_id}/old_code", "region"),
            op("client.identifiers.changes.passkey_options", "POST", "/v1/client/identifiers/changes/{change_id}/passkey/options", "region"),
            op("client.identifiers.changes.resend", "POST", "/v1/client/identifiers/changes/{change_id}/resend", "region"),
            op("client.identifiers.dispute", "POST", "/v1/client/identifiers/dispute", "region"),
            op("client.identifiers.disputes.restore", "POST", "/v1/client/identifiers/disputes/{dispute_id}/restore", "region"),
            op("client.identifiers.list", "GET", "/v1/client/identifiers", "region"),
            op("client.identifiers.primary", "POST", "/v1/client/identifiers/{identifier_id}/primary", "region"),
            op("client.invitations.accept", "POST", "/v1/client/invitations/accept", "region"),
            op("client.invitations.lookup", "POST", "/v1/client/invitations/lookup", "region"),
            op("client.ip", "GET", "/v1/client/ip", "region"),
            op("client.locate", "POST", "/v1/client/locate", "region"),
            op("client.mfa.sms.enable", "POST", "/v1/client/mfa/sms/enable", "region"),
            op("client.mfa.sms.remove", "POST", "/v1/client/mfa/sms/remove", "region"),
            op("client.mfa.sms.send", "POST", "/v1/client/mfa/sms/send", "region"),
            op("client.mfa.sms.setup", "POST", "/v1/client/mfa/sms/setup", "region"),
            op("client.mfa.totp.disable", "POST", "/v1/client/mfa/totp/disable", "region"),
            op("client.mfa.totp.enable", "POST", "/v1/client/mfa/totp/enable", "region"),
            op("client.mfa.totp.setup", "POST", "/v1/client/mfa/totp/setup", "region"),
            op("client.oauth.complete", "POST", "/v1/client/oauth/complete", "region"),
            op("client.oauth.link", "POST", "/v1/client/oauth/link", "region"),
            op("client.oauth.link.start", "POST", "/v1/client/oauth/link/start", "region"),
            op("client.oauth.token", "POST", "/v1/client/oauth/token", "region"),
            op("client.passkeys.delete", "DELETE", "/v1/client/passkeys/{passkey_id}", "region"),
            op("client.passkeys.list", "GET", "/v1/client/passkeys", "region"),
            op("client.passkeys.register.finish", "POST", "/v1/client/passkeys/register/finish", "region"),
            op("client.passkeys.register.start", "POST", "/v1/client/passkeys/register/start", "region"),
            op("client.passkeys.update", "PATCH", "/v1/client/passkeys/{passkey_id}", "region"),
            op("client.password.change", "POST", "/v1/client/password", "region"),
            op("client.password_reset", "POST", "/v1/client/password_reset", "region"),
            op("client.password_reset.confirm", "POST", "/v1/client/password_reset/confirm", "region"),
            op("client.password_reset.link.check", "POST", "/v1/client/password_reset/link/check", "region"),
            op("client.password_reset.link.confirm", "POST", "/v1/client/password_reset/link/confirm", "region"),
            op("client.profile.get", "GET", "/v1/client/profile", "region"),
            op("client.profile.update", "PATCH", "/v1/client/profile", "region"),
            op("client.requirements.complete", "POST", "/v1/client/requirements/complete", "region"),
            op("client.sessions.list", "GET", "/v1/client/sessions", "region"),
            op("client.sessions.revoke", "DELETE", "/v1/client/sessions/{session_id}", "region"),
            op("client.sessions.revoke_others", "POST", "/v1/client/sessions/revoke_others", "region"),
            op("client.sign_in", "POST", "/v1/client/sign_in", "region"),
            op("client.sign_in.code", "POST", "/v1/client/sign_in/code", "region"),
            op("client.sign_in.code.verify", "POST", "/v1/client/sign_in/code/verify", "region"),
            op("client.sign_in.email_code", "POST", "/v1/client/sign_in/email_code", "region"),
            op("client.sign_in.email_code.verify", "POST", "/v1/client/sign_in/email_code/verify", "region"),
            op("client.sign_in.magic_link", "POST", "/v1/client/sign_in/magic_link", "region"),
            op("client.sign_in.magic_link.code", "POST", "/v1/client/sign_in/magic_link/code", "region"),
            op("client.sign_in.magic_link.verify", "POST", "/v1/client/sign_in/magic_link/verify", "region"),
            op("client.sign_in.mfa", "POST", "/v1/client/sign_in/mfa", "region"),
            op("client.sign_in.mfa.passkey", "POST", "/v1/client/sign_in/mfa/passkey", "region"),
            op("client.sign_in.mfa.passkey.verify", "POST", "/v1/client/sign_in/mfa/passkey/verify", "region"),
            op("client.sign_in.mfa.sms", "POST", "/v1/client/sign_in/mfa/sms", "region"),
            op("client.sign_in.passkey", "POST", "/v1/client/sign_in/passkey", "region"),
            op("client.sign_in.passkey.verify", "POST", "/v1/client/sign_in/passkey/verify", "region"),
            op("client.sign_in.sms", "POST", "/v1/client/sign_in/sms", "region"),
            op("client.sign_in.sms.verify", "POST", "/v1/client/sign_in/sms/verify", "region"),
            op("client.sign_out", "POST", "/v1/client/sign_out", "region"),
            op("client.sign_up", "POST", "/v1/client/sign_up", "region"),
            op("client.sign_up.code", "POST", "/v1/client/sign_up/code", "region"),
            op("client.sign_up.complete", "POST", "/v1/client/sign_up/complete", "region"),
            op("client.sign_up.guest", "POST", "/v1/client/sign_up/guest", "region"),
            op("client.sign_up.start", "POST", "/v1/client/sign_up/start", "region"),
            op("client.sign_up.verify", "POST", "/v1/client/sign_up/verify", "region"),
            op("client.step_up", "POST", "/v1/client/step_up", "region"),
            op("client.token.refresh", "POST", "/v1/client/token", "region"),
            op("discovery.get", "GET", "/.well-known/foxlogin-configuration", "management", "region"),
            op("hosted.reset_password", "GET", "/hosted/reset-password", "hosted"),
            op("hosted.sign_in", "GET", "/hosted/sign-in", "hosted"),
            op("hosted.sign_out", "GET", "/hosted/sign-out", "hosted"),
            op("hosted.sign_up", "GET", "/hosted/sign-up", "hosted"),
            op("keys.jwks", "GET", "/.well-known/jwks.json", "management", "region"),
            op("oauth.google.start", "GET", "/v1/oauth/google/start", "hosted"),
            op("oauth.start", "GET", "/v1/oauth/{provider}/start", "hosted"));

    /** Management API operations ({@link FoxLoginAdmin}) and the key sets ({@link TokenVerifier}). */
    static final Map<String, DiscoveryDocument.Operation> MANAGEMENT = table(
            op("applications.create", "POST", "/v1/applications", "management"),
            op("applications.get", "GET", "/v1/applications/{app_id}", "management"),
            op("applications.list", "GET", "/v1/applications", "management"),
            op("applications.providers.get", "GET", "/v1/applications/{app_id}/providers/{provider}", "management"),
            op("applications.providers.list", "GET", "/v1/applications/{app_id}/providers", "management"),
            op("applications.providers.set", "PUT", "/v1/applications/{app_id}/providers/{provider}", "management"),
            op("applications.tokens.verify", "POST", "/v1/applications/{app_id}/tokens/verify", "management"),
            op("applications.update", "PATCH", "/v1/applications/{app_id}", "management"),
            op("discovery.get", "GET", "/.well-known/foxlogin-configuration", "management", "region"),
            op("invitations.create", "POST", "/v1/applications/{app_id}/invitations", "management"),
            op("invitations.create_bulk", "POST", "/v1/applications/{app_id}/invitations/bulk", "management"),
            op("invitations.get", "GET", "/v1/applications/{app_id}/invitations/{invitation_id}", "management"),
            op("invitations.list", "GET", "/v1/applications/{app_id}/invitations", "management"),
            op("invitations.resend", "POST", "/v1/applications/{app_id}/invitations/{invitation_id}/resend", "management"),
            op("invitations.revoke", "POST", "/v1/applications/{app_id}/invitations/{invitation_id}/revoke", "management"),
            op("keys.jwks", "GET", "/.well-known/jwks.json", "management", "region"),
            op("links.verify", "POST", "/v1/links/verify", "management"),
            op("organization.claim_link", "POST", "/v1/claim-link", "management"),
            op("users.batch", "POST", "/v1/applications/{app_id}/users/batch", "management"),
            op("users.create", "POST", "/v1/applications/{app_id}/users", "management"),
            op("users.get", "GET", "/v1/applications/{app_id}/users/{user_id}", "management"),
            op("users.identifiers.create", "POST", "/v1/applications/{app_id}/users/{user_id}/identifiers", "management"),
            op("users.identifiers.delete", "DELETE", "/v1/applications/{app_id}/users/{user_id}/identifiers/{identifier_id}", "management"),
            op("users.identifiers.list", "GET", "/v1/applications/{app_id}/users/{user_id}/identifiers", "management"),
            op("users.identifiers.update", "PATCH", "/v1/applications/{app_id}/users/{user_id}/identifiers/{identifier_id}", "management"),
            op("users.labels.set", "PUT", "/v1/applications/{app_id}/users/{user_id}/labels", "management"),
            op("users.passkeys.delete", "DELETE", "/v1/applications/{app_id}/users/{user_id}/passkeys/{passkey_id}", "management"),
            op("users.passkeys.list", "GET", "/v1/applications/{app_id}/users/{user_id}/passkeys", "management"),
            op("users.unfreeze", "POST", "/v1/applications/{app_id}/users/{user_id}/unfreeze", "management"));
}
