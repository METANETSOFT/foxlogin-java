# Changelog

All notable changes to the Fox Login Java SDK are documented here.

## 0.3.1

- `FoxLoginAdmin` accepts per-application secret keys (`sk_live_…`) as well as organization API
  keys (`fk_live_…`). Other keys throw `FoxLoginException` with code `invalid_api_key`.

## 0.3.0

- **Breaking:** `signIn`, `verifySignUp`, `signInWithCode` and `confirmPasswordReset` now return a
  `SignInResult` (sealed interface) instead of `User` directly: either `SignInResult.SignedIn`
  (with the user, stored as before) or `SignInResult.MfaRequired` (with an `mfaToken`; nothing is
  stored) when the user has two-factor authentication on.
- `verifyMfa(mfaToken, code)` completes a sign-in for users with two-factor authentication,
  posting `{"mfa_token", "code"}` to `/v1/client/sign_in/mfa` and storing the session.
- `sendSignInCode(email)` / `signInWithCode(email, code)`: passwordless sign-in via an emailed
  code.
- `startPasswordReset(email)` / `confirmPasswordReset(email, code, password)`: password reset via
  an emailed code; confirming ends all other sessions and signs in.

## 0.1.0

Initial release.

- `FoxLoginClient`: publishable-key end-user client — `signUp`, `verifySignUp`, `signIn`,
  `getToken`, `refresh`, `signOut`, an `onChange` auth-state listener, and pluggable
  `SessionStorage` (with an in-memory default).
- `TokenVerifier`: server-side verification of Fox Login session tokens. Hand-rolled JWS compact
  serialization parsing and EdDSA (Ed25519) signature verification using only the JDK (no JWT
  library). JWKS fetching with a 1-hour cache and a single refetch on an unknown `kid`.
- `FoxLoginAdmin`: management API client (`applications`, `users`) authenticated with a tenant
  API key.
- `FoxLoginException`: unchecked exception carrying `status`, `code`, `retryable`, `retryAfter`,
  `region` and `details`, matching the Fox Login error envelope across every official SDK.
- Built on `java.net.http.HttpClient` and Jackson; targets Java 17.
