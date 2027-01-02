# Changelog

All notable changes to the Fox Login Java SDK are documented here.

## Unreleased

**Security: social sign-in checks `state` and uses PKCE** (fox-operations#4043, #3966).

- `googleSignInUrl` / `oauthSignInUrl` always send `state` and an S256 `code_challenge`. The SDK
  makes them (or takes your `state`), keeps them 15 minutes in the session storage, and
  `handleRedirect` checks `state` and sends the verifier.
- **Behaviour change:** a provider return that cannot be checked throws `invalid_state`. A web
  backend that shares one client between visitors keeps `state` and the verifier per visitor
  (`createPkce()`), passes `codeChallenge` to the URL, then `expectedState` and `codeVerifier` on
  return.
- New overloads for this; existing signatures are unchanged.

## 1.12.1 — 24 December 2026

**Magic-link sign-in works again.** In 1.12.0 and earlier `sendMagicLink` failed with
`400 invalid_code_challenge`: Fox Login ties a link to the client that asked for it (PKCE, S256)
and the SDK did not send the challenge. Nothing breaks: every existing method keeps its signature,
and apps with one client per user only need the new version.

- `sendMagicLink` makes a PKCE verifier, keeps it for 15 minutes in the client's `SessionStorage`
  (`foxlogin:<key prefix>:magic`) and sends its challenge. `signInWithMagicLink`,
  `handleMagicLinkRedirect` and `FoxLoginClient.handleRedirect` send the verifier and remove it
  after a successful sign-in. Use a persistent storage when the app may restart before the link is
  opened.
- New `signInWithMagicLinkCode(email, code)`: signs in with the six-digit code from the same email,
  for an email opened on another device. Without a live verifier it throws `magic_link_not_started`
  (status 0) and sends nothing.
- New overloads for applications that keep the verifier themselves (web backends):
  `sendMagicLink(…, codeChallenge)`, `signInWithMagicLink(…, codeVerifier)`,
  `signInWithMagicLinkCode(…, codeVerifier)` and `MagicLink.handleMagicLinkRedirect(…, codeVerifier)`.
  Make the pair with `createPkce()`. Do not share one client between visitors with the stored
  verifier.
- A link opened by a client that did not ask for it throws `link_other_browser` (400): nobody is
  signed in and the link stays usable.
- New constants `FoxLoginErrors.LINK_OTHER_BROWSER` and `MAGIC_LINK_NOT_STARTED`.

## 1.12.0 — 16 December 2026

First stable release. Same API as 0.12.0; from now on we follow semantic versioning (breaking
changes only in a new major version).

## 0.12.0 — 16 December 2026

Stable release of SDK contract 0.11 plus everything below; the first stable release since 0.9.0
(it includes 0.10.0-beta.1, 0.11.0-beta.1 and 0.11.0-beta.2). In short:

- **Security (breaking):** `TokenVerifier.verify` requires `VerifyOptions.applicationId` by
  default and compares the token's `aud` (fox-operations#3960); `multiApp(true)` opts out for
  deliberate multi-application backends.
- **Flexible sign-in identifiers:** email, phone (E.164) or username; email may be absent;
  sign-ins may answer `requirements`; identifier management and new error codes.
- **Identifier changes** need a strong second factor (`identifier_change_2fa_required`); the
  `old_code` step is deprecated.
- **Guest sign-up removed:** guests are ordinary username accounts your server creates.
- **`ApplicationUpdate`** carries every application setting, including the security settings.
- **Framework integration:** the optional `foxlogin-spring-boot` module.
- **Region from new user ids** (`usr_eu1_…`), like the older `usr_eu_…` ids.
- **Releases:** a merge to `main` tags and releases automatically; Maven Central is prepared.

### User ids with a server number

- The region of a signed-in account is read from its user id when neither the user's `region`
  nor the token's `rgn` claim names it. Ids now carry the number of the server that created
  the user (`usr_eu1_…`); both `usr_eu1_…` and the older `usr_eu_…` give `EU`. Malformed
  numbers (`usr_eu0_…`, `usr_eu01_…`) name no region. Password-reset and invitation tokens
  (`prt_eu1_…`, `fit_eu1_…`) are read the same way.

### Releases and Maven Central

- Work lands on the `staging` branch first; a merge to `main` tags `v<version>`, creates the
  GitHub Release from this changelog and asks JitPack to build it (`.github/workflows/release.yml`).
- Maven Central publishing is prepared (`mvn -P release deploy`: sources and javadoc jars, POM
  metadata, GPG signatures, Central Portal) for `app.foxlogin:foxlogin` and
  `app.foxlogin:foxlogin-spring-boot`. It starts once the Central Portal account, the `app.foxlogin`
  namespace and the signing key are set up; until then JitPack serves the releases.

### Application update carries every setting

- `ApplicationUpdate` carries every setting `PATCH /v1/applications/{app_id}` accepts, among
  them the password policy, lockout, session, `block_disposable_email` and `allowed_origins`
  (replaces the list; an empty list allows every origin). Unset fields are not sent.

### Identifier changes: strong factor instead of an old-value code

- The server no longer sends a code to the old value. Adding or changing an email or phone runs
  `factor` then `new_code`; deleting any identifier, or adding/changing a username, runs
  `factor` only. Docs and examples updated.
- `submitOldCode` (`Identifiers` and `FoxLoginClient`) is `@Deprecated`: it keeps working, but
  only changes started before 2026-12-15 carry an `old_code` step.
  `IdentifierChange.STEP_OLD_CODE` stays for those legacy changes.
- New `FoxLoginErrors.IDENTIFIER_CHANGE_2FA_REQUIRED` (`identifier_change_2fa_required`, 409):
  `updateProfile` changing email / phone / username now answers this (was
  `identifier_change_required`), with `details.field`, `details.factors` and `details.steps`.
  `identifier_change_required` stays for the Management API user update (owners are not subject
  to 2FA).

### New module: `foxlogin-spring-boot`

Spring Boot integration as a separate artifact (`foxlogin-spring-boot/`, built together with the
SDK by `pom-modules.xml`), so `app.foxlogin:foxlogin` keeps no Spring dependency.

- Auto-configuration (servlet applications): `FoxLoginFilter` reads the token from
  `Authorization: Bearer` or the `foxlogin_token` cookie, verifies it and sets the claims as the
  request attribute `foxlogin.claims`; `foxlogin.protected-paths` are answered with
  `401 {"error": {"code", "message"}}` (`403 requirements_pending` for a restricted token).
- `@FoxLoginRequired` (401; `label`/`anyOf` → 403 `forbidden`; `maxAgeSeconds`/`mfa`/
  `mfaMaxAgeSeconds` → 403 `step_up_required`) and `@FoxUser SessionClaims` parameters.
- `foxlogin.application-id` is required at startup unless `foxlogin.multi-app=true`.
- README: the hand-written Spring filter sample is replaced by the module.

### Security fix (fox-operations#3960): `applicationId` is required by default

Every application in a region signs session tokens with the same region key, so a valid
signature alone never proved which application issued a token. Before this change,
`TokenVerifier.verify` only compared the token's application when a caller explicitly passed
`VerifyOptions.applicationId` — the default accepted *any* application's token. A free account
could mint a token on its own application, set labels like `{"role": "admin"}` or a spoofed
`email`/`email_verified`, and a victim backend that forgot to pass `applicationId` would accept
it: privilege escalation / account takeover across tenants. Fox Login's own servers were not
affected.

**Breaking changes**

- `TokenVerifier.verify` now throws `FoxLoginException` with code `missing_application_id` (401)
  by default unless the caller sets `VerifyOptions.applicationId` (recommended) or explicitly
  opts out with `VerifyOptions.Builder.multiApp(true)` for a backend that deliberately serves
  more than one of its own applications and checks `SessionClaims.app()`/`aud()` itself.
- New `SessionClaims.aud` (nullable): the application a token was issued for. `verify` compares
  it via `SessionClaims.audienceOrApp()`, falling back to the legacy `app` claim for tokens
  signed before this change.
- Migration: call `.applicationId("<your app id>")` on every `VerifyOptions.Builder` (or
  `.multiApp(true)` if you intentionally verify tokens from more than one of your own
  applications and check the audience yourself).

### Guest accounts removed

Fox Login no longer has a special guest-account system (`POST /v1/client/sign_up/guest`, the
app setting and the `guest_disabled` / `guest_name_unavailable` errors are gone).

- Removed `signUpAsGuest(country)` (frontend and `FoxLoginClient`), the `client.sign_up.guest`
  built-in operation, `AppConfig.Identifiers.guest()` (an extra `guest` key from older servers
  is ignored) and `FoxLoginErrors.GUEST_DISABLED`.
- Guests are now ordinary username accounts that **your server** creates with the secret key:
  `admin.users().create(appId, UserCreate.builder(country).username(name).password(pw).build())`
  (no email or phone). The app then signs in with username and password.
- `Identifier.source()` can still be `guest` on accounts made before.

### Flexible sign-in identifiers

A user signs in with an email, a phone number (E.164) or a username; email can be absent.

**Breaking changes**

- `SignInResult` has a new case, `SignInResult.Requirements` (`status: "requirements"`): a
  restricted sign-in that owes `data_required`, `verification_required` or `mfa_setup_required`.
  Nothing is stored for it. Exhaustive `switch`es over the sealed `SignInResult` need the new case.
- `User.email()` may be `null` (phone- or username-only users).
- `TokenVerifier.verify` (and `FoxLoginServer.verifyToken`) rejects a token with a non-empty `req`
  claim with `403 requirements_pending`; `admin.tokens().verify` does the same.
- `User`, `SessionClaims`, `AppConfig` and `AppConfig.CustomField` records gained components (the
  previous constructors stay as overloads).
- Sign-up no longer takes labels (the server answers `400 labels_not_allowed`; this SDK never
  sent them). `GET /v1/client/app` no longer returns `label_groups`.
- The server refuses changing `email` / `phone` / `username` through `updateProfile` or a
  management user update (`409 identifier_change_required`).

**Added**

- Models: `User.phone()`, `phoneVerified()`, `username()`, `identifiers()` (`Identifier`:
  id, kind, value, verified, verifiedAt, primary, source, state), `frozen()`,
  `identifierChange()`. `SessionClaims.phoneNumber()`, `phoneNumberVerified()`,
  `preferredUsername()`, `req()`. `AppConfig.identifiers()` (modes per kind,
  `defaultCallingCode`); `FieldRule.effectiveMode()` reads `on` as `optional`;
  `CustomField.offSince()`.
- Frontend: `signUp(SignUpRequest)` → `SignUpOutcome` (`verification_sent` with `channel`, or an
  immediate sign-in for username-only), `verifySignUp` / `startSignUp` / `checkSignUpCode` with
  `IdentifierInput`, `completeSignUp(SignUpRequest, code)`,
  `sendIdentifierSignInCode` / `signInWithIdentifierCode` (`/v1/client/sign_in/code[/verify]`),
  `startPasswordResetWithIdentifier` / `confirmPasswordResetWithIdentifier`, `locate(IdentifierInput)`,
  `hostForIdentifier(identifier)` (sign-in box rule, `Validators.identifierKind`),
  `completeRequirements(token)`, `getRequirementsProfile` / `updateRequirementsProfile`.
  `signInWithIdentifier` now also locates phone numbers.
- Identifier management (`app.foxlogin.frontend.identifiers.Identifiers`, also on
  `FoxLoginClient`): `listIdentifiers`, `startIdentifierChange`, `submitOldCode`,
  `passkeyOptionsForChange`, `submitFactor(StrongFactor)`, `confirmIdentifierChange`,
  `resendIdentifierChangeCode`, `cancelIdentifierChange`, `makeIdentifierPrimary`,
  `disputeIdentifierChange`, `restoreIdentifierDispute`.
- Management: `users().create(appId, UserCreate)`, `users().setLabels`,
  `users().listIdentifiers` / `addIdentifier` / `updateIdentifier` / `deleteIdentifier` /
  `unfreeze` (`ManagedIdentifierResult`, `202 approval_requested`), `links().verify`.
- `FoxLoginErrors`: constants for `strong_factor_required`, `link_stale`,
  `requirements_pending`, `identifier_taken`, `identifier_change_required`, `last_identifier`,
  `required_identifier`, `identifiers_frozen`, `labels_not_allowed`,
  `missing_identifier`, `plan_limit`, `custom_field_not_deletable`, `invalid_phone`,
  `invalid_username`.

### Other

- **Frontend and server entry points.** `app.foxlogin.frontend.FoxLoginFrontend` is the core
  client (configuration, sign-up, password and email-code sign-in, password reset, `verifyMfa`,
  tokens, profile, sign-out, checks, discovery). Features are separate packages of static functions
  that take the core client first: `app.foxlogin.frontend.social.Social`,
  `.magiclink.MagicLink`, `.passkeys.Passkeys`, `.mfa.Mfa`, `.sms.Sms`, `.hosted.Hosted`,
  `.invitations.Invitations`. The core references none of them (nor the server side), so R8 /
  ProGuard leave unused features out. `app.foxlogin.server.FoxLoginServer` is the Management API
  client under its server name (a `FoxLoginAdmin`) with `verifyToken`.
- `FoxLoginClient` keeps every method, now built on the core and the feature classes;
  `frontend()` returns its core client. `FoxLoginAdmin` and `TokenVerifier` are unchanged.
- `Social.handleRedirect` handles social returns only; magic links have
  `MagicLink.handleMagicLinkRedirect`. `FoxLoginClient.handleRedirect` still does both.
- `FOXLOGIN_BASE_URL` environment variable: the deployment root (e.g.
  `https://api-staging.foxlogin.app`) where the discovery document is read, for
  `FoxLoginClient` (region hosts come from the document), `FoxLoginAdmin` (also the Management
  API base) and `TokenVerifier`. Explicit `baseUrl` / `discoveryUrl` options win; then the
  variable; then the built-in hosts.

## 0.11.0-beta.2 — 2026-12-13

Pre-release. Covers the additions of SDK contract 0.11 (username sign-in, server-side token
verification, organization claim links).

- Client: new `signInWithIdentifier(identifier, password)` sends `{identifier, password}`: the
  email, or the username where the application's `sign_in.username` is on. An identifier without
  `@` is located by username (`POST /v1/client/locate` with `{username}`) when username sign-in
  is on. `signIn(email, password)` keeps sending `email`. `AppConfig.SignIn.username()` exposes
  `sign_in.username` from the app info.
- Management: `admin.tokens().verify(appId, token)` (`POST /v1/applications/{appId}/tokens/verify`,
  returns `TokenVerification`): server only, a fallback for platforms that cannot verify an
  algorithm locally; `TokenVerifier` stays the default and already verifies ML-DSA-44.
  `admin.applications().create(..., tokenAlg)` sends `token_alg` (`EdDSA` or `ML-DSA-44`).
  New `admin.applications().update(appId, ApplicationUpdate)` (`PATCH /v1/applications/{appId}`),
  with `ApplicationUpdate.builder().usernameSignIn(true)`. New
  `admin.organization().claimLink()` (`POST /v1/claim-link`, returns `ClaimLink`).
- New error codes passed through as `FoxLoginException.getCode()`: `required_after_users`,
  `username_field_off`, `secret_key_in_browser`, `already_claimed`, `not_agent_account`,
  `claim_not_found`, `agent_sign_ups_closed`.
- README: an AI agent can start with the MCP server at `https://api.foxlogin.app/mcp` (tool
  `create_account`, no key).

## 0.11.0-beta.1 — 2026-12-11

Pre-release. Covers the SDK contract 0.11: hosts and paths come from the discovery document.

- The SDK reads `GET /.well-known/foxlogin-configuration` on first use (end-user client: from
  the entry host; Management API client and token verification: from `https://api.foxlogin.app`;
  option `discoveryUrl`) and sends every call where it says: region hosts, the Management API
  host, and the method and path of every typed method. A region or path added later is used
  without an update. Calls after sign-in still go to the account's region, read from the
  document.
- Cached for `max-age` (300 s) in memory and, for the end-user client, in the `SessionStorage`;
  then revalidated in the background with `If-None-Match`. A failed fetch (network, `5xx`, not a
  version-1 document, a host outside `foxlogin.app`) never fails a call: last good copy, then the
  built-in defaults; no new attempt for 30 s.
- Host check: every host of the document must be `https` on `foxlogin.app`; new option
  `allowedHosts` (and the hosts of `baseUrl`, `discoveryUrl`, `regionHosts`) widen it; `http`
  only for `localhost`/`127.0.0.1` and only when explicitly allowed.
- New `request(operationId, params, query, body)` on `FoxLoginClient` and `FoxLoginAdmin`, and
  `operationUrl(...)` on the client, for operations without a typed method. New error codes
  `unknown_operation`, `operation_not_callable`. New `discoveryDocument()`,
  `refreshDiscovery()`, `DiscoveryDocument`.
- A region whose status in the document is not `active` gets no new sign-ups (they go to the
  entry host); existing sessions there keep working.
- `TokenVerifier` takes its key sets from the document's `jwks_uris` (one failing set does not
  fail verification while another answered; an unknown `kid` refreshes the document first) and
  the issuer from its `issuer`. New `VerifyOptions.issuer`, `discoveryUrl`, `allowedHosts`.
  `jwksUrl` still selects one key set (no discovery then).

## 0.10.0-beta.1 — 2026-12-10

Pre-release. Covers the SDK contract 0.10.

- Calls after sign-in go to the account's region: refresh, sign-out, profile, two-factor
  setup, step-up, passkeys and SMS go to the host of the region the account lives in (the
  user's `region`, else the token's `rgn`, else the `usr_<region>_` id), whichever host the
  sign-in went to. Before, a stored session could keep the entry host (EU) for an account in
  TR and those calls were refused (`401 invalid_token`; a refused refresh signed out). A
  `409 wrong_region` on such a call is followed once and its host remembered. New
  `accountHost()`: that host, for your own calls with the access token.

Token verification:

- ML-DSA-44 (FIPS 204, RFC 9964 `AKP` keys) next to EdDSA, verified with BouncyCastle
  (`bcprov-jdk18on`, new dependency). The key is picked by `kid` and the token's `alg` must be
  that key's algorithm; tokens without `kid`, with `crit`/`b64`, with an empty `sub` or not yet
  valid (`nbf`, 60 s leeway) are refused.
- `VerifyOptions.algorithm(...)` pins the application's algorithm (`Application.tokenAlg()`):
  a token signed with the other one is refused. Anything but `EdDSA`/`ML-DSA-44` throws
  `invalid_option`.
- `VerifyOptions.verificationKeys(...)`, `TokenVerifier.parseJwksKeys(json)` and
  `VerificationKey` for keys of both algorithms; `keys(...)` (Ed25519 `PublicKey`s) still works.
- An unknown `kid` fetches the JWKS again at most every 30 seconds (was: on every miss). A JWKS
  that cannot be fetched throws `jwks_fetch_failed` (was `invalid_token`). `clearCache()`.
- `SessionClaims` gains `amr`, `authTime`, `mfa`, `mfaTime`, `email`, `emailVerified`; the
  8-argument constructor stays. `TokenVerifier.requireFreshAuth(claims, FreshAuthOptions)`
  throws `step_up_required` (403, `details.factor` `password` or `mfa`).

Client:

- Sign-up in steps: `startSignUp`, `checkSignUpCode`, `completeSignUp`.
- Password reset by link: `startPasswordReset(email, redirectUrl)`, `checkPasswordResetLink`,
  `confirmPasswordResetLink` (sent to the region the `prt_` token names).
- `stepUp(password, code)`: a fresh access token; the refresh token stays.
- Invitations: `lookupInvitation`, `acceptInvitation` (region of the `fit_` token, one
  `wrong_region` answer followed).
- `oauthSignInUrl(provider, ...)` for Google, Microsoft, GitHub and Apple (else
  `invalid_provider`). Magic links: `sendMagicLink`, `signInWithMagicLink`, and
  `handleRedirect` signs in on `fox_magic` without a state check. `fox_error` now reads "The
  sign-in did not finish (…)"; `email_not_verified` is not retryable either.
- SMS as a second factor: `sendMfaSmsCode`, `verifyMfa(mfaToken, code, factor)`, `setupSmsMfa`,
  `enableSmsMfa`, `sendSmsMfaCode`, `removeSmsMfa`. `SignInResult.MfaRequired` and
  `MfaSetupRequired` gain `factors()` (the one-argument constructors stay).
- Passkeys: registration, list, rename, delete, sign-in and passkey as a second factor.
- Hosted pages: `createPkce()`, `hostedSignInUrl`, `exchangeHostedCode`,
  `handleHostedRedirect` (state compared in constant time), `hostedSignOutUrl`. The stored
  session keeps its session id.
- `AppConfig` gains `signUp()`, `passwordReset()`, `passkeys()`, `signIn().magicLink()` and the
  Microsoft, GitHub and Apple providers (the older constructors stay).

Management API:

- `users().batch`, `users().listPasskeys`, `users().deletePasskey`.
- `invitations()`: `create`, `bulk`, `list`, `get`, `revoke`, `resend` (`InvitationOptions`).
- `providers()`: `list`, `get`, `update` (`ProviderUpdate`; secrets are write-only).
- `Application.tokenAlg()`.
### Labels are a string or a list of strings (breaking)

- New sealed interface `LabelValue` (`LabelValue.Single(value)` / `LabelValue.Multiple(values)`;
  `values()`, `asString()`, `isList()`, `contains(...)`, `LabelValue.of(...)`,
  `LabelValue.mapOf(...)`).
- **Breaking:** `User.labels()`, `InvitationInfo.labels()`, `UserInvitation.labels()`,
  `SessionClaims.labels()` and `InvitationOptions.labels()` return `Map<String, LabelValue>`
  (they returned `Map<String, String>`), and the constructors of those records take it. Before,
  a user, an invitation or a token with a list-valued label (a label group with
  `selection: multiple`) failed to decode. Migration: `labels().get("store").asString()` where
  the code read `labels().get("store")`.
- Not breaking: `users().create(...)` and `InvitationOptions.Builder.labels(...)` take
  `Map<String, ?>`; a value is a string, a list of strings or a `LabelValue`, so a
  `Map<String, String>` still compiles. Another value type throws `IllegalArgumentException`.

## 0.9.0 — 2026-12-04

Covers the JS SDK's 0.7.0, 0.8.0 and 0.9.0 (this SDK skipped 0.7.0 and 0.8.0).

- Two-factor: `setupTotp()`, `enableTotp(code)`, `disableTotp(code)` for the signed-in user.
  Sign-in can return `SignInResult.MfaSetupRequired` (application policy "required");
  `setupTotp(mfaToken)` and `enableTotp(code, mfaToken)` then finish the sign-in and store the
  session. `TotpEnabled.recoveryCodes()` is empty when the application turned them off.
  `SignInResult` is sealed: exhaustive `switch`es need the new case.
- Google: `handleRedirect(url, state)` reads the redirect URI and returns a
  `GoogleRedirectResult` (`Completed`, `CountryRequired`, or `ProfileRequired` with `fields` and
  `country` when the application requires fields Google does not give).
  `completeGoogleSignUp(ticket, country, profile)` sends them; `country` may be `null` when the
  redirect carried one; a malformed phone throws `invalid_field` before sending.
- `checkIp()`: the visitor's IP country and whether the application allows sign-up and sign-in
  from there (`IpCheck`). The server refuses with `ip_country_not_allowed` (403).
- `sendSmsCode(phone)` and `signInWithSms(phone, code)`: passwordless sign-in with an SMS code,
  sent to the region of the user with that phone number. A non-international number throws
  `invalid_field` before sending.

## 0.6.0 — 2026-12-04

This SDK skipped 0.5.0; its profile calls ship here.

- Multi-region: users are stored in their country's region. `signUp` sends to the region of
  `country` (and retries once at the right region on `wrong_region`); `signIn`, email codes and
  password reset ask `/v1/client/locate` first; refresh, sign-out, 2FA and profile calls go to
  the session's region; `exchangeGoogleCode(code, region)` exchanges at `fox_region`. New
  `regionForCountry(country)` and the builder's `regionHosts(...)`; `getAppConfig()` is cached
  and `AppConfig.regions()` holds the region map.
- `getProfile()` and `updateProfile(name, profile)`: the signed-in user reads and changes their
  own details (only fields the application marks "user can edit"); the stored user is updated.
- `Validators.isValidEmail`, `isValidPhone`, `normalizePhone`, `isValidUsername` (international
  phone numbers with the country code) and `checkAvailability(field, value)` for usernames and
  phone numbers. `signUp` rejects a malformed email or phone before sending.

## 0.4.0 — 2026-12-03

- Google sign-in: `FoxLoginClient.googleSignInUrl(redirectUri, state, country)`,
  `exchangeGoogleCode(code)` (the `fox_code` on the redirect URI; returns a `SignInResult` like
  `signIn`) and `completeGoogleSignUp(ticket, country)` for a new user whose country is needed.
  Works the same with Fox Login's Google app and with an application's own Google app.
- `getAppConfig()` returns an `AppConfig` with the application's sign-in methods, providers and
  user fields; `signUp(email, password, country, name, profile)` sends the values of those
  fields and `User.profile()` holds them. The 10-argument `User` constructor is kept.
- New error codes `method_disabled`, `missing_field`, `invalid_field` and `field_taken` arrive
  as `FoxLoginException`; `getDetails().get("field")` names the field.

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
