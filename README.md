# Fox Login — Java SDK

Official Java SDK for [Fox Login](https://foxlogin.app): end-user sign-up/sign-in, server-side
session token verification, and the management API. Built on `java.net.http.HttpClient` and
Jackson; no JWT library. Session tokens are verified with EdDSA (Ed25519, the JDK's own
`KeyFactory`/`Signature`) or ML-DSA-44 (FIPS 204, with BouncyCastle's `bcprov-jdk18on`, which the
JDK only has from Java 24 on). Targets Java 17.

## Install

Maven Central publishing (`app.foxlogin:foxlogin`) is prepared but not live yet. Until it is,
get the SDK from [JitPack](https://jitpack.io/#METANETSOFT/foxlogin-java), which builds it from
this repository's tags:

```xml
<repositories>
  <repository>
    <id>jitpack.io</id>
    <url>https://jitpack.io</url>
  </repository>
</repositories>

<dependency>
  <groupId>com.github.METANETSOFT</groupId>
  <artifactId>foxlogin-java</artifactId>
  <version>v1.12.1</version>
</dependency>
```

Gradle: `repositories { maven { url "https://jitpack.io" } }` and
`implementation "com.github.METANETSOFT:foxlogin-java:v1.12.1"`. (On Maven Central, and built
locally with `mvn install`, the coordinates are `app.foxlogin:foxlogin:1.12.1`.)

## Two entry points: frontend and server

| Import | Runs in | Key | What it has |
|---|---|---|---|
| `app.foxlogin.frontend.FoxLoginFrontend` | browser / mobile / desktop app | publishable `pk_live_…` | the core client: configuration, sign-up (one call and in steps), password and email-code sign-in, password reset, the second step with a code (`verifyMfa`), tokens and refresh, profile, sign-out, locate / availability / IP checks, discovery and `request` |
| `app.foxlogin.frontend.<feature>.<Feature>` | browser / app | publishable | one feature each, see below |
| `app.foxlogin.server.FoxLoginServer` | your backend only | secret `sk_live_…` or organization `fk_live_…` | the Management API client (`FoxLoginAdmin` under its server name) and token verification (`FoxLoginServer.verifyToken`) |

Each feature is a class of static functions that take the core client first. Use only the ones
the application needs: with R8 or ProGuard shrinking (Android, or a shrunk desktop build) the
classes of features it never calls are left out of the app. The core does not reference any
feature class, nor the server side.

| Package | Class | Functions |
|---|---|---|
| `app.foxlogin.frontend.social` | `Social` | `oauthSignInUrl` (Google, Microsoft, GitHub, Apple), `googleSignInUrl`, `handleRedirect` (social returns only), `exchangeGoogleCode`, `completeGoogleSignUp` |
| `app.foxlogin.frontend.magiclink` | `MagicLink` | `sendMagicLink`, `handleMagicLinkRedirect`, `signInWithMagicLink`, `signInWithMagicLinkCode` |
| `app.foxlogin.frontend.passkeys` | `Passkeys` | `startPasskeySignIn`, `finishPasskeySignIn`, `startPasskeyRegistration`, `finishPasskeyRegistration`, `listPasskeys`, `renamePasskey`, `deletePasskey`, `startPasskeyMfa`, `finishPasskeyMfa` |
| `app.foxlogin.frontend.mfa` | `Mfa` | `setupTotp`, `enableTotp`, `disableTotp`, `setupSmsMfa`, `enableSmsMfa`, `sendMfaSmsCode`, `sendSmsMfaCode`, `removeSmsMfa`, `stepUp` |
| `app.foxlogin.frontend.sms` | `Sms` | `sendSmsCode`, `signInWithSms` |
| `app.foxlogin.frontend.hosted` | `Hosted` | `createPkce`, `hostedSignInUrl`, `handleHostedRedirect`, `exchangeHostedCode`, `hostedSignOutUrl` |
| `app.foxlogin.frontend.invitations` | `Invitations` | `lookupInvitation`, `acceptInvitation` |

```java
// App (frontend)
import app.foxlogin.GoogleRedirectResult;
import app.foxlogin.frontend.FoxLoginFrontend;
import static app.foxlogin.frontend.social.Social.handleRedirect;
import static app.foxlogin.frontend.social.Social.oauthSignInUrl;

FoxLoginFrontend fox = FoxLoginFrontend.builder("pk_live_eu_...").build();
fox.signIn("ada@example.com", "s3cret!");
String url = oauthSignInUrl(fox, "github", "https://your.app/auth/callback", state, null);
// on https://your.app/auth/callback:
GoogleRedirectResult result = handleRedirect(fox, callbackUrl, state);
```

```java
// Backend (server)
import app.foxlogin.SessionClaims;
import app.foxlogin.User;
import app.foxlogin.server.FoxLoginServer;

SessionClaims claims = FoxLoginServer.verifyToken(bearerToken);
FoxLoginServer fox = FoxLoginServer.builder(System.getenv("FOXLOGIN_SECRET_KEY")).build();
User user = fox.users().get("app_...", claims.sub());
```

`FoxLoginClient` stays: it is `FoxLoginFrontend` with every feature as a method
(`fox.listPasskeys()` instead of `Passkeys.listPasskeys(fox)`), and its `handleRedirect` handles
both social returns and magic links. `fox.frontend()` gives its core client for the feature
functions. The examples below use it; each method has the same-named function in the class above.
`FoxLoginAdmin` and `TokenVerifier` stay too: `FoxLoginServer` is a `FoxLoginAdmin`.

## Quick start — client (end user)

```java
import app.foxlogin.FoxLoginClient;
import app.foxlogin.SignInResult;
import app.foxlogin.User;

FoxLoginClient fox = FoxLoginClient.builder("pk_live_eu_...").build();

fox.signUp("ada@example.com", "s3cret!", "TR", "Ada Lovelace");
// ... user receives a verification code by email ...
SignInResult result = fox.verifySignUp("ada@example.com", "123456");

if (result instanceof SignInResult.SignedIn signedIn) {
    User user = signedIn.user(); // signed in, session is already stored
} else if (result instanceof SignInResult.MfaRequired mfaRequired) {
    // ask the user for their TOTP/recovery code, then:
    User user = fox.verifyMfa(mfaRequired.mfaToken(), "123456"); // signs in, session is stored
}

String accessToken = fox.getToken(); // refreshes automatically when near expiry
// send accessToken to your backend as `Authorization: Bearer <accessToken>`

fox.onChange(state -> {
    if (state instanceof app.foxlogin.AuthState.SignedIn signedIn) {
        System.out.println("signed in as " + signedIn.user().email());
    } else {
        System.out.println("signed out");
    }
});

fox.signOut();
```

`signIn`, `verifySignUp`, `signInWithCode` and `confirmPasswordReset` all return this
`SignInResult`: `SignedIn` when no second factor is configured, `MfaRequired` when the user has
TOTP on — nothing is stored until `verifyMfa` succeeds — or `MfaSetupRequired` when the
application requires 2FA and the user has none yet (see "Two-factor authentication").

### Sign in with a username

Where the application has username sign-in on (`fox.getAppConfig().signIn().username()`),
`signInWithIdentifier` takes the email or the username and sends `{identifier, password}`. An
identifier without `@` is located by username (`POST /v1/client/locate` with `{username}`), so the
call goes to the user's region. A wrong or unknown username fails like a wrong password
(`invalid_credentials`). `signIn(email, password)` keeps working.

```java
SignInResult result = fox.signInWithIdentifier("ada", "s3cret!"); // or "ada@example.com"
```

### Email, phone or username (flexible sign-in identifiers)

A user signs in with an email, a phone number (E.164) or a username; the email may be missing
(`User.email()` is `null`, see `phone()`, `username()` and `identifiers()`). The sign-in box rule
is the server's (`Validators.identifierKind`): `@` → email, `+` and digits → phone, a national
number → phone when the application sets `identifiers.default_calling_code`, else username.
`fox.getAppConfig().identifiers()` says which kinds sign-up takes (`off`, `optional`,
`required`) and the calling code (`label_groups` is gone).

```java
// One-call sign-up: a code goes to the email (if given) or the phone.
SignUpOutcome out = fox.signUp(SignUpRequest.builder("TR").phone("+905321234567").password("s3cret!").build());
if (out.verificationSent()) {                       // out.channel(): "email" | "phone"
    fox.verifySignUp(IdentifierInput.phone("+905321234567"), "123456");
}
// Username only: signed in at once (out.signIn()).
fox.signUp(SignUpRequest.builder("DE").username("ada").password("s3cret!").build());

fox.signInWithIdentifier("0532 123 45 67", "s3cret!"); // email, phone or username
fox.sendIdentifierSignInCode("+905321234567");          // POST /v1/client/sign_in/code (email code or SMS)
fox.signInWithIdentifierCode("+905321234567", "111111");
fox.startPasswordResetWithIdentifier("+905321234567", null); // phone: SMS code
fox.confirmPasswordResetWithIdentifier("+905321234567", "222222", "n3w-pass");
String host = fox.hostForIdentifier("ada");             // region host (locate), cached
```

Sign-up steps take an `IdentifierInput` (`email`, `phone`, `username` or `identifier`):
`startSignUp(who, country)`, `checkSignUpCode(who, code)`, `completeSignUp(SignUpRequest, code)`.
Users cannot pick labels at sign-up any more (`400 labels_not_allowed`): see "Let users choose a
label" under the Management API.

### Requirements (a restricted sign-in)

A right password can still owe something: missing required fields (`data_required`), an
identifier to add or verify (`verification_required`), 2FA setup (`mfa_setup_required`). Then
the sign-in returns `SignInResult.Requirements` and stores **nothing**: its
`requirementsToken()` works only for the profile, identifier add / verify, and
`completeRequirements`; every other call and every server verifier answers
`403 requirements_pending`.

```java
if (result instanceof SignInResult.Requirements req) {
    req.fields();       // missing field keys       (details.fields)
    req.identifiers();  // identifier kinds to add  (details.identifiers)
    req.verify();       // values to verify         (details.verify)
    fox.updateRequirementsProfile(req.requirementsToken(), "Ada", Map.of("team", "core"));
    SignInResult done = fox.completeRequirements(req.requirementsToken()); // SignedIn, or Requirements again
}
```

### Managing identifiers (add, change, delete)

Any change needs a strong factor enrolled (authenticator app, passkey or recovery codes), else
`403 strong_factor_required` (`details.factors`). A change runs in steps: the strong factor
(SMS / email codes never count), then for an email or phone add/change a code to the new value.
Deleting any identifier, or adding/changing a username, needs the factor only. No code goes to
the old value: the strong factor proves the account. The first email or phone of an account with
no verified channel needs only the new code.

```java
IdentifierList list = fox.listIdentifiers();     // identifiers, factors, frozen
IdentifierChange c = fox.startIdentifierChange("change", "email", "idn_…", "new@example.com");
// c.steps(): factor, new_code
fox.submitFactor(c.id(), StrongFactor.totp("222222")); // or recoveryCode(…), passkey(token, credential)
fox.confirmIdentifierChange(c.id(), "333333");   // the code sent to the new value
fox.makeIdentifierPrimary("idn_…");
fox.disputeIdentifierChange(tokenFromNotice);    // "this wasn't me": freezes (423 identifiers_frozen)
fox.restoreIdentifierDispute("dsp_…", StrongFactor.totp("444444"));
```

Also `resendIdentifierChangeCode`, `cancelIdentifierChange`, `passkeyOptionsForChange`; the same
functions are `app.foxlogin.frontend.identifiers.Identifiers`. `submitOldCode` is deprecated:
only changes started before 2026-12-15 carry an `old_code` step. Errors: `last_identifier`,
`required_identifier`, `identifier_taken` (409), `plan_limit` (402), `identifiers_frozen` (423).
`updateProfile` can no longer change `phone` / `username` / `email`
(`409 identifier_change_2fa_required`, `details`: `field`, `factors` — the strong factors the
account has, empty means set one up first — and `steps` `["factor", "new_code"]`).

### Passwordless sign-in and password reset

```java
fox.sendSignInCode("ada@example.com"); // always {"status": "code_sent"}
SignInResult result = fox.signInWithCode("ada@example.com", "123456");

fox.startPasswordReset("ada@example.com"); // always {"status": "code_sent"}
SignInResult reset = fox.confirmPasswordReset("ada@example.com", "654321", "new-s3cret!");
// confirmPasswordReset ends every other session
```

The region is read from the publishable key (`pk_live_eu_...` -> `eu`); you never pass it
yourself. Override the host with `.baseUrl(...)` on the builder (tests, self-hosting). By
default the session lives only in memory (`MemorySessionStorage`); implement `SessionStorage` to
persist it (Keychain, Android Keystore / EncryptedSharedPreferences, an encrypted file, ...) and
pass it to `.storage(...)`.

`getToken()` is safe to call from multiple threads concurrently: if a refresh is already in
flight, every caller shares its result instead of racing another refresh (refresh tokens
rotate, so two parallel refreshes would otherwise look like reuse and end the session).

### Where users are stored

You never pick a region. Each user is stored in the region of the country they choose at
sign-up (Türkiye -> TR, every other country -> EU), and the SDK sends every call to the right
place: sign-up to the country's region, sign-in and codes to the region that has the address,
every call after sign-in (refresh, sign-out, profile, 2FA, step-up, passkeys, SMS) to the region the account lives in (`accountHost()` names its host). Your code is the same for
every user. `fox.regionForCountry("TR")` tells you the region; for tests or self-hosting,
override hosts with `.regionHosts(Map.of("EU", "http://localhost:8081", "TR", "http://localhost:8082"))`.

### Check input before sending

```java
import app.foxlogin.Validators;

Validators.isValidEmail("ayse@anka.com.tr");      // true
Validators.normalizePhone("+90 532 123 45 67");   // "+905321234567" (the country code is required)
Validators.isValidPhone("0532 123 45 67");        // false
Validators.isValidUsername("ece_k");              // true
Availability a = fox.checkAvailability("username", "ece"); // a.available()
```

`checkAvailability` works for usernames and phone numbers (unique in the application across all
regions). Email addresses are never checked this way, so nobody can find out which addresses
have accounts. `signUp` throws `invalid_email` / `invalid_field` (status 0) for a malformed email
or phone before sending anything.

### Sign in with Google

```java
// Sign-in page: redirect the browser (the redirect URI must be listed under Redirect URLs).
String state = UUID.randomUUID().toString();          // keep it in the user's session
Pkce pkce = FoxLoginClient.createPkce();              // keep pkce.codeVerifier() there too
response.sendRedirect(fox.googleSignInUrl("https://your.app/auth/callback", state, null, pkce.codeChallenge()));

// https://your.app/auth/callback — pass the full URL and the state and verifier you kept:
GoogleRedirectResult r = fox.handleRedirect(fullRequestUrl, state, codeVerifier); // null: not a Fox Login return
if (r instanceof GoogleRedirectResult.Completed c) {
    SignInResult result = c.result(); // SignedIn, MfaRequired or MfaSetupRequired
} else if (r instanceof GoogleRedirectResult.CountryRequired cr) {
    fox.completeGoogleSignUp(cr.ticket(), "TR"); // ask the user first
} else if (r instanceof GoogleRedirectResult.ProfileRequired pr) {
    // The application requires fields Google doesn't give (pr.fields(), e.g. ["username"]).
    // Ask for them (and the country when pr.country() is null); fix errors and send again.
    fox.completeGoogleSignUp(pr.ticket(), pr.country() != null ? null : "TR", Map.of("username", "ada"));
}
// fox_error (e.g. "access_denied") throws FoxLoginException with that code; a different state
// throws "invalid_state".
```

`exchangeGoogleCode(foxCode, foxRegion)` still works if you read the query parameters yourself.

Whether Google shows Fox Login's app or your own Google app is set in the dashboard; the code is
the same in both cases.

### Sign in with an SMS code

```java
// Dashboard › Login settings › SMS. Users need a phone number in their profile.
fox.sendSmsCode("+905321234567");          // always {"status": "code_sent"}
SignInResult r = fox.signInWithSms("+905321234567", code);
```

The SDK finds the region of the user with that number and sends both calls there. A number
without the country code throws `invalid_field` (status 0) before anything is sent.

### Only some countries (IP check)

```java
// Dashboard › Login settings › General: "Only listed countries" + IP check (sign-up, sign-in).
IpCheck ip = fox.checkIp(); // IpCheck[country=US, signUpAllowed=false, signInAllowed=true, ipCheck=true]
if (!ip.signUpAllowed()) showMessage("Sign-up is not available in your country.");
// The server refuses anyway with FoxLoginException code "ip_country_not_allowed" (403).
```

### Two-factor authentication

```java
// The signed-in user turns 2FA on in their settings:
TotpSetup setup = fox.setupTotp();                      // show setup.otpauthUrl() as a QR code
List<String> codes = fox.enableTotp(code).recoveryCodes(); // first code from the app; show the codes once
fox.disableTotp(code);

// Application policy "required" (dashboard › Login settings › 2FA): a user without 2FA
// sets it up during sign-in, before getting a session.
SignInResult r = fox.signIn(email, password);
if (r instanceof SignInResult.MfaSetupRequired m) {
    TotpSetup s = fox.setupTotp(m.mfaToken());
    TotpEnabled done = fox.enableTotp(code, m.mfaToken()); // signed in; done.user() is the user
}
```

`recoveryCodes()` is empty when the application turned recovery codes off.

### Sign-up fields

```java
AppConfig app = fox.getAppConfig(); // sign-in methods, providers and user fields of the application
// app.userFields().fields().get("username").mode() equals "required" -> show a required username input
fox.signUp(email, password, "TR", name, Map.of("username", "ayse", "plan", "pro"));
```

A missing or invalid field throws `FoxLoginException` with code `missing_field` /
`invalid_field` (400) or `field_taken` (409); `e.getDetails().get("field")` names the field. A
sign-in method that is off answers `method_disabled` (403). `User.profile()` holds the field
values.

### Users edit their profile

```java
User me = fox.getProfile();
fox.updateProfile("Ece", Map.of("username", "ece")); // only "user can edit" fields
```

`updateProfile` errors: `field_not_editable`, `missing_field`, `invalid_field` (400),
`field_taken` (409); both calls throw `signed_out` (401) when nobody is signed in.

### Sign-up in steps, reset links and other providers

```java
// Sign-up in three steps: email first, then the code, then the password and fields.
fox.startSignUp(email, "TR");                         // emails a code (always "verification_sent")
fox.checkSignUpCode(email, code);                     // optional: "code_valid", the code stays usable
SignInResult r = fox.completeSignUp(email, code, password, "Ayşe", Map.of("username", "ayse"));

// Password reset by link (AppConfig.passwordReset().method() equals "link"): the email links to
// your page with ?token=prt_...
fox.startPasswordReset(email, "https://app.example/reset");
fox.checkPasswordResetLink(token);                    // "valid", or invalid_token
fox.confirmPasswordResetLink(token, newPassword);     // signs in

// Google, Microsoft, GitHub and Apple start the same way and return to handleRedirect.
String url = fox.oauthSignInUrl("github", "https://app.example/callback", state, null);
GoogleRedirectResult back = fox.handleRedirect(currentUrl, state);
```

`fox_error` on the return throws `FoxLoginException` with that code ("The sign-in did not
finish (…)"); `access_denied` and `email_not_verified` are not retryable.

A sign-in can ask for a second factor: `SignInResult.MfaRequired.factors()` lists the user's
factors (`totp`, `sms`, `passkey`). For SMS, `fox.sendMfaSmsCode(mfaToken)` then
`fox.verifyMfa(mfaToken, code, "sms")`. SMS as a second factor is set up with
`setupSmsMfa(phone, mfaToken)` and `enableSmsMfa(code, mfaToken)` (`mfaToken` `null` for the
signed-in user), and removed with `sendSmsMfaCode()` and `removeSmsMfa(code)`.

### Magic links

The email carries a link to your redirect URI (with `fox_magic` and `fox_region`) and a six-digit
code. Both work once, for 15 minutes, and only for the client that asked (PKCE, S256).

**App or desktop: one client with a persistent storage.** `sendMagicLink` makes the PKCE verifier
and keeps it in the client's `SessionStorage` for 15 minutes; the sign-in calls use it and remove
it after a successful sign-in. With the default `MemorySessionStorage` the verifier is lost when
the app restarts before the link is opened.

```java
FoxLoginClient fox = FoxLoginClient.builder("pk_live_eu_...").storage(myStorage).build();
fox.sendMagicLink(email, "https://app.example/callback");       // always "link_sent"

// When the link opens your app or page:
GoogleRedirectResult back = fox.handleRedirect(currentUrl);     // GoogleRedirectResult.Completed

// The email was opened on another device: the user types its six-digit code here.
SignInResult r = fox.signInWithMagicLinkCode(email, "482913");
```

Asking for another link keeps the verifier, so an earlier link still works.

**Web backend: keep the verifier in the visitor's own session.** One client must not be shared by
several visitors with the stored verifier: they would all use the same one, and a link one visitor
asked for would sign in another. Make a pair per visitor and pass it in; the client then stores no
verifier. The client also holds the signed-in user, so make one per request.

```java
import app.foxlogin.frontend.magiclink.MagicLink;

Pkce pkce = FoxLoginClient.createPkce();
httpSession.setAttribute("magic_verifier", pkce.codeVerifier()); // server side, this visitor only
fox.sendMagicLink(email, "https://app.example/callback", pkce.codeChallenge());

// On https://app.example/callback, in the same visitor's session:
String verifier = (String) httpSession.getAttribute("magic_verifier");
SignInResult r = MagicLink.handleMagicLinkRedirect(fox.frontend(), currentUrl, verifier);
// or with the code from the email:
SignInResult c = fox.signInWithMagicLinkCode(email, "482913", verifier);
```

| Code | Meaning |
|---|---|
| `link_other_browser` (400) | The link is good, but this client did not ask for it. Nobody is signed in and the link stays usable: ask the user to open it where they asked for it, or to enter the six-digit code there |
| `magic_link_not_started` (0) | `signInWithMagicLinkCode` without a verifier: no link was asked for here in the last 15 minutes. Nothing was sent; send a new link |
| `invalid_link` (400) | The link was used, has expired or is wrong |
| `invalid_code` | Wrong six-digit code |
| `too_many_wrong_codes` | Wait `getRetryAfter()` seconds; the link itself keeps working |

### Passkeys

Java has no WebAuthn prompt of its own: hand `PasskeyChallenge.options()` to the platform's
authenticator (in a browser `navigator.credentials.create` / `.get` with its `publicKey`) and
send the credential's JSON back (any value Jackson can serialise, such as a `JsonNode`).

```java
PasskeyChallenge c = fox.startPasskeyRegistration();   // signed in
Passkey p = fox.finishPasskeyRegistration(c.passkeyToken(), credentialJson, "Laptop");
fox.listPasskeys(); fox.renamePasskey(p.id(), "Work"); fox.deletePasskey(p.id());

PasskeyChallenge s = fox.startPasskeySignIn();         // no email typed
fox.finishPasskeySignIn(s.passkeyToken(), credentialJson);

// As the second factor of a sign-in whose factors() contain "passkey":
PasskeyChallenge m = fox.startPasskeyMfa(mfaToken);
fox.finishPasskeyMfa(mfaToken, m.passkeyToken(), credentialJson);
```

### Invitations

An invited person opens your page with `?token=fit_...`:

```java
InvitationInfo info = fox.lookupInvitation(token);    // application, email, fields, password rule
SignInResult r = fox.acceptInvitation(token, info.password().required() ? password : null, name, profile);
```

When `AppConfig.signUp().mode()` is `invitation_only`, hide the sign-up form.

### Hosted pages

Fox Login can host the sign-in, sign-up and reset pages. Use PKCE (S256) and a state:

```java
Pkce pkce = FoxLoginClient.createPkce();               // keep pkce.codeVerifier() and state server-side
String url = fox.hostedSignInUrl("https://app.example/callback", state, pkce.codeChallenge(), "sign-in", "en");

// On https://app.example/callback?code=...&state=...&fox_region=...
SignInResult r = fox.handleHostedRedirect(currentUrl, state, pkce.codeVerifier(), "https://app.example/callback");

String signOut = fox.hostedSignOutUrl("https://app.example/", null, null); // null without a session id
```

A different `state` throws `invalid_state` (400) before anything is sent; the code is exchanged
at `POST /v1/client/hosted/token` on the region host named by `fox_region`.

### Step-up before sensitive actions

When your backend answers `step_up_required` (see below), the user confirms it is them and the
request is sent again:

```java
StepUpResult up = fox.stepUp(password, null);          // or fox.stepUp(null, totpOrSmsCode)
```

The stored access token is replaced with a fresh one; the refresh token stays.

## Quick start — server (token verification)

```java
import app.foxlogin.TokenVerifier;
import app.foxlogin.SessionClaims;
import app.foxlogin.FoxLoginException;

TokenVerifier verifier = new TokenVerifier();

try {
    SessionClaims claims = verifier.verify(accessToken);
    // claims.sub() -> user id, claims.rgn() -> region, claims.sid() -> session id, ...
} catch (FoxLoginException e) {
    // e.getCode() == "invalid_token" | "wrong_application"
}
```

Restrict a token to one application:

```java
import app.foxlogin.VerifyOptions;

SessionClaims claims = verifier.verify(accessToken, VerifyOptions.builder()
        .applicationId("app_123")
        .build());
```

`TokenVerifier` fetches the JWKS from `https://api.foxlogin.app/.well-known/jwks.json` by
default (override with `VerifyOptions.builder().jwksUrl(...)`) and caches it for an hour; a
token whose `kid` isn't in the cached set fetches it again, at most every 30 seconds. A JWKS that
cannot be fetched throws `jwks_fetch_failed`.

The key is picked by the token's `kid`, and the token's `alg` must be the algorithm of that key:
`EdDSA` (Ed25519) or `ML-DSA-44` (FIPS 204, RFC 9964 `AKP` keys, verified with BouncyCastle).
Everything else, including `"none"`, `HS256` and `RS256`, is refused before any signature is
examined, as are tokens without a `kid` or with `crit`/`b64`. Then issuer, expiry and not-before
(60 s leeway) and a non-empty subject are checked.

Pin the application's algorithm, so a token signed with the other one is refused even though its
key is in the key set (`Application.tokenAlg()` from the management API names it):

```java
SessionClaims claims = verifier.verify(accessToken, VerifyOptions.builder()
        .applicationId("app_123")
        .algorithm(VerificationKey.ML_DSA_44)   // or VerificationKey.EDDSA
        .build());
```

Offline or in tests, pass keys instead of fetching them:
`VerifyOptions.builder().verificationKeys(TokenVerifier.parseJwksKeys(jwksJson))` (both
algorithms) or `.keys(Map.of(kid, ed25519PublicKey))`.

Claims carry how the user authenticated: `amr()`, `authTime()`, `mfa()`, `mfaTime()`, `email()`,
`emailVerified()` (empty / `null` / `false` in tokens from older servers). Before a sensitive
action, demand a recent authentication:

```java
TokenVerifier.requireFreshAuth(claims, FreshAuthOptions.builder()
        .maxAge(Duration.ofMinutes(5))   // signed in at most 5 minutes ago
        .mfa(true)                       // with a second factor
        .build());
// throws FoxLoginException code "step_up_required" (403), getDetails().get("factor") "password" or "mfa":
// send it to the client, which calls fox.stepUp(...) and retries.
```

### Spring Boot: `foxlogin-spring-boot`

A separate artifact. `app.foxlogin:foxlogin` itself has no Spring dependency, so apps that do
not use Spring Boot never compile or ship any of it. Add the module next to the SDK (built
locally with `mvn -f pom-modules.xml install`, the coordinates are
`app.foxlogin:foxlogin-spring-boot:1.12.1`):

```xml
<dependency>
  <groupId>app.foxlogin</groupId>
  <artifactId>foxlogin-spring-boot</artifactId>
  <version>1.12.1</version>
</dependency>
```

It auto-configures (servlet Spring MVC applications) a filter that reads the access token from
`Authorization: Bearer …`, else from the `foxlogin_token` cookie, verifies it and sets the claims
on the request. Without a valid token a protected request is answered with `401` and
`{"error": {"code": "signed_out" | "invalid_token" | "wrong_application", "message": …}}`
(`403 requirements_pending` for a restricted token); a failed label or freshness check answers
`403` (`forbidden` / `step_up_required`), the same answers as the other Fox Login SDKs.

```properties
foxlogin.application-id=app_...
# answered with 401 without a valid token (Spring path patterns)
foxlogin.protected-paths=/api/**
```

```java
import app.foxlogin.SessionClaims;
import app.foxlogin.spring.FoxLoginRequired;
import app.foxlogin.spring.FoxUser;

@RestController
class StoreController {
    @GetMapping("/api/me")
    Map<String, Object> me(@FoxUser SessionClaims user) {
        return Map.of("id", user.sub());
    }

    @FoxLoginRequired(label = "role", anyOf = {"admin", "owner"})
    @DeleteMapping("/stores/{id}")
    void delete(@PathVariable String id) { ... }

    @FoxLoginRequired(maxAgeSeconds = 300, mfa = true)
    @PostMapping("/payouts")
    void payout() { ... }
}
```

- `foxlogin.application-id` is required (startup fails without it), unless
  `foxlogin.multi-app=true` for a backend that serves several of your own applications and checks
  `SessionClaims.app()` itself. Other properties: `cookie-name` (empty reads the header only),
  `discovery-url`, `issuer`, `jwks-url`, `algorithm`, `allowed-hosts`, `enabled`.
- Requests outside `protected-paths` always go on; `@FoxUser` is then `null` when signed out.
  `@FoxLoginRequired` on a controller or method answers 401/403 itself.
- `FoxLoginAuth.claims(request)` reads the claims anywhere (attribute `foxlogin.claims`).
- Replace any part by declaring your own bean: `TokenVerifier`, `VerifyOptions` (e.g. with
  pinned keys in tests), `FoxLoginAuth`.

## Management API (server, secret key)

Pass a secret key (`sk_live_...`) for one application, or an organization API key
(`fk_live_...`) for all applications.

```java
import app.foxlogin.FoxLoginAdmin;
import app.foxlogin.Application;
import app.foxlogin.User;

// A secret key belongs to one application. Copy it from the application's API keys tab.
FoxLoginAdmin admin = FoxLoginAdmin.builder(System.getenv("FOXLOGIN_SECRET_KEY")).build();
User user = admin.users().create("app_...", "a@b.com", "DE", null, null, null, false);
```

A secret key works only inside its own application, within the role you gave it (Full access,
Read and write users, Read only). For work across applications, such as creating a new
application, use an organization API key (`fk_live_...`, page "API keys" in the dashboard):

```java
FoxLoginAdmin org = FoxLoginAdmin.builder(System.getenv("FOXLOGIN_API_KEY")).build();
Application app = org.applications().create("My App", "EU", null, null, null);
```

Keep both keys on the server only. The management client is namespaced as
`admin.applications()` / `admin.users()`, mirroring the TypeScript reference SDK's
`admin.applications.*` / `admin.users.*`.

| Method | HTTP |
|---|---|
| `admin.applications().create(name, region, sector, userCountries, countryRestriction)` | `POST /v1/applications` |
| `admin.applications().list()` | `GET /v1/applications` |
| `admin.applications().get(appId)` | `GET /v1/applications/{appId}` |
| `admin.users().create(appId, email, country, name, labels, password, emailVerified)` | `POST /v1/applications/{appId}/users` |
| `admin.users().get(appId, userId)` | `GET /v1/applications/{appId}/users/{userId}` |

Also in 0.10:

| Method | HTTP |
|---|---|
| `admin.users().batch(appId, ids)` | `POST /v1/applications/{appId}/users/batch` |
| `admin.users().listPasskeys(appId, userId)` / `deletePasskey(appId, userId, passkeyId)` | `GET` / `DELETE /v1/applications/{appId}/users/{userId}/passkeys[/{id}]` |
| `admin.invitations().create(appId, email, country, name, profile, options)` | `POST /v1/applications/{appId}/invitations` |
| `admin.invitations().bulk(appId, emails, country, options)` | `POST /v1/applications/{appId}/invitations/bulk` |
| `admin.invitations().list(appId, status, email, limit, cursor)` | `GET /v1/applications/{appId}/invitations` |
| `admin.invitations().get` / `revoke` / `resend(appId, invitationId)` | `GET /invitations/{id}`, `POST …/revoke`, `POST …/resend` |
| `admin.providers().list(appId)` / `get(appId, provider)` | `GET /v1/applications/{appId}/providers[/{provider}]` |
| `admin.providers().update(appId, provider, ProviderUpdate)` | `PUT /v1/applications/{appId}/providers/{provider}` |

Flexible sign-in identifiers:

| Method | HTTP |
|---|---|
| `admin.users().create(appId, UserCreate.builder(country).phone(…).username(…).build())` | `POST /v1/applications/{appId}/users` (email, phone, username, `email_verified`, `phone_verified`; at least one identifier) |
| `admin.users().setLabels(appId, userId, labels)` | `PUT /v1/applications/{appId}/users/{userId}/labels` |
| `admin.users().listIdentifiers(appId, userId)` | `GET …/users/{userId}/identifiers` |
| `admin.users().addIdentifier(appId, userId, kind, value, verified)` | `POST …/users/{userId}/identifiers` |
| `admin.users().updateIdentifier(appId, userId, id, changes)` / `deleteIdentifier(appId, userId, id)` | `PATCH` / `DELETE …/identifiers/{id}` |
| `admin.users().unfreeze(appId, userId)` | `POST …/users/{userId}/unfreeze` |
| `admin.links().verify(token, expectEmail, expectUserId)` | `POST /v1/links/verify` (`410 link_stale`) |

The owner identifier calls return `ManagedIdentifierResult`: a Support member's key creates an
approval request instead (`202`, `approvalRequested()`, `request()`). A user update can no
longer change identifiers (`409 identifier_change_required`).

**Let users choose a label.** End users cannot pick labels at sign-up any more. Show the choices
in your app, send the choice to your backend, and set it there with the secret key:

```java
// your backend, after checking the user's session token
FoxLoginServer server = FoxLoginServer.builder(System.getenv("FOXLOGIN_SECRET_KEY")).build();
SessionClaims claims = FoxLoginServer.verifyToken(bearer);
server.users().setLabels("app_…", claims.sub(), Map.of("plan", choice));
```

Also in 0.11:

| Method | HTTP |
|---|---|
| `admin.applications().create(name, region, sector, userCountries, countryRestriction, tokenAlg)` | `POST /v1/applications` with `token_alg`: `EdDSA` (default) or `ML-DSA-44` |
| `admin.applications().update(appId, ApplicationUpdate)` | `PATCH /v1/applications/{appId}` |
| `admin.tokens().verify(appId, token)` | `POST /v1/applications/{appId}/tokens/verify` |
| `admin.organization().claimLink()` | `POST /v1/claim-link` (organization key) |

```java
// Username sign-in needs the `username` user field on (400 username_field_off otherwise).
admin.applications().update("app_...", ApplicationUpdate.builder().usernameSignIn(true).build());

// Password policy, lockout, session lifetime, disposable e-mail blocking and the browser origins
// of the publishable key. ApplicationUpdate has a method for every field of ApplicationUpdateInput
// (signIn*, multi*/defaultCallingCode, password*, lockout*, session*, passwordReset*, signUpMode,
// mfa*; userFields, sms, hosted, captcha, passkeys, providers, countryRestriction and
// signInRedirects take a map). Only what you set is sent.
admin.applications().update("app_...", ApplicationUpdate.builder()
        .passwordMinLength(12).passwordRequireSymbol(true)
        .lockoutMaxAttempts(5).lockoutLockMinutes(30)
        .sessionIdleTimeoutMinutes(120) // null: no idle timeout
        .blockDisposableEmail(true)
        .allowedOrigins(List.of("https://app.example.com"))
        .build());

// Fallback only: Fox Login verifies the token (scope users:read). Prefer TokenVerifier.
TokenVerification v = admin.tokens().verify("app_...", accessToken);
String userId = (String) v.claims().get("sub");
```

`tokens().verify` is for servers only: Fox Login refuses it with `403 secret_key_in_browser`
when the request carries `Origin` or `Sec-Fetch-Site`, so never call it from a browser or an
app. Verify tokens locally with `TokenVerifier` (EdDSA and ML-DSA-44) by default; this call is a
fallback for platforms that cannot verify an algorithm locally. Like local verification, it does
not check whether the session was revoked. `organization().claimLink()` returns the `claimUrl`
where a person takes over an organization an AI agent opened over MCP (`409 already_claimed`,
`404 not_agent_account`).

### AI agents

An AI agent can start without a key: the MCP server at `https://api.foxlogin.app/mcp` has the
tool `create_account`, which opens an organization; a person claims it later with the link from
`organization().claimLink()`. The SDK adds nothing for MCP.

```java
admin.invitations().create("app_...", "a@b.com", "TR", null, null,
        InvitationOptions.builder().redirectUrl("https://app.example/invite").expiresInDays(14).build());

admin.providers().update("app_...", "github", ProviderUpdate.builder()
        .enabled(true).mode("custom")
        .clientId(System.getenv("GITHUB_CLIENT_ID"))
        .clientSecret(System.getenv("GITHUB_CLIENT_SECRET"))
        .build());
```

Provider secrets are write-only: they are never returned (`SocialProvider.secretSet()` says
whether one is stored).

A duplicate email on `users().create` throws `FoxLoginException` with code `email_exists` and
`getDetails().get("user_id")` set to the existing user's id.

## Hosts and paths (discovery)

The SDK does not hard-code where an operation lives. On first use it reads the deployment's
discovery document, `GET /.well-known/foxlogin-configuration`, and sends every call where the
document says: the region hosts, the Management API, the key sets of token verification and
the method and path of every operation. A region or path Fox Login adds after this package was
released is used without an update.

- **Where from.** `FoxLoginClient`: the entry host (the publishable key's region, or
  `baseUrl`). `FoxLoginAdmin` and `TokenVerifier`: `https://api.foxlogin.app`. Every Fox Login
  host serves the same document. Override with `.discoveryUrl("https://…")` (a host, or the
  document's full URL; `VerifyOptions.builder().discoveryUrl(…)` for the verifier).
- **`FOXLOGIN_BASE_URL` (staging, self-hosting).** Set this environment variable to the
  deployment root, e.g. `FOXLOGIN_BASE_URL=https://api-staging.foxlogin.app`, and
  `FoxLoginClient`, `FoxLoginAdmin` and `TokenVerifier` read the discovery document there, with
  no code change: the client takes its region hosts from the document, the admin client also
  sends Management API calls to that root, and the verifier uses the document's key sets. Its
  host is trusted for the host check. It is read with `System.getenv` (trimmed; empty means
  unset; trailing slashes are removed). An explicit `baseUrl` or `discoveryUrl` wins over it.
- **Cache.** The document is kept for its `Cache-Control: max-age` (300 s) in memory, and the
  end-user client also keeps it in its `SessionStorage`. After that calls use the copy and it
  is revalidated in the background with `If-None-Match` (`304` keeps it).
- **Fallback.** A failed fetch never fails your call: the last good copy is used, and without
  one the built-in defaults (`https://api.foxlogin.app`, `https://<region>.auth.foxlogin.app`,
  the SDK's own table of the operations it wraps). A failed fetch is not retried for 30 s.
- **Host check.** A document is used only if every host it names (`management_api`, each
  region's `host` and `jwks_uri`, each of `jwks_uris`) is `https` on `foxlogin.app` or a name
  under it; otherwise it is ignored like a failed fetch, so a tampered document cannot send
  tokens or keys elsewhere. Widen it only explicitly: `.allowedHosts(List.of("auth.example.com",
  "http://localhost"))`, and the hosts you pass as `baseUrl`, `discoveryUrl` or `regionHosts`
  are trusted too. `http` is accepted only for `localhost` and `127.0.0.1`, and only when one of
  those explicitly says `http`.
- **Any operation by name.** `request(operationId, params, query, body)` sends any operation of
  the document, also one newer than this package, with the same headers, authentication and
  errors as the typed methods:

  ```java
  Object sessions = fox.request("client.sessions.list", null);               // signed-in user, their region
  Object hooks = admin.request("webhooks.list", Map.of("app_id", "app_..."), Map.of("limit", 20), null);
  String page = fox.operationUrl("hosted.sign_in", null, Map.of("locale", "tr")); // open in the browser
  ```

  Unknown names throw `unknown_operation`, an operation another kind of server answers
  `operation_not_callable`, a missing path parameter `invalid_request`.
- **Token verification** uses the document's `jwks_uris` (a region added later is found when a
  token names a key none of the known sets has) and its `issuer`. `VerifyOptions.jwksUrl(…)`
  (one key set, no discovery) and `.issuer(…)` still override them.
- `discoveryDocument()` shows the document in use (`null` while the built-ins are used);
  `refreshDiscovery()` fetches it now.

## Errors

Every failed call throws `FoxLoginException` (unchecked), with:

- `getStatus()` — HTTP status, or `0` for a network/local failure.
- `getCode()` — stable machine-readable code (e.g. `invalid_refresh_token`, `rate_limited`,
  `email_exists`, `invalid_token`, `wrong_application`, `jwks_fetch_failed`,
  `step_up_required`, `network_error`, `unknown_operation`, `operation_not_callable`;
  since 0.11 also `required_after_users`, `username_field_off`, `secret_key_in_browser`,
  `already_claimed`, `not_agent_account`, `claim_not_found`, `agent_sign_ups_closed`).
  Flexible identifiers add constants in `FoxLoginErrors`: `strong_factor_required` (403,
  `details.factors`), `link_stale` (410), `requirements_pending` (403), `identifier_taken`,
  `identifier_change_2fa_required` (end user, `updateProfile`),
  `identifier_change_required` (Management API user update), `last_identifier`, `required_identifier` (409),
  `identifiers_frozen` (423), `labels_not_allowed` (400),
  `missing_identifier` (400), `plan_limit` (402), `custom_field_not_deletable` (422),
  `invalid_phone`, `invalid_username`. Magic links add `link_other_browser` (400) and
  `magic_link_not_started` (0, checked before sending).
- `isRetryable()`, `getRetryAfter()` (seconds, from `Retry-After`), `getRegion()`, `getDetails()`.

## Building

```
mvn -q -B test                    # the SDK alone (no framework)
mvn -q -B -f pom-modules.xml test # the SDK and foxlogin-spring-boot
```

The tests run offline: local HTTP servers stand in for Fox Login, and keys are generated in
the test (plus the RFC 9964 ML-DSA-44 example as a fixture).

## SDK contract

This SDK implements [Fox Login's cross-SDK contract](SDK-SPEC.md) at version 0.11.

## License

MIT — see [LICENSE](LICENSE).
