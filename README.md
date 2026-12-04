# Fox Login — Java SDK

Official Java SDK for [Fox Login](https://foxlogin.app): end-user sign-up/sign-in, server-side
session token verification, and the management API. Built on `java.net.http.HttpClient` and
Jackson; no JWT library — EdDSA (Ed25519) verification is hand-rolled using the JDK's own
`KeyFactory`/`Signature` support. Targets Java 17.

## Install

The SDK is not on Maven Central yet. Get it from [JitPack](https://jitpack.io/#METANETSOFT/foxlogin-java),
which builds it from this repository's tags:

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
  <version>v0.9.0</version>
</dependency>
```

Gradle: `repositories { maven { url "https://jitpack.io" } }` and
`implementation "com.github.METANETSOFT:foxlogin-java:v0.9.0"`. (Built locally with `mvn install`,
the coordinates are `app.foxlogin:foxlogin:0.9.0`.)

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
session calls (refresh, sign-out, 2FA, profile) to the user's region. Your code is the same for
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
response.sendRedirect(fox.googleSignInUrl("https://your.app/auth/callback", state, null));

// https://your.app/auth/callback — pass the full URL and the state you kept:
GoogleRedirectResult r = fox.handleRedirect(fullRequestUrl, state); // null: not a Fox Login return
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
default (override with `VerifyOptions.builder().jwksUrl(...)`), caches it for an hour, and
refetches once if a token's `kid` isn't in the cached set. Only `alg: "EdDSA"` is accepted —
everything else, including `"none"`, is rejected before any signature is ever examined.

### Spring Boot: authenticating requests with a filter

```java
import app.foxlogin.FoxLoginException;
import app.foxlogin.SessionClaims;
import app.foxlogin.TokenVerifier;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

@Component
public class FoxLoginAuthFilter extends OncePerRequestFilter {

    public static final String CLAIMS_ATTRIBUTE = "foxlogin.claims";

    private final TokenVerifier verifier = new TokenVerifier();

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
            FilterChain chain) throws ServletException, IOException {
        String header = request.getHeader("Authorization");
        if (header == null || !header.startsWith("Bearer ")) {
            response.sendError(HttpServletResponse.SC_UNAUTHORIZED, "Missing bearer token");
            return;
        }
        try {
            SessionClaims claims = verifier.verify(header.substring("Bearer ".length()));
            request.setAttribute(CLAIMS_ATTRIBUTE, claims);
            chain.doFilter(request, response);
        } catch (FoxLoginException e) {
            response.sendError(HttpServletResponse.SC_UNAUTHORIZED, e.getCode());
        }
    }
}
```

Downstream controllers read the authenticated user with
`(SessionClaims) request.getAttribute(FoxLoginAuthFilter.CLAIMS_ATTRIBUTE)`.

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

A duplicate email on `users().create` throws `FoxLoginException` with code `email_exists` and
`getDetails().get("user_id")` set to the existing user's id.

## Errors

Every failed call throws `FoxLoginException` (unchecked), with:

- `getStatus()` — HTTP status, or `0` for a network/local failure.
- `getCode()` — stable machine-readable code (e.g. `invalid_refresh_token`, `rate_limited`,
  `email_exists`, `invalid_token`, `wrong_application`, `network_error`).
- `isRetryable()`, `getRetryAfter()` (seconds, from `Retry-After`), `getRegion()`, `getDetails()`.

## Building

```
mvn -q -B test
```

## SDK contract

This SDK implements the client parts of [Fox Login's cross-SDK contract](SDK-SPEC.md) at
version 0.3 (two-factor sign-in).

## License

MIT — see [LICENSE](LICENSE).
