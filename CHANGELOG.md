# Changelog

All notable changes to the Fox Login Java SDK are documented here.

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
