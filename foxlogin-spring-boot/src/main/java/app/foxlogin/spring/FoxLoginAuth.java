package app.foxlogin.spring;

import app.foxlogin.FoxLoginException;
import app.foxlogin.SessionClaims;
import app.foxlogin.TokenVerifier;
import app.foxlogin.VerifyOptions;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import java.io.IOException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Reading and verifying the access token of a request, shared by the filter and the interceptor.
 * Mirrors {@code server-auth.ts} of the TypeScript SDK: the {@code Authorization: Bearer} header
 * first, then the {@code foxlogin_token} cookie; the answers are {@code {"error": {"code", "message"}}}.
 */
public final class FoxLoginAuth {

    /** The cookie the access token is read from by default. */
    public static final String DEFAULT_COOKIE = "foxlogin_token";

    /** Request attribute holding the verified {@link SessionClaims} (absent without a valid token). */
    public static final String CLAIMS_ATTRIBUTE = "foxlogin.claims";

    /** Request attribute holding the {@link FoxLoginException} of a missing or refused token. */
    public static final String ERROR_ATTRIBUTE = "foxlogin.error";

    private static final Pattern BEARER = Pattern.compile("^Bearer[ \\t]+([A-Za-z0-9._~+/-]+=*)[ \\t]*$",
            Pattern.CASE_INSENSITIVE);
    private static final ObjectMapper JSON = new ObjectMapper();

    private final TokenVerifier verifier;
    private final VerifyOptions options;
    private final String cookieName;

    /**
     * @param verifier   the verifier (it caches the key sets; share one)
     * @param options    the verification options; set {@code applicationId} (or {@code multiApp})
     * @param cookieName the cookie to read the token from, or {@code null}/empty for the header only
     */
    public FoxLoginAuth(TokenVerifier verifier, VerifyOptions options, String cookieName) {
        this.verifier = verifier;
        this.options = options;
        this.cookieName = cookieName == null || cookieName.isEmpty() ? null : cookieName;
    }

    /** The verified claims of a request, or {@code null} (set by {@link FoxLoginFilter}). */
    public static SessionClaims claims(HttpServletRequest request) {
        Object c = request.getAttribute(CLAIMS_ATTRIBUTE);
        return c instanceof SessionClaims claims ? claims : null;
    }

    /** The token of {@code Authorization: Bearer <token>}, or {@code null}. */
    public static String bearerOf(String header) {
        if (header == null) {
            return null;
        }
        Matcher m = BEARER.matcher(header);
        return m.matches() ? m.group(1) : null;
    }

    /** The access token of a request: the header first, then the cookie; {@code null} when neither. */
    public String tokenOf(HttpServletRequest request) {
        String h = bearerOf(request.getHeader("Authorization"));
        if (h != null) {
            return h;
        }
        if (cookieName == null || request.getCookies() == null) {
            return null;
        }
        for (Cookie c : request.getCookies()) {
            if (cookieName.equals(c.getName()) && c.getValue() != null && !c.getValue().isEmpty()) {
                try {
                    String v = URLDecoder.decode(c.getValue(), StandardCharsets.UTF_8);
                    return v.isEmpty() ? null : v;
                } catch (IllegalArgumentException e) {
                    return null;
                }
            }
        }
        return null;
    }

    /**
     * Verifies the request's token and stores the claims ({@link #CLAIMS_ATTRIBUTE}) or the error
     * ({@link #ERROR_ATTRIBUTE}). Returns the claims, or {@code null}. Never throws for a bad token.
     */
    public SessionClaims authenticate(HttpServletRequest request) {
        if (request.getAttribute(CLAIMS_ATTRIBUTE) instanceof SessionClaims done) {
            return done;
        }
        String token = tokenOf(request);
        if (token == null) {
            request.setAttribute(ERROR_ATTRIBUTE, signedOut());
            return null;
        }
        try {
            SessionClaims claims = verifier.verify(token, options);
            request.setAttribute(CLAIMS_ATTRIBUTE, claims);
            request.removeAttribute(ERROR_ATTRIBUTE);
            return claims;
        } catch (FoxLoginException e) {
            // A misconfiguration (e.g. missing_application_id) or a refused token: never signed in.
            FoxLoginException error = e.getStatus() == 401 || e.getStatus() == 403 ? e
                    : new FoxLoginException(401, "invalid_token", "Invalid token.");
            request.setAttribute(ERROR_ATTRIBUTE, error);
            return null;
        } catch (RuntimeException e) {
            request.setAttribute(ERROR_ATTRIBUTE, new FoxLoginException(401, "invalid_token", "Invalid token."));
            return null;
        }
    }

    /** The error stored for a request without a valid token ({@code 401 signed_out} when none). */
    public static FoxLoginException errorOf(HttpServletRequest request) {
        Object e = request.getAttribute(ERROR_ATTRIBUTE);
        return e instanceof FoxLoginException error ? error : signedOut();
    }

    /** {@code 401 signed_out}: the request has no token. */
    public static FoxLoginException signedOut() {
        return new FoxLoginException(401, "signed_out", "Sign in first.");
    }

    /** {@code 403 forbidden}: signed in, but not allowed. */
    public static FoxLoginException forbidden(String message) {
        return new FoxLoginException(403, "forbidden", message);
    }

    /** Writes {@code {"error": {"code", "message"}}} with the error's status. */
    public static void writeError(HttpServletResponse response, FoxLoginException error) throws IOException {
        Map<String, Object> inner = new LinkedHashMap<>();
        inner.put("code", error.getCode());
        inner.put("message", error.getMessage());
        response.setStatus(error.getStatus() > 0 ? error.getStatus() : 401);
        response.setContentType("application/json");
        response.setCharacterEncoding("UTF-8");
        if (error.getStatus() == 401) {
            response.setHeader("WWW-Authenticate", "Bearer");
        }
        response.getWriter().write(JSON.writeValueAsString(Map.of("error", inner)));
    }
}
