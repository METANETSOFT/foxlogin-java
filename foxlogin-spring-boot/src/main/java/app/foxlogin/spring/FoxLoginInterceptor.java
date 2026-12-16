package app.foxlogin.spring;

import app.foxlogin.FoxLoginException;
import app.foxlogin.FreshAuthOptions;
import app.foxlogin.LabelValue;
import app.foxlogin.SessionClaims;
import app.foxlogin.TokenVerifier;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.HandlerInterceptor;

import java.time.Duration;
import java.util.Arrays;

/** Enforces {@link FoxLoginRequired} on Spring MVC handlers. */
public class FoxLoginInterceptor implements HandlerInterceptor {

    private final FoxLoginAuth auth;

    public FoxLoginInterceptor(FoxLoginAuth auth) {
        this.auth = auth;
    }

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler)
            throws Exception {
        if (!(handler instanceof HandlerMethod method)) {
            return true;
        }
        FoxLoginRequired rule = AnnotatedElementUtils.findMergedAnnotation(method.getMethod(), FoxLoginRequired.class);
        if (rule == null) {
            rule = AnnotatedElementUtils.findMergedAnnotation(method.getBeanType(), FoxLoginRequired.class);
        }
        if (rule == null) {
            return true;
        }
        SessionClaims claims = auth.authenticate(request);
        if (claims == null) {
            FoxLoginAuth.writeError(response, FoxLoginAuth.errorOf(request));
            return false;
        }
        FoxLoginException denied = check(rule, claims);
        if (denied != null) {
            FoxLoginAuth.writeError(response, denied);
            return false;
        }
        return true;
    }

    /** The 403 error for claims that do not meet the rule, or {@code null}. */
    static FoxLoginException check(FoxLoginRequired rule, SessionClaims claims) {
        if (!rule.label().isEmpty()) {
            LabelValue value = claims.labels() == null ? null : claims.labels().get(rule.label());
            if (value == null || (rule.anyOf().length > 0
                    && Arrays.stream(rule.anyOf()).noneMatch(value::contains))) {
                return FoxLoginAuth.forbidden("You do not have access to this.");
            }
        }
        if (rule.maxAgeSeconds() >= 0 || rule.mfa() || rule.mfaMaxAgeSeconds() >= 0) {
            FreshAuthOptions.Builder b = FreshAuthOptions.builder().mfa(rule.mfa());
            if (rule.maxAgeSeconds() >= 0) {
                b.maxAge(Duration.ofSeconds(rule.maxAgeSeconds()));
            }
            if (rule.mfaMaxAgeSeconds() >= 0) {
                b.mfaMaxAge(Duration.ofSeconds(rule.mfaMaxAgeSeconds()));
            }
            try {
                TokenVerifier.requireFreshAuth(claims, b.build());
            } catch (FoxLoginException e) {
                return e;
            }
        }
        return null;
    }
}
