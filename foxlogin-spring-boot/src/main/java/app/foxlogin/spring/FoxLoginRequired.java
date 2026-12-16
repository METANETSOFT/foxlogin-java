package app.foxlogin.spring;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * On a controller class or handler method: answers 401 ({@code {"error": {"code", "message"}}})
 * without a valid Fox Login token, and 403 when the user lacks the label value or a fresh
 * enough sign-in.
 *
 * <pre>{@code
 * @FoxLoginRequired(label = "role", anyOf = {"admin", "owner"})
 * @DeleteMapping("/api/stores/{id}")
 * void delete(@FoxUser SessionClaims user, @PathVariable String id) { ... }
 * }</pre>
 *
 * A method annotation replaces the class annotation.
 */
@Target({ElementType.TYPE, ElementType.METHOD})
@Retention(RetentionPolicy.RUNTIME)
@Documented
public @interface FoxLoginRequired {

    /** A label the user must have (e.g. {@code role}); empty checks no label. */
    String label() default "";

    /** With {@link #label()}: the label must be (or its list must contain) one of these; empty only needs the label. */
    String[] anyOf() default {};

    /** The sign-in (or last step-up) must be at most this many seconds old; negative skips the check. */
    long maxAgeSeconds() default -1;

    /** A second factor must have been passed in this session. */
    boolean mfa() default false;

    /** The second factor must be at most this many seconds old (implies {@link #mfa()}); negative skips. */
    long mfaMaxAgeSeconds() default -1;
}
