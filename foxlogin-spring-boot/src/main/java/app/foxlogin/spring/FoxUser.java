package app.foxlogin.spring;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Binds a {@link app.foxlogin.SessionClaims} handler parameter to the verified claims of the
 * request, or {@code null} without a valid token. Combine with {@link FoxLoginRequired} or
 * {@code foxlogin.protected-paths} so the handler only runs for signed-in users.
 */
@Target(ElementType.PARAMETER)
@Retention(RetentionPolicy.RUNTIME)
@Documented
public @interface FoxUser {
}
