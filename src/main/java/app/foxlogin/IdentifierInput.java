package app.foxlogin;

import java.util.Map;

/**
 * Who a sign-up or locate call is about: an explicit {@code email}, {@code phone} or
 * {@code username}, or a sign-in box value ({@code identifier}) the server reads with the sign-in
 * box rule ({@link Validators#identifierKind}).
 *
 * <pre>{@code
 * fox.verifySignUp(IdentifierInput.phone("+905321234567"), "123456");
 * }</pre>
 *
 * @param field {@code email}, {@code phone}, {@code username} or {@code identifier}
 * @param value the value
 */
public record IdentifierInput(String field, String value) {

    public static IdentifierInput email(String email) {
        return new IdentifierInput("email", email);
    }

    public static IdentifierInput phone(String phone) {
        return new IdentifierInput("phone", phone);
    }

    public static IdentifierInput username(String username) {
        return new IdentifierInput("username", username);
    }

    /** A sign-in box value: an email, a phone number or a username. */
    public static IdentifierInput identifier(String identifier) {
        return new IdentifierInput("identifier", identifier);
    }

    /** Puts {@code field: value} into a request body. */
    public void putInto(Map<String, Object> body) {
        body.put(field, value);
    }
}
