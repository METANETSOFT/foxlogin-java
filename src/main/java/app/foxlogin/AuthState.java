package app.foxlogin;

/**
 * The client's current auth state, delivered to {@link FoxLoginClient#onChange} listeners on
 * sign-in, refresh and sign-out.
 */
public sealed interface AuthState {

    record SignedIn(User user) implements AuthState {
    }

    record SignedOut() implements AuthState {
    }
}
