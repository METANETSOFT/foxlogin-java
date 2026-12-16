package app.foxlogin;

import java.util.regex.Pattern;

/**
 * Format checks to run before anything is sent, e.g. while the user types in a sign-up or
 * profile form. The API applies the same rules (and decides), so these only give users a faster,
 * clearer error. Mirrors the TypeScript reference SDK's {@code validate.ts}.
 *
 * <pre>{@code
 * Validators.isValidEmail("ayse@anka.com.tr");     // true
 * Validators.normalizePhone("+90 532 123 45 67");  // "+905321234567"
 * Validators.isValidUsername("ece_k");             // true
 * }</pre>
 */
public final class Validators {

    private static final Pattern EMAIL = Pattern.compile("^[^\\s@]+@[^\\s@.][^\\s@]*\\.[^\\s@.]+$",
            Pattern.UNICODE_CHARACTER_CLASS);
    private static final Pattern PHONE_SEPARATORS = Pattern.compile("[\\s\\-()]", Pattern.UNICODE_CHARACTER_CLASS);
    private static final Pattern E164 = Pattern.compile("^\\+[1-9][0-9]{6,14}$");
    private static final Pattern USERNAME = Pattern.compile("^[A-Za-z0-9_.-]{3,32}$");

    private Validators() {
    }

    /**
     * Checks that {@code email} looks like an email address: one {@code @}, something before it
     * (at most 64 characters), a domain with a dot after it, no spaces, no {@code ..} in the
     * domain, at most 254 characters in total (surrounding whitespace is ignored). It does not
     * prove the address exists: Fox Login sends a 6-digit code for that.
     *
     * <pre>{@code
     * Validators.isValidEmail("ayse@anka.com.tr"); // true
     * Validators.isValidEmail("ayse@anka");        // false: no dot in the domain
     * Validators.isValidEmail("a@b..co");          // false: ".." in the domain
     * }</pre>
     *
     * @param email the address to check; {@code null} is not valid
     * @return whether the address is well-formed
     */
    public static boolean isValidEmail(String email) {
        if (email == null) {
            return false;
        }
        String e = email.strip();
        if (e.length() > 254) {
            return false;
        }
        int at = e.lastIndexOf('@');
        if (at < 1 || at > 64) {
            return false;
        }
        return EMAIL.matcher(e).matches() && !e.substring(at).contains("..");
    }

    /**
     * Normalises a phone number to the international (E.164) form Fox Login stores: surrounding
     * whitespace, spaces, dashes and brackets are removed. The number must start with {@code +}
     * and the country code ({@code +90} Türkiye, {@code +49} Germany, {@code +1} USA…) followed by
     * 7 to 15 digits in total.
     *
     * <pre>{@code
     * Validators.normalizePhone("+90 (532) 123-45-67"); // "+905321234567"
     * Validators.normalizePhone("0532 123 45 67");      // null: the country code is missing
     * }</pre>
     *
     * @param phone the number as the user typed it; {@code null} gives {@code null}
     * @return the E.164 number, or {@code null} when it can't be one
     */
    public static String normalizePhone(String phone) {
        if (phone == null) {
            return null;
        }
        String p = PHONE_SEPARATORS.matcher(phone.strip()).replaceAll("");
        return E164.matcher(p).matches() ? p : null;
    }

    /**
     * True when {@code phone} has a {@code +}, a country code and 7 to 15 digits, i.e. when
     * {@link #normalizePhone(String)} does not return {@code null}.
     *
     * <pre>{@code
     * Validators.isValidPhone("+1 415 555 2671"); // true
     * Validators.isValidPhone("05321234567");     // false: needs + and the country code
     * }</pre>
     *
     * @param phone the number as the user typed it
     * @return whether the number can be normalised
     */
    public static boolean isValidPhone(String phone) {
        return normalizePhone(phone) != null;
    }

    /**
     * Usernames: 3 to 32 characters, letters, digits, {@code _}, {@code .} and {@code -}, no
     * {@code @} (so a username never looks like an email); surrounding whitespace is ignored.
     * Unique in the application, ignoring case: check with
     * {@link FoxLoginClient#checkAvailability(String, String)}.
     *
     * <pre>{@code
     * Validators.isValidUsername("ece_k"); // true
     * Validators.isValidUsername("ec");    // false: too short
     * Validators.isValidUsername("a@b");   // false: '@' is not allowed
     * }</pre>
     *
     * @param username the username to check; {@code null} is not valid
     * @return whether the username is well-formed
     */
    public static boolean isValidUsername(String username) {
        return username != null && USERNAME.matcher(username.strip()).matches();
    }

    /**
     * The sign-in box rule (the server's): what kind a typed value is and its value.
     * Trimmed; contains {@code @} -> {@code email}; else, with spaces, {@code -}, {@code (},
     * {@code )} and {@code .} removed: {@code +} and digits -> {@code phone}; with a
     * {@code defaultCallingCode} (digits, e.g. {@code 90}) and at least 6 digits -> {@code phone}
     * ({@code 00…} -> {@code +…}, else {@code +<code><number without one leading 0>});
     * otherwise {@code username} (numeric usernames stay usernames without a calling code).
     *
     * <pre>{@code
     * Validators.identifierKind("ada@example.com", null); // ["email", "ada@example.com"]
     * Validators.identifierKind("+90 532 123 45 67", null); // ["phone", "+905321234567"]
     * Validators.identifierKind("0532 123 45 67", "90"); // ["phone", "+905321234567"]
     * Validators.identifierKind("ada", null); // ["username", "ada"]
     * }</pre>
     *
     * @return {@code [kind, value]}
     */
    public static String[] identifierKind(String typed, String defaultCallingCode) {
        String t = typed == null ? "" : typed.strip();
        if (t.contains("@")) {
            return new String[] {"email", t};
        }
        StringBuilder b = new StringBuilder();
        for (char c : t.toCharArray()) {
            if (c != ' ' && c != '-' && c != '(' && c != ')' && c != '.') {
                b.append(c);
            }
        }
        String compact = b.toString();
        if (compact.length() > 1 && compact.charAt(0) == '+' && allDigits(compact.substring(1))) {
            return new String[] {"phone", compact};
        }
        if (defaultCallingCode != null && !defaultCallingCode.isEmpty() && compact.length() >= 6 && allDigits(compact)) {
            if (compact.startsWith("00")) {
                return new String[] {"phone", "+" + compact.substring(2)};
            }
            String national = compact.startsWith("0") ? compact.substring(1) : compact;
            return new String[] {"phone", "+" + defaultCallingCode + national};
        }
        return new String[] {"username", t};
    }

    private static boolean allDigits(String s) {
        if (s.isEmpty()) {
            return false;
        }
        for (char c : s.toCharArray()) {
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }
}
