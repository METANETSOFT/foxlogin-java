package app.foxlogin;

import java.util.Map;

/**
 * The answer of an owner identifier write ({@code POST/PATCH/DELETE
 * /v1/applications/{app}/users/{user}/identifiers…}, {@code …/unfreeze}). A dashboard Support
 * member's key does not apply the change: it creates an approval request ({@code 202},
 * {@link #approvalRequested()}) an owner or admin approves.
 *
 * @param status     {@code approval_requested}, or {@code null} when applied
 * @param request    the approval request ({@code 202}), or {@code null}
 * @param identifier the identifier written, when the server returned one
 * @param raw        the whole answer as JSON values (empty for {@code 204})
 */
public record ManagedIdentifierResult(String status, Map<String, Object> request, Identifier identifier,
        Map<String, Object> raw) {

    public static final String APPROVAL_REQUESTED = "approval_requested";

    /** Whether the write waits for an owner's approval instead of being applied. */
    public boolean approvalRequested() {
        return APPROVAL_REQUESTED.equals(status);
    }
}
