package app.foxlogin;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

import java.util.List;

/** A change applied (or a dispute restored): the user and their identifiers now. */
@JsonIgnoreProperties(ignoreUnknown = true)
public record IdentifierChangeResult(User user, List<Identifier> identifiers) {

    public IdentifierChangeResult {
        identifiers = identifiers == null ? List.of() : List.copyOf(identifiers);
    }
}
