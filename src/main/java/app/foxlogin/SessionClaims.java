package app.foxlogin;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

import java.util.Map;

/** Claims of a verified Fox Login session token. Mirrors {@code server.ts}'s {@code SessionClaims}. */
@JsonIgnoreProperties(ignoreUnknown = true)
public record SessionClaims(
        String iss,
        String sub,
        String rgn,
        String app,
        String sid,
        Map<String, String> labels,
        long iat,
        long exp) {
}
