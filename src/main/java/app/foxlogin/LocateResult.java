package app.foxlogin;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

/** {@code POST /v1/client/locate}: the region (and its host) where an identifier signs in. */
@JsonIgnoreProperties(ignoreUnknown = true)
public record LocateResult(String region, String host) {
}
