package app.foxlogin;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

/**
 * Answer of {@link FoxLoginClient#checkAvailability(String, String)}: the field
 * ({@code username} or {@code phone}), the value as Fox Login normalised it, and whether it is
 * still free in the application (across all regions).
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record Availability(String field, String value, boolean available) {
}
