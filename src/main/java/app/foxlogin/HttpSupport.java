package app.foxlogin;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Map;
import java.util.Optional;

/** JSON request helper shared by {@link FoxLoginClient}, {@link TokenVerifier} and {@link FoxLoginAdmin}. */
final class HttpSupport {

    private HttpSupport() {
    }

    static <T> T send(HttpClient httpClient, ObjectMapper mapper, HttpRequest request, Class<T> type) {
        HttpResponse<String> response;
        try {
            response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
        } catch (IOException e) {
            throw new FoxLoginException(0, "network_error", "Could not reach Fox Login: " + e, true, null, null, null);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new FoxLoginException(0, "network_error", "Could not reach Fox Login: " + e, true, null, null, null);
        }
        return parse(mapper, response, type);
    }

    static <T> T parse(ObjectMapper mapper, HttpResponse<String> response, Class<T> type) {
        int status = response.statusCode();
        String text = response.body();

        if (status >= 200 && status < 300) {
            if (status == 204 || text == null || text.isBlank()) {
                return null;
            }
            try {
                return mapper.readValue(text, type);
            } catch (Exception e) {
                throw new RuntimeException("Failed to parse Fox Login response body", e);
            }
        }

        ErrorEnvelope envelope = null;
        try {
            if (text != null && !text.isBlank()) {
                envelope = mapper.readValue(text, ErrorEnvelope.class);
            }
        } catch (Exception ignored) {
            // fall through to a generic http_error below
        }
        ErrorBody err = envelope != null ? envelope.error() : null;

        String code = (err != null && err.code() != null) ? err.code() : "http_error";
        String message = (err != null && err.message() != null) ? err.message() : ("HTTP " + status);
        boolean retryable = (err != null && Boolean.TRUE.equals(err.retryable())) || status == 429 || status >= 500;

        Long retryAfter = null;
        Optional<String> retryAfterHeader = response.headers().firstValue("retry-after");
        if (retryAfterHeader.isPresent()) {
            try {
                retryAfter = Long.parseLong(retryAfterHeader.get().trim());
            } catch (NumberFormatException ignored) {
                // leave null if the header isn't a plain integer
            }
        }

        String region = err != null ? err.region() : null;
        Map<String, Object> details = (err != null && err.details() != null) ? err.details() : Map.of();

        throw new FoxLoginException(status, code, message, retryable, retryAfter, region, details);
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    record ErrorEnvelope(ErrorBody error) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    record ErrorBody(String code, String message, String region, Boolean retryable, Map<String, Object> details) {
    }
}
