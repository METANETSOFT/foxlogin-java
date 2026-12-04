package app.foxlogin;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

/** Answer of {@link FoxLoginClient#setupTotp()}: the secret and an {@code otpauth://} URL to show as a QR code. */
@JsonIgnoreProperties(ignoreUnknown = true)
public record TotpSetup(String secret, @JsonProperty("otpauth_url") String otpauthUrl) {
}
