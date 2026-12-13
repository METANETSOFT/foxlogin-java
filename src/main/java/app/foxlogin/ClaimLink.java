package app.foxlogin;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * The answer of {@link FoxLoginAdmin.Organization#claimLink()}: the page where a person takes over
 * an organization an AI agent opened over MCP.
 *
 * @param claimUrl the dashboard's claim page ({@code /claim/{token}}); give it to the person, do
 *                 not log it
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record ClaimLink(@JsonProperty("claim_url") String claimUrl) {
}
