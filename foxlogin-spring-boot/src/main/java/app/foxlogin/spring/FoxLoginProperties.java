package app.foxlogin.spring;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.ArrayList;
import java.util.List;

/**
 * {@code foxlogin.*} properties of the Spring Boot integration.
 *
 * <pre>
 * foxlogin.application-id=app_...
 * foxlogin.protected-paths=/api/**
 * </pre>
 */
@ConfigurationProperties(prefix = "foxlogin")
public class FoxLoginProperties {

    /** The application whose tokens are accepted (required unless {@link #multiApp} is set). */
    private String applicationId;

    /**
     * Accept tokens of any application (then check {@code SessionClaims.app()} yourself). Only for
     * a backend that serves several of your own applications.
     */
    private boolean multiApp;

    /**
     * The cookie the access token is read from when the request has no
     * {@code Authorization: Bearer} header. Empty reads the header only.
     */
    private String cookieName = FoxLoginAuth.DEFAULT_COOKIE;

    /** Paths (Spring path patterns, e.g. {@code /api/**}) answered with 401 without a valid token. */
    private List<String> protectedPaths = new ArrayList<>();

    /** Where to read the discovery document (default: the {@code FOXLOGIN_BASE_URL} environment variable). */
    private String discoveryUrl;

    /** The expected issuer (default: the discovery document's). */
    private String issuer;

    /** One key set instead of the discovery document's. */
    private String jwksUrl;

    /** The algorithm the application signs with ({@code EdDSA} or {@code ML-DSA-44}); empty accepts both. */
    private String algorithm;

    /** Hosts the discovery document may name besides {@code foxlogin.app}. */
    private List<String> allowedHosts = new ArrayList<>();

    /** Set to false to skip the auto-configuration (filter, interceptor and argument resolver). */
    private boolean enabled = true;

    public String getApplicationId() {
        return applicationId;
    }

    public void setApplicationId(String applicationId) {
        this.applicationId = applicationId;
    }

    public boolean isMultiApp() {
        return multiApp;
    }

    public void setMultiApp(boolean multiApp) {
        this.multiApp = multiApp;
    }

    public String getCookieName() {
        return cookieName;
    }

    public void setCookieName(String cookieName) {
        this.cookieName = cookieName;
    }

    public List<String> getProtectedPaths() {
        return protectedPaths;
    }

    public void setProtectedPaths(List<String> protectedPaths) {
        this.protectedPaths = protectedPaths;
    }

    public String getDiscoveryUrl() {
        return discoveryUrl;
    }

    public void setDiscoveryUrl(String discoveryUrl) {
        this.discoveryUrl = discoveryUrl;
    }

    public String getIssuer() {
        return issuer;
    }

    public void setIssuer(String issuer) {
        this.issuer = issuer;
    }

    public String getJwksUrl() {
        return jwksUrl;
    }

    public void setJwksUrl(String jwksUrl) {
        this.jwksUrl = jwksUrl;
    }

    public String getAlgorithm() {
        return algorithm;
    }

    public void setAlgorithm(String algorithm) {
        this.algorithm = algorithm;
    }

    public List<String> getAllowedHosts() {
        return allowedHosts;
    }

    public void setAllowedHosts(List<String> allowedHosts) {
        this.allowedHosts = allowedHosts;
    }

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }
}
