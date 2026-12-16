package app.foxlogin;

import com.fasterxml.jackson.databind.JsonNode;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * The discovery document of a Fox Login deployment ({@code GET /.well-known/foxlogin-configuration}):
 * which servers exist and which server answers which operation. Read with
 * {@link FoxLoginClient#discoveryDocument()} or {@link FoxLoginAdmin#discoveryDocument()}.
 *
 * @param version        format version (1)
 * @param issuer         the {@code iss} of the deployment's session tokens
 * @param managementApi  base URL of the Management API (paths carry {@code /v1})
 * @param callback       where sign-in providers send the browser back (not called by SDKs)
 * @param defaultRegion  region of users whose country has no region of its own (upper case)
 * @param regions        every region with a server, by upper-case code
 * @param jwksUris       every key set a session token of the deployment can be signed with
 * @param operations     every operation, by {@code operationId}
 */
public record DiscoveryDocument(int version, String issuer, String managementApi, String callback, String defaultRegion,
        Map<String, Region> regions, List<String> jwksUris, Map<String, Operation> operations) {

    /** The only format version this SDK reads. */
    public static final int VERSION = 1;

    private static final Set<String> METHODS = Set.of("GET", "POST", "PUT", "PATCH", "DELETE");

    /**
     * One region.
     *
     * @param host    base URL of the region's server
     * @param jwksUri the region's key set
     * @param status  {@code active}; a status the SDK does not know gets no new sign-ins
     */
    public record Region(String host, String jwksUri, String status) {
        /** Whether the region takes new sign-ins. */
        public boolean active() {
            return "active".equals(status);
        }
    }

    /**
     * One operation.
     *
     * @param method {@code GET}, {@code POST}, {@code PUT}, {@code PATCH} or {@code DELETE}
     * @param path   full path with {@code {name}} placeholders
     * @param server {@code management}, {@code region}, {@code hosted} or {@code callback}
     * @param also   other kinds of server that answer the same path
     */
    public record Operation(String method, String path, String server, List<String> also) {
    }

    /**
     * Reads a document, or {@code null} when it is not one this SDK can use (not an object, a
     * {@code version} other than 1, required fields missing or of the wrong type). Unknown fields
     * are ignored.
     */
    static DiscoveryDocument parse(JsonNode root, String defaultIssuer) {
        if (root == null || !root.isObject()) {
            return null;
        }
        JsonNode version = root.get("version");
        if (version == null || !version.isIntegralNumber() || version.asInt() != VERSION) {
            return null;
        }
        String management = text(root, "management_api");
        JsonNode regionsNode = root.get("regions");
        JsonNode opsNode = root.get("operations");
        if (management == null || regionsNode == null || !regionsNode.isObject() || opsNode == null || !opsNode.isObject()) {
            return null;
        }
        Map<String, Region> regions = new LinkedHashMap<>();
        for (Iterator<Map.Entry<String, JsonNode>> it = regionsNode.fields(); it.hasNext();) {
            Map.Entry<String, JsonNode> e = it.next();
            JsonNode r = e.getValue();
            String host = r != null && r.isObject() ? text(r, "host") : null;
            if (host == null) {
                return null;
            }
            String status = text(r, "status");
            regions.put(e.getKey().toUpperCase(Locale.ROOT),
                    new Region(trimSlash(host), text(r, "jwks_uri"), status != null ? status : "active"));
        }
        Map<String, Operation> operations = new LinkedHashMap<>();
        for (Iterator<Map.Entry<String, JsonNode>> it = opsNode.fields(); it.hasNext();) {
            Map.Entry<String, JsonNode> e = it.next();
            JsonNode o = e.getValue();
            if (o == null || !o.isObject()) {
                return null;
            }
            String method = text(o, "method");
            String path = text(o, "path");
            String server = text(o, "server");
            if (method == null || !METHODS.contains(method.toUpperCase(Locale.ROOT)) || path == null || !path.startsWith("/")
                    || server == null) {
                return null;
            }
            List<String> also = new ArrayList<>();
            JsonNode alsoNode = o.get("also");
            if (alsoNode != null && alsoNode.isArray()) {
                alsoNode.forEach(a -> {
                    if (a.isTextual()) {
                        also.add(a.asText());
                    }
                });
            }
            operations.put(e.getKey(), new Operation(method.toUpperCase(Locale.ROOT), path, server, List.copyOf(also)));
        }
        List<String> jwks = new ArrayList<>();
        JsonNode jwksNode = root.get("jwks_uris");
        if (jwksNode != null && jwksNode.isArray()) {
            for (JsonNode j : jwksNode) {
                if (!j.isTextual()) {
                    return null;
                }
                jwks.add(j.asText());
            }
        } else {
            regions.values().forEach(r -> {
                if (r.jwksUri() != null) {
                    jwks.add(r.jwksUri());
                }
            });
        }
        String issuer = text(root, "issuer");
        String defaultRegion = text(root, "default_region");
        return new DiscoveryDocument(VERSION, issuer != null ? issuer : defaultIssuer, trimSlash(management),
                text(root, "callback"), defaultRegion != null ? defaultRegion.toUpperCase(Locale.ROOT) : null,
                Map.copyOf(regions), List.copyOf(jwks), Map.copyOf(operations));
    }

    /** Every URL the host check covers: the Management API, each region host and each key set. */
    List<String> checkedUrls() {
        List<String> urls = new ArrayList<>();
        urls.add(managementApi);
        for (Region r : regions.values()) {
            urls.add(r.host());
            if (r.jwksUri() != null) {
                urls.add(r.jwksUri());
            }
        }
        urls.addAll(jwksUris);
        return urls;
    }

    private static String text(JsonNode node, String field) {
        JsonNode v = node.get(field);
        return v != null && v.isTextual() ? v.asText() : null;
    }

    static String trimSlash(String s) {
        String t = s.trim();
        while (t.endsWith("/")) {
            t = t.substring(0, t.length() - 1);
        }
        return t;
    }
}
