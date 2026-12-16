package app.foxlogin;

import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Builds discovery documents for tests. */
final class DiscoveryFixtures {

    static final ObjectMapper MAPPER = new ObjectMapper();
    static final String PATH = "/.well-known/foxlogin-configuration";

    private DiscoveryFixtures() {
    }

    static Map<String, Object> region(String host) {
        Map<String, Object> r = new LinkedHashMap<>();
        r.put("host", host);
        r.put("jwks_uri", host + "/.well-known/jwks.json");
        r.put("status", "active");
        return r;
    }

    static Map<String, Object> op(String method, String path, String server) {
        Map<String, Object> o = new LinkedHashMap<>();
        o.put("method", method);
        o.put("path", path);
        o.put("server", server);
        return o;
    }

    /**
     * A version-1 document. {@code regions}: code → host; {@code operations}: id → entry (only the
     * ones a test changes or adds; the others fall back to the SDK's built-in table).
     */
    static Map<String, Object> doc(String management, Map<String, String> regions, Map<String, Object> operations) {
        Map<String, Object> d = new LinkedHashMap<>();
        d.put("version", 1);
        d.put("issuer", "https://api.foxlogin.app");
        d.put("management_api", management);
        d.put("callback", "https://callback.foxlogin.app");
        d.put("default_region", "EU");
        Map<String, Object> rs = new LinkedHashMap<>();
        regions.forEach((code, host) -> rs.put(code, region(host)));
        d.put("regions", rs);
        d.put("jwks_uris", regions.values().stream().map(h -> h + "/.well-known/jwks.json").toList());
        d.put("operations", operations);
        d.put("a_field_added_later", List.of("ignored"));
        return d;
    }

    static String json(Object o) {
        try {
            return MAPPER.writeValueAsString(o);
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }

    /** {@code 200} with the document, an {@code ETag} and {@code Cache-Control: public, max-age=<maxAge>}. */
    static TestHttpServer.Response serve(Object doc, String etag, int maxAge) {
        return new TestHttpServer.Response(200, json(doc), Map.of("ETag", etag, "Cache-Control", "public, max-age=" + maxAge));
    }
}
