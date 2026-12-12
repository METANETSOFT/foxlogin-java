package app.foxlogin;

import java.net.URI;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Locale;

/**
 * Which hosts a discovery document may name. By default only {@code https} hosts that are
 * {@code foxlogin.app} or a name under it. The developer widens it only explicitly: the
 * {@code allowedHosts} option, and the hosts of the overrides they pass ({@code baseUrl},
 * {@code discoveryUrl}, region hosts). {@code http} is accepted only for {@code localhost} and
 * {@code 127.0.0.1}, and only when an explicit entry says {@code http}.
 */
final class HostPolicy {

    private record Entry(String scheme, String host) {
    }

    private final List<Entry> entries = new ArrayList<>();

    /**
     * @param allowedHosts entries: {@code host} (https) or {@code scheme://host[:port]}
     * @param overrides    URLs the developer configured explicitly; their scheme and host are trusted
     */
    HostPolicy(Collection<String> allowedHosts, Collection<String> overrides) {
        if (allowedHosts != null) {
            for (String a : allowedHosts) {
                Entry e = entry(a);
                if (e != null) {
                    entries.add(e);
                }
            }
        }
        if (overrides != null) {
            for (String o : overrides) {
                Entry e = o != null && o.contains("://") ? entry(o) : null;
                if (e != null) {
                    entries.add(e);
                }
            }
        }
    }

    private static Entry entry(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        String s = raw.trim();
        try {
            URI u = URI.create(s.contains("://") ? s : "https://" + s);
            if (u.getHost() == null || u.getScheme() == null) {
                return null;
            }
            return new Entry(u.getScheme().toLowerCase(Locale.ROOT), u.getHost().toLowerCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static boolean under(String host, String domain) {
        return host.equals(domain) || host.endsWith("." + domain);
    }

    /** Whether a document may name {@code url}. */
    boolean allows(String url) {
        if (url == null) {
            return false;
        }
        URI u;
        try {
            u = URI.create(url.trim());
        } catch (IllegalArgumentException e) {
            return false;
        }
        if (u.getScheme() == null || u.getHost() == null || u.getRawUserInfo() != null) {
            return false;
        }
        String scheme = u.getScheme().toLowerCase(Locale.ROOT);
        String host = u.getHost().toLowerCase(Locale.ROOT);
        if ("https".equals(scheme) && under(host, "foxlogin.app")) {
            return true;
        }
        if ("http".equals(scheme) && !("localhost".equals(host) || "127.0.0.1".equals(host))) {
            return false;
        }
        if (!"https".equals(scheme) && !"http".equals(scheme)) {
            return false;
        }
        for (Entry e : entries) {
            if (e.scheme().equals(scheme) && under(host, e.host())) {
                return true;
            }
        }
        return false;
    }

    /** Whether every host the document names passes. */
    boolean allows(DiscoveryDocument doc) {
        for (String url : doc.checkedUrls()) {
            if (!allows(url)) {
                return false;
            }
        }
        return true;
    }
}
