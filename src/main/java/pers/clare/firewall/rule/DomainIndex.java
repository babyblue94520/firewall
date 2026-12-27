package pers.clare.firewall.rule;

import java.net.URI;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/** Exact hosts and reversed DNS labels for one kind of scheme. Never changed after the owning rules are built. */
final class DomainIndex {
    private static final int ANY_PORT = -2;
    private final Map<HostPart, Set<Integer>> exact = new HashMap<>();
    private final DomainNode root = new DomainNode();
    // Replaces an omitted port. It stays -1 if the scheme is unknown.
    private final int defaultPort;

    DomainIndex(int defaultPort) {
        this.defaultPort = defaultPort;
    }

    /** Adds a host pattern without a scheme. Returns false if it is invalid. */
    boolean add(String pattern) {
        int skip = pattern.startsWith("**.") ? 3 : pattern.startsWith("*.") ? 2 : 0;
        boolean anyPort = pattern.endsWith(":*");
        int end = anyPort ? pattern.length() - 2 : pattern.length();
        if (end < skip) return false;
        URI uri = validate(pattern.substring(skip, end));
        if (uri == null || (anyPort && uri.getPort() != -1)) return false;
        String host = uri.getHost();
        int port = anyPort ? ANY_PORT : uri.getPort() == -1 ? defaultPort : uri.getPort();
        if (skip == 0) {
            exact.computeIfAbsent(new HostPart(host, 0, host.length()), key -> new HashSet<>()).add(port);
            return true;
        }
        // Wildcards require a DNS suffix.
        if (host.startsWith("[") || isNumericHost(host)) return false;
        DomainNode node = root;
        for (int labelEnd = host.length(); labelEnd > 0; ) {
            int dot = host.lastIndexOf('.', labelEnd - 1);
            node = node.children.computeIfAbsent(new HostPart(host, dot + 1, labelEnd), key -> new DomainNode());
            labelEnd = dot;
        }
        (skip == 2 ? node.single : node.multiple).add(port);
        return true;
    }

    // Use the JDK's authority validation once at rule load time.
    private static URI validate(String value) {
        URI uri = HttpOrigin.parseUrl("http://" + value);
        if (uri == null || !value.equals(uri.getRawAuthority())) return null;
        String host = uri.getHost();
        if (host.length() > 253 || host.endsWith(".")) return null;
        int length = 0;
        for (int i = 0; i < host.length(); i++) {
            if (host.charAt(i) == '.') length = 0;
            else if (++length > 63) return null;
        }
        return uri;
    }

    private static boolean isNumericHost(String host) {
        for (int i = 0; i < host.length(); i++) {
            char c = host.charAt(i);
            if (c != '.' && (c < '0' || c > '9')) return false;
        }
        return true;
    }

    /** Checks the host in the first {@code end} characters. A port of -1 means that it was omitted. */
    boolean matches(String host, int end, int port) {
        if (end == 0 || end > 253) return false;
        if (port == -1) port = defaultPort;
        // Exact hosts and suffixes already passed validation when the rules were loaded.
        if (!exact.isEmpty() && accepts(exact.get(new HostPart(host, 0, end)), port)) return true;
        if (root.children.isEmpty() || host.charAt(0) == '[') return false;
        DomainNode node = root;
        int dot = host.lastIndexOf('.', end - 1);
        while (dot > 0) {
            node = node.children.get(new HostPart(host, dot + 1, end));
            if (node == null) return false;
            end = dot;
            dot = host.lastIndexOf('.', end - 1);
            if (accepts(node.multiple, port) || (dot < 0 && accepts(node.single, port))) {
                return isValidSubdomain(host, end);
            }
        }
        return false;
    }

    // Validate every label consumed by a wildcard, including those to the left of '**'.
    private static boolean isValidSubdomain(String host, int end) {
        int length = 0;
        for (int i = 0; i < end; i++) {
            char c = host.charAt(i);
            if (c == '.') {
                if (length == 0 || host.charAt(i - 1) == '-') return false;
                length = 0;
                continue;
            }
            if (c == '-') {
                if (length == 0) return false;
            } else if (!(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9')) {
                return false;
            }
            if (++length > 63) return false;
        }
        return length > 0 && host.charAt(end - 1) != '-';
    }

    private static boolean accepts(Set<Integer> ports, int port) {
        return ports != null && (ports.contains(port) || ports.contains(ANY_PORT));
    }
}
