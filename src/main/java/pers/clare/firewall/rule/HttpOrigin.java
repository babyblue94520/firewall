package pers.clare.firewall.rule;

import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.UnknownHostException;

/** A browser Origin header. The URI is null for the opaque origin "null". */
public record HttpOrigin(URI uri) {
    private static final HttpOrigin OPAQUE = new HttpOrigin(null);

    /** Returns null for anything other than "null" or a scheme, host and optional port. */
    public static HttpOrigin parse(String value) {
        if ("null".equals(value)) return OPAQUE;
        URI uri = parseUrl(value);
        if (uri == null || !uri.getRawPath().isEmpty() || uri.getRawQuery() != null || uri.getRawFragment() != null) {
            return null;
        }
        return new HttpOrigin(uri);
    }

    static URI parseUrl(String value) {
        if (value == null || value.isEmpty()) return null;
        try {
            URI uri = new URI(value);
            String scheme = uri.getScheme();
            String host = uri.getHost();
            if ((!"http".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(scheme))
                    || host == null || host.indexOf('%') >= 0 || uri.getRawUserInfo() != null
                    || uri.getPort() > 65535 || uri.getRawAuthority().endsWith(":")) {
                return null;
            }
            return uri;
        } catch (URISyntaxException ignored) {
            return null;
        }
    }

    /** Parses only the scheme and authority. The path and query do not affect origin checks. */
    public static URI parseTarget(String url) {
        if (url == null) return null;
        int start = url.indexOf("://");
        if (start < 0) return parseUrl(url);
        int end = start + 3;
        while (end < url.length() && !endsAuthority(url.charAt(end))) end++;
        return parseUrl(url.substring(0, end));
    }

    /**
     * Whether the URL starts with exactly this origin, which avoids a full parse. False only means a full parse is needed.
     * Unlike URI, this accepts underscores because container and service names can contain them.
     */
    public static boolean isExactMatch(String origin, String url) {
        int start = origin.startsWith("https://") ? 8 : origin.startsWith("http://") ? 7 : -1;
        if (start < 0 || url == null || !url.startsWith(origin)) return false;
        if (url.length() > origin.length() && !endsAuthority(url.charAt(origin.length()))) return false;
        int colon = origin.indexOf(':', start);
        int end = colon < 0 ? origin.length() : colon;
        return isPlainHost(origin, start, end) && (colon < 0 || isPort(origin, colon + 1));
    }

    private static boolean endsAuthority(char c) {
        return c == '/' || c == '?' || c == '#';
    }

    private static boolean isPlainHost(String value, int start, int end) {
        int label = start;
        for (int i = start; i < end; i++) {
            char c = value.charAt(i);
            if (c == '.') {
                if (i == label || value.charAt(i - 1) == '-') return false;
                label = i + 1;
            } else if (c == '-') {
                if (i == label) return false;
            } else if (!(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_')) {
                return false;
            }
        }
        if (label == end || value.charAt(end - 1) == '-') return false;
        char last = value.charAt(label);
        // A numeric last label is only valid in an IPv4 address.
        return last < '0' || last > '9' || Cidr.address(value.substring(start, end)) != null;
    }

    private static boolean isPort(String value, int start) {
        int length = value.length() - start;
        if (length < 1 || length > 5) return false;
        int port = 0;
        for (int i = start; i < value.length(); i++) {
            int digit = value.charAt(i) - '0';
            if (digit < 0 || digit > 9) return false;
            port = port * 10 + digit;
        }
        return port <= 65535;
    }

    public String authority() {
        return uri == null ? "null" : uri.getRawAuthority();
    }

    public boolean isSameOrigin(URI target) {
        return uri != null && target != null && uri.getScheme().equalsIgnoreCase(target.getScheme())
                && effectivePort(uri) == effectivePort(target) && sameHost(uri.getHost(), target.getHost());
    }

    private static int effectivePort(URI uri) {
        if (uri.getPort() != -1) return uri.getPort();
        return "https".equalsIgnoreCase(uri.getScheme()) ? 443 : 80;
    }

    private static boolean sameHost(String left, String right) {
        if (left.equalsIgnoreCase(right)) return true;
        if (!left.startsWith("[") || !right.startsWith("[")) return false;
        try {
            // Both hosts are validated, bracketed IPv6 literals, so no name resolution is needed.
            return InetAddress.getByName(left).equals(InetAddress.getByName(right));
        } catch (UnknownHostException ignored) {
            return false;
        }
    }
}
