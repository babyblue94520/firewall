package pers.clare.firewall.rule;

import java.util.Collection;
import java.util.HashSet;
import java.util.Set;

/** Allowed origins, with a separate index for rules that name a scheme. All indexes are built before publication. */
public final class DomainRules implements CompiledRules {
    private static final String HTTP = "http://";
    private static final String HTTPS = "https://";
    private final Set<String> rules;
    private final DomainIndex anyScheme = new DomainIndex(-1);
    private final DomainIndex http = new DomainIndex(80);
    private final DomainIndex https = new DomainIndex(443);

    static DomainRules compile(Collection<String> rules) {
        for (String rule : rules) {
            if (rule == null || rule.isBlank()) throw new IllegalArgumentException("Empty domain rule");
        }
        return new DomainRules(Set.copyOf(rules));
    }

    private DomainRules(Set<String> rules) {
        this.rules = rules;
        for (String rule : rules) {
            if ("null".equals(rule)) continue; // Opaque Origin requires an explicit opt-in.
            if (rule.startsWith("regex:")) {
                throw new IllegalArgumentException("Replace domain regex with an exact host, *.host or **.host: " + rule);
            }
            boolean valid;
            if (rule.regionMatches(true, 0, HTTPS, 0, HTTPS.length())) valid = https.add(rule.substring(HTTPS.length()));
            else if (rule.regionMatches(true, 0, HTTP, 0, HTTP.length())) valid = http.add(rule.substring(HTTP.length()));
            else valid = anyScheme.add(rule);
            if (!valid) throw new IllegalArgumentException("Invalid origin host or port: " + rule);
        }
    }

    @Override
    public boolean isEmpty() {
        return rules.isEmpty();
    }

    /** Matches a host and optional port against the rules without a scheme. */
    @Override
    public boolean match(String domain) {
        if (domain == null || isEmpty()) return false;
        if ("null".equals(domain)) return rules.contains("null");
        // A bracketed IPv6 literal without a port ends in ']', regardless of internal colons.
        int colon = domain.endsWith("]") ? -1 : domain.lastIndexOf(':');
        if (colon < 0) return anyScheme.matches(domain, domain.length(), -1);
        if (colon == 0 || colon == domain.length() - 1) return false;
        int port = 0;
        for (int i = colon + 1; i < domain.length(); i++) {
            int digit = domain.charAt(i) - '0';
            if (digit < 0 || digit > 9) return false;
            port = port * 10 + digit;
            if (port > 65535) return false;
        }
        return anyScheme.matches(domain, colon, port);
    }

    /** Matches a complete origin against all rules. */
    public boolean match(HttpOrigin origin) {
        if (isEmpty()) return false;
        if (origin.uri() == null) return rules.contains("null");
        String authority = origin.authority();
        int end = origin.uri().getHost().length();
        int port = origin.uri().getPort();
        if (anyScheme.matches(authority, end, port)) return true;
        DomainIndex sameScheme = "https".equalsIgnoreCase(origin.uri().getScheme()) ? https : http;
        return sameScheme.matches(authority, end, port);
    }

    @Override
    public DomainRules merge(CompiledRules other) {
        DomainRules additions = (DomainRules) other;
        if (rules.containsAll(additions.rules)) return this;
        if (isEmpty()) return additions;
        Set<String> merged = new HashSet<>(rules);
        merged.addAll(additions.rules);
        return new DomainRules(Set.copyOf(merged));
    }
}
