package pers.clare.firewall.rule;

import java.util.Collection;
import java.util.HashSet;
import java.util.Set;

/** Exact addresses use a set. Networks use a separate immutable binary trie for each family. */
public final class IpRules implements CompiledRules {
    private final Set<String> exactIps;
    private final IpNode ipv4;
    private final IpNode ipv6;
    // Blocklists recognize decorated and IPv4-mapped forms. Allowlists stay strict so these forms never gain access.
    private final boolean blocklist;

    private IpRules(Set<String> exactIps, IpNode ipv4, IpNode ipv6, boolean blocklist) {
        this.exactIps = exactIps;
        this.ipv4 = ipv4;
        this.ipv6 = ipv6;
        this.blocklist = blocklist;
    }

    static IpRules compile(Collection<String> rules) {
        return compile(rules, false);
    }

    static IpRules compileBlocklist(Collection<String> rules) {
        return compile(rules, true);
    }

    private static IpRules compile(Collection<String> rules, boolean blocklist) {
        Set<String> exactIps = new HashSet<>();
        IpNode v4 = null;
        IpNode v6 = null;
        for (String rule : rules) {
            if (rule == null || rule.isBlank()) throw new IllegalArgumentException("Empty IP rule");
            if (rule.startsWith("regex:")) throw new IllegalArgumentException("Replace IP regex with an exact IP or CIDR: " + rule);
            Cidr cidr = Cidr.compile(rule);
            byte[] address = cidr.network();
            if (cidr.prefix() == address.length * 8) {
                if (address.length == 4) {
                    // The parser accepts only canonical dotted decimal.
                    int slash = rule.indexOf('/');
                    exactIps.add(slash < 0 ? rule : rule.substring(0, slash));
                } else {
                    exactIps.add(IpAddress.exactKey(address));
                }
            } else if (address.length == 4) {
                v4 = IpNode.insert(v4, cidr, 0);
            } else {
                v6 = IpNode.insert(v6, cidr, 0);
            }
        }
        return new IpRules(Set.copyOf(exactIps), v4, v6, blocklist);
    }

    @Override
    public boolean isEmpty() {
        return exactIps.isEmpty() && ipv4 == null && ipv6 == null;
    }

    @Override
    public boolean match(String ip) {
        return ip != null && !isEmpty() && match(new IpAddress(ip));
    }

    public boolean match(IpAddress ip) {
        if (isEmpty()) return false;
        if (!blocklist) return contains(ip);
        IpAddress plain = ip.undecorated();
        if (contains(plain)) return true;
        IpAddress mapped = plain.mappedIpv4();
        return mapped != null && contains(mapped);
    }

    private boolean contains(IpAddress ip) {
        if (!exactIps.isEmpty()) {
            String key = ip.exactKey();
            if (key != null && exactIps.contains(key)) return true;
        }
        IpNode root = ip.isIpv6() ? ipv6 : ipv4;
        return root != null && ip.bytes() != null && IpNode.contains(root, ip.bytes());
    }

    @Override
    public IpRules merge(CompiledRules other) {
        IpRules additions = (IpRules) other;
        if (additions.isEmpty()) return this;
        if (isEmpty()) return additions;
        Set<String> combined = exactIps;
        if (!exactIps.containsAll(additions.exactIps)) {
            var copy = new HashSet<>(exactIps);
            copy.addAll(additions.exactIps);
            combined = Set.copyOf(copy);
        }
        return new IpRules(combined, IpNode.union(ipv4, additions.ipv4), IpNode.union(ipv6, additions.ipv6), blocklist);
    }
}
