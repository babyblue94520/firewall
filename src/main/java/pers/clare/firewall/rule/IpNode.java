package pers.clare.firewall.rule;

/** A terminal node covers every remaining bit, including a /0 at the root. */
record IpNode(IpNode zero, IpNode one) {
    private static final IpNode ALL = new IpNode(null, null);

    static IpNode insert(IpNode node, Cidr cidr, int bit) {
        if (node == ALL || bit == cidr.prefix()) return ALL;
        IpNode zero = node == null ? null : node.zero;
        IpNode one = node == null ? null : node.one;
        if (isOne(cidr.network(), bit)) one = insert(one, cidr, bit + 1);
        else zero = insert(zero, cidr, bit + 1);
        return branch(zero, one);
    }

    static IpNode union(IpNode a, IpNode b) {
        if (a == null || b == ALL) return b;
        if (b == null || a == ALL) return a;
        return branch(union(a.zero, b.zero), union(a.one, b.one));
    }

    private static IpNode branch(IpNode zero, IpNode one) {
        return zero == ALL && one == ALL ? ALL : new IpNode(zero, one);
    }

    static boolean contains(IpNode node, byte[] ip) {
        for (int bit = 0; node != null && node != ALL; bit++) {
            node = isOne(ip, bit) ? node.one : node.zero;
        }
        return node == ALL;
    }

    private static boolean isOne(byte[] ip, int bit) {
        return (ip[bit / 8] & (0x80 >>> (bit % 8))) != 0;
    }
}
