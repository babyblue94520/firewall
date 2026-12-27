package pers.clare.firewall.rule;

import java.util.Arrays;
import java.util.HexFormat;

/** One address with lazily parsed forms, shared by every IP list in a single evaluation. Not thread-safe. */
public final class IpAddress {
    private static final HexFormat IPV6_KEY = HexFormat.ofDelimiter(":");
    private final String text;
    private final boolean ipv6;
    private byte[] bytes;
    private boolean parsed;
    private String exactKey;
    private IpAddress undecorated;
    private IpAddress mapped;
    private boolean mappedChecked;

    public IpAddress(String text) {
        this.text = text;
        ipv6 = text.indexOf(':') >= 0;
    }

    public String text() {
        return text;
    }

    /** Whether a blocklist can check this address, with or without a port, brackets or a zone. */
    public boolean isRecognized() {
        return undecorated().bytes() != null;
    }

    boolean isIpv6() {
        return ipv6;
    }

    /** Returns null when the text is not an IP literal. */
    byte[] bytes() {
        if (!parsed) {
            bytes = Cidr.address(text);
            parsed = true;
        }
        return bytes;
    }

    /** The key used for exact rules, or null for an invalid IPv6 literal. */
    String exactKey() {
        // Exact IPv4 rules use canonical dotted decimal, so the text needs no parsing.
        if (!ipv6) return text;
        if (exactKey == null && bytes() != null) exactKey = exactKey(bytes);
        return exactKey;
    }

    static String exactKey(byte[] ipv6) {
        return IPV6_KEY.formatHex(ipv6);
    }

    /** The address without whitespace, port, brackets or zone. */
    IpAddress undecorated() {
        if (undecorated == null) {
            String plain = Cidr.undecorate(text);
            undecorated = plain.equals(text) ? this : new IpAddress(plain);
        }
        return undecorated;
    }

    /** The embedded IPv4 address of an IPv4-mapped IPv6 literal, or null. */
    IpAddress mappedIpv4() {
        if (!mappedChecked) {
            mappedChecked = true;
            if (ipv6 && bytes() != null && Cidr.isMapped(bytes)) {
                byte[] ipv4 = Arrays.copyOfRange(bytes, 12, 16);
                mapped = new IpAddress(Cidr.dotted(ipv4));
                mapped.bytes = ipv4;
                mapped.parsed = true;
            }
        }
        return mapped;
    }
}
